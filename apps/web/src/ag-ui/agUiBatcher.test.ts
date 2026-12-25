import { afterEach, describe, expect, it, vi } from 'vitest';
import { applyJsonPatch, MAX_PATCH_OPS } from './jsonPatch';
import {
  MAX_PENDING_DELTAS,
  MAX_SINGLE_ENQUEUE_OPS,
  StateDeltaBatcher,
  type RafScheduler,
} from './batcher';
import { IntermindAgUiClient, parseSseChunk } from './client';
import { EventType, type InvestigationState, type JsonPatchOp } from './types';

function createManualScheduler() {
  let nextId = 1;
  const callbacks = new Map<number, FrameRequestCallback>();

  const scheduler: RafScheduler = {
    request: (cb) => {
      const id = nextId++;
      callbacks.set(id, cb);
      return id;
    },
    cancel: (id) => {
      callbacks.delete(id);
    },
  };

  return {
    scheduler,
    pendingFrames: () => callbacks.size,
    flushFrame: () => {
      const entries = [...callbacks.entries()];
      callbacks.clear();
      for (const [, cb] of entries) {
        cb(16);
      }
    },
  };
}

describe('AG-UI RFC 6902 STATE_DELTA & rAF batcher', () => {
  const baseState: InvestigationState = {
    hypotheses: [
      { id: 'H1', title: 'Initial hypothesis', status: 'proposed', confidence: 0.4 },
    ],
    causalChain: [],
    verdict: null,
  };

  it('applies RFC 6902 add, replace, array append (/-), and remove with copy-on-write', () => {
    const next = applyJsonPatch(baseState, [
      { op: 'replace', path: '/hypotheses/0/status', value: 'supported' },
      { op: 'replace', path: '/hypotheses/0/confidence', value: 0.94 },
      {
        op: 'add',
        path: '/hypotheses/-',
        value: { id: 'H2', title: 'Noise', status: 'falsified', confidence: 0.1 },
      },
      {
        op: 'add',
        path: '/causalChain/-',
        value: {
          fromUrn: 'urn:a',
          toUrn: 'urn:b',
          relation: 'upstream_502',
          evidenceId: 'ev-91a2',
          verified: true,
        },
      },
      {
        op: 'add',
        path: '/verdict',
        value: {
          summary: 'Pool saturated',
          rootCauseUrn: 'urn:a',
          confidence: 0.94,
          degradedMode: false,
          paveScore: 0.91,
        },
      },
    ]);

    // Original must remain untouched
    expect(baseState.hypotheses).toHaveLength(1);
    expect(baseState.hypotheses[0].status).toBe('proposed');

    expect(next.hypotheses).toHaveLength(2);
    expect(next.hypotheses[0].status).toBe('supported');
    expect(next.hypotheses[0].confidence).toBe(0.94);
    expect(next.hypotheses[1].id).toBe('H2');
    expect(next.causalChain).toHaveLength(1);
    expect(next.verdict?.rootCauseUrn).toBe('urn:a');

    // Copy-on-write preserves untouched branch references
    const patchedOnlyVerdict = applyJsonPatch(next, [
      { op: 'replace', path: '/verdict/confidence', value: 0.99 },
    ]);
    expect(patchedOnlyVerdict.hypotheses).toBe(next.hypotheses);
    expect(patchedOnlyVerdict.causalChain).toBe(next.causalChain);
    expect(patchedOnlyVerdict.verdict).not.toBe(next.verdict);
    expect(patchedOnlyVerdict.verdict?.confidence).toBe(0.99);

    const removed = applyJsonPatch(next, [{ op: 'remove', path: '/hypotheses/1' }]);
    expect(removed.hypotheses).toHaveLength(1);
  });

  it('rejects prototype-pollution pointers without mutating Object.prototype', () => {
    const protoBefore = { ...Object.prototype };

    expect(() =>
      applyJsonPatch(baseState, [{ op: 'add', path: '/__proto__/polluted', value: true }]),
    ).toThrow(/Forbidden JSON Pointer segment "__proto__"/);

    expect(() =>
      applyJsonPatch(baseState, [
        { op: 'add', path: '/hypotheses/0/__proto__/isAdmin', value: true },
      ]),
    ).toThrow(/Forbidden JSON Pointer segment "__proto__"/);

    expect(() =>
      applyJsonPatch(baseState, [
        { op: 'add', path: '/constructor/prototype/evil', value: 'yes' },
      ]),
    ).toThrow(/Forbidden JSON Pointer segment "constructor"/);

    expect(() =>
      applyJsonPatch(baseState, [
        { op: 'replace', path: '/hypotheses/0/prototype/x', value: 1 },
      ]),
    ).toThrow(/Forbidden JSON Pointer segment "prototype"/);

    expect(() =>
      applyJsonPatch(baseState, [
        {
          op: 'add',
          path: '/verdict',
          value: JSON.parse('{"__proto__":{"polluted":true}}'),
        },
      ]),
    ).toThrow(/Forbidden object key "__proto__"/);

    expect(('polluted' in ({} as Record<string, unknown>))).toBe(false);
    expect(('isAdmin' in ({} as Record<string, unknown>))).toBe(false);
    expect(('evil' in ({} as Record<string, unknown>))).toBe(false);
    expect({ ...Object.prototype }).toEqual(protoBefore);
  });

  it('enforces strict RFC 6902 semantics and max operation count', () => {
    // Unknown op
    expect(() =>
      applyJsonPatch(baseState, [{ op: 'merge' as JsonPatchOp['op'], path: '/verdict', value: null }]),
    ).toThrow(/Unsupported JSON Patch operation/);

    // Replace missing target
    expect(() =>
      applyJsonPatch(baseState, [{ op: 'replace', path: '/nonexistent', value: 123 }]),
    ).toThrow(/does not exist/);

    // Remove missing target
    expect(() =>
      applyJsonPatch(baseState, [{ op: 'remove', path: '/nonexistent' }]),
    ).toThrow(/does not exist/);

    // Missing parent
    expect(() =>
      applyJsonPatch(baseState, [{ op: 'add', path: '/missing/child', value: 1 }]),
    ).toThrow(/does not exist/);

    // Out-of-bounds array index
    expect(() =>
      applyJsonPatch(baseState, [{ op: 'replace', path: '/hypotheses/9/confidence', value: 1 }]),
    ).toThrow(/out of bounds/);

    expect(() =>
      applyJsonPatch(baseState, [{ op: 'remove', path: '/hypotheses/5' }]),
    ).toThrow(/out of bounds/);

    // Invalid array index token
    expect(() =>
      applyJsonPatch(baseState, [{ op: 'replace', path: '/hypotheses/01/confidence', value: 0.5 }]),
    ).toThrow(/Invalid array index/);

    // Too many ops
    const tooManyOps: JsonPatchOp[] = Array.from({ length: MAX_PATCH_OPS + 1 }, () => ({
      op: 'replace',
      path: '/hypotheses/0/confidence',
      value: 0.5,
    }));
    expect(() => applyJsonPatch(baseState, tooManyOps)).toThrow(/exceeds maximum/);
  });

  it('coalesces multiple STATE_DELTA events into a single rAF commit and caps pending queue', () => {
    const manual = createManualScheduler();
    const onCommit = vi.fn();

    const batcher = new StateDeltaBatcher<InvestigationState>({
      initialState: baseState,
      onCommit,
      scheduler: manual.scheduler,
    });

    batcher.enqueue([{ op: 'replace', path: '/hypotheses/0/confidence', value: 0.55 }]);
    batcher.enqueue([{ op: 'replace', path: '/hypotheses/0/status', value: 'testing' }]);
    batcher.enqueue([
      { op: 'replace', path: '/hypotheses/0/status', value: 'supported' },
      { op: 'replace', path: '/hypotheses/0/confidence', value: 0.94 },
    ]);

    // Not yet committed until rAF fires, and only 1 frame scheduled
    expect(onCommit).not.toHaveBeenCalled();
    expect(manual.pendingFrames()).toBe(1);
    expect(batcher.getPendingCount()).toBe(4);

    manual.flushFrame();

    expect(onCommit).toHaveBeenCalledTimes(1);
    const [committedState, appliedOps] = onCommit.mock.calls[0];
    expect(appliedOps).toHaveLength(4);
    expect(committedState.hypotheses[0].status).toBe('supported');
    expect(committedState.hypotheses[0].confidence).toBe(0.94);
    expect(batcher.getPendingCount()).toBe(0);

    // Queue cap flushes before growing unbounded
    for (let i = 0; i < MAX_PENDING_DELTAS + 5; i += 1) {
      batcher.enqueue([{ op: 'replace', path: '/hypotheses/0/confidence', value: 0.5 }]);
    }
    expect(batcher.getPendingCount()).toBeLessThanOrEqual(MAX_PENDING_DELTAS);
    expect(onCommit.mock.calls.length).toBeGreaterThanOrEqual(2);
    batcher.dispose();
  });

  it('isolates poisoned patches via onError and recovers on subsequent valid deltas', () => {
    const manual = createManualScheduler();
    const onCommit = vi.fn();
    const onError = vi.fn();

    const batcher = new StateDeltaBatcher<InvestigationState>({
      initialState: baseState,
      onCommit,
      onError,
      scheduler: manual.scheduler,
    });

    const badOps: JsonPatchOp[] = [{ op: 'replace', path: '/missing/field', value: 123 }];
    batcher.enqueue(badOps);

    const stateAfterBad = batcher.flush();
    expect(stateAfterBad).toBe(baseState);
    expect(onCommit).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0]).toBeInstanceOf(Error);
    expect(onError.mock.calls[0][1]).toEqual(badOps);

    // Subsequent valid delta must still commit cleanly.
    batcher.enqueue([{ op: 'replace', path: '/hypotheses/0/status', value: 'supported' }]);
    manual.flushFrame();
    expect(onCommit).toHaveBeenCalledTimes(1);
    expect(batcher.getState().hypotheses[0].status).toBe('supported');
    batcher.dispose();
  });

  it('rethrows patch errors when onError is not provided', () => {
    const manual = createManualScheduler();
    const onCommit = vi.fn();
    const batcher = new StateDeltaBatcher<InvestigationState>({
      initialState: baseState,
      onCommit,
      scheduler: manual.scheduler,
    });

    batcher.enqueue([{ op: 'replace', path: '/does-not-exist', value: 1 }]);
    expect(() => batcher.flush()).toThrow(/does not exist/);
    expect(batcher.getState()).toBe(baseState);
    expect(onCommit).not.toHaveBeenCalled();
    batcher.dispose();
  });

  it('clamps non-positive maxPending to 1 and falls back for non-finite values', () => {
    for (const rawMax of [0, -5, 0.7]) {
      const manual = createManualScheduler();
      const onCommit = vi.fn();
      const batcher = new StateDeltaBatcher<InvestigationState>({
        initialState: baseState,
        onCommit,
        scheduler: manual.scheduler,
        maxPending: rawMax,
      });

      batcher.enqueue([
        { op: 'replace', path: '/hypotheses/0/confidence', value: 0.2 },
        { op: 'replace', path: '/hypotheses/0/confidence', value: 0.8 },
      ]);
      // Clamped maxPending=1 flushes sequentially in bounded chunks without dropping ops.
      expect(batcher.getPendingCount()).toBe(1);
      expect(onCommit).toHaveBeenCalledTimes(1);
      expect(onCommit.mock.calls[0][0].hypotheses[0].confidence).toBe(0.2);
      manual.flushFrame();
      expect(onCommit).toHaveBeenCalledTimes(2);
      expect(batcher.getState().hypotheses[0].confidence).toBe(0.8);
      batcher.dispose();
    }

    for (const nonFinite of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const manual = createManualScheduler();
      const onCommit = vi.fn();
      const batcher = new StateDeltaBatcher<InvestigationState>({
        initialState: baseState,
        onCommit,
        scheduler: manual.scheduler,
        maxPending: nonFinite,
      });

      const ops: JsonPatchOp[] = Array.from({ length: 3 }, () => ({
        op: 'replace',
        path: '/hypotheses/0/confidence',
        value: 0.6,
      }));
      batcher.enqueue(ops);
      expect(batcher.getPendingCount()).toBe(3);
      batcher.flush();
      expect(onCommit).toHaveBeenCalledTimes(1);
      batcher.dispose();
    }
  });

  it('preserves all ops in exact order when ops.length exceeds maxPending', () => {
    const manual = createManualScheduler();
    const committedValues: number[] = [];
    const onCommit = vi.fn((_next: InvestigationState, applied: JsonPatchOp[]) => {
      for (const op of applied) {
        if ('value' in op && typeof op.value === 'number') {
          committedValues.push(op.value);
        }
      }
    });
    const onError = vi.fn();

    const batcher = new StateDeltaBatcher<InvestigationState>({
      initialState: baseState,
      onCommit,
      onError,
      scheduler: manual.scheduler,
      maxPending: 3,
    });

    // Seed 1 pending op first, then enqueue 7 ops (total 8 > maxPending 3).
    batcher.enqueue([{ op: 'replace', path: '/hypotheses/0/confidence', value: 0 }]);
    const ops: JsonPatchOp[] = Array.from({ length: 7 }, (_, idx) => ({
      op: 'replace',
      path: '/hypotheses/0/confidence',
      value: idx + 1,
    }));
    batcher.enqueue(ops);

    expect(onError).not.toHaveBeenCalled();
    expect(batcher.getPendingCount()).toBe(1);
    manual.flushFrame();

    expect(committedValues).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
    expect(batcher.getState().hypotheses[0].confidence).toBe(7);
    expect(batcher.getPendingCount()).toBe(0);
    batcher.dispose();
  });

  it('reports an error and stops chunked enqueue when an earlier chunk fails', () => {
    const manual = createManualScheduler();
    const onCommit = vi.fn();
    const onError = vi.fn();

    const batcher = new StateDeltaBatcher<InvestigationState>({
      initialState: baseState,
      onCommit,
      onError,
      scheduler: manual.scheduler,
      maxPending: 2,
    });

    const ops: JsonPatchOp[] = [
      { op: 'replace', path: '/hypotheses/0/confidence', value: 0.1 },
      { op: 'replace', path: '/does-not-exist', value: 0.2 },
      { op: 'replace', path: '/hypotheses/0/confidence', value: 0.3 },
      { op: 'replace', path: '/hypotheses/0/confidence', value: 0.4 },
    ];
    batcher.enqueue(ops);

    expect(onError).toHaveBeenCalledTimes(1);
    expect(onCommit).not.toHaveBeenCalled();
    expect(batcher.getPendingCount()).toBe(0);
    expect(manual.pendingFrames()).toBe(0);
    batcher.dispose();
  });

  it('invokes onError (or throws when unset) when enqueue exceeds MAX_SINGLE_ENQUEUE_OPS', () => {
    const oversizedOps: JsonPatchOp[] = Array.from(
      { length: MAX_SINGLE_ENQUEUE_OPS + 1 },
      () => ({
        op: 'replace',
        path: '/hypotheses/0/confidence',
        value: 0.5,
      }),
    );

    const manual = createManualScheduler();
    const onCommit = vi.fn();
    const onError = vi.fn();
    const withErrorHandler = new StateDeltaBatcher<InvestigationState>({
      initialState: baseState,
      onCommit,
      onError,
      scheduler: manual.scheduler,
    });

    withErrorHandler.enqueue(oversizedOps);
    expect(onCommit).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0]).toBeInstanceOf(Error);
    expect((onError.mock.calls[0][0] as Error).message).toContain(
      `Batcher enqueue exceeded maximum of ${MAX_SINGLE_ENQUEUE_OPS} ops`,
    );
    expect(onError.mock.calls[0][1]).toHaveLength(MAX_SINGLE_ENQUEUE_OPS + 1);
    expect(withErrorHandler.getPendingCount()).toBe(0);
    withErrorHandler.dispose();

    const withoutErrorHandler = new StateDeltaBatcher<InvestigationState>({
      initialState: baseState,
      onCommit,
      scheduler: manual.scheduler,
    });
    expect(() => withoutErrorHandler.enqueue(oversizedOps)).toThrow(
      `Batcher enqueue exceeded maximum of ${MAX_SINGLE_ENQUEUE_OPS} ops`,
    );
    withoutErrorHandler.dispose();
  });

  it('parses SSE frames including id for Last-Event-ID resume', () => {
    const frames = parseSseChunk(
      'id: 4\ndata: {"type":"STATE_DELTA","delta":[]}\n\nid: 5\ndata: {"type":"RUN_FINISHED"}\n\n',
    );
    expect(frames).toHaveLength(2);
    expect(frames[0].id).toBe('4');
    expect(frames[1].id).toBe('5');
  });

  describe('IntermindAgUiClient.connectSse', () => {
    afterEach(() => {
      vi.unstubAllGlobals();
    });

    it('consumes live RUN_STARTED + STATE_DELTA + RUN_FINISHED frames via mocked EventSource and passes lastEventId on reconnect', async () => {
      const createdUrls: string[] = [];
      let closedCount = 0;

      class MockEventSource {
        static instances: MockEventSource[] = [];
        readonly url: string;
        private listeners = new Map<string, Array<(ev: Event) => void>>();
        onmessage: ((ev: MessageEvent) => void) | null = null;
        onerror: ((ev: Event) => void) | null = null;

        constructor(url: string) {
          this.url = url;
          createdUrls.push(url);
          MockEventSource.instances.push(this);
        }

        addEventListener(type: string, listener: EventListener) {
          const list = this.listeners.get(type) ?? [];
          list.push(listener as (ev: Event) => void);
          this.listeners.set(type, list);
        }

        emitMessage(data: unknown, lastEventId?: string) {
          const ev = {
            data: JSON.stringify(data),
            lastEventId: lastEventId ?? '',
          } as MessageEvent;
          const handlers = this.listeners.get('message') ?? [];
          if (handlers.length > 0) {
            for (const fn of handlers) fn(ev as unknown as Event);
          } else {
            this.onmessage?.(ev);
          }
        }

        close() {
          closedCount += 1;
        }
      }

      vi.stubGlobal('EventSource', MockEventSource as unknown as typeof EventSource);

      const states: InvestigationState[] = [];
      const onComplete = vi.fn();
      const onError = vi.fn();

      const client = new IntermindAgUiClient(
        { hypotheses: [], causalChain: [], verdict: null },
        {
          onState: (next) => states.push(next),
          onComplete,
          onError,
        },
      );

      const connectPromise = client.connectSse({
        url: 'http://harness.test/api/v1/investigations/INC-2041/stream',
        body: { threadId: 'thr_1', runId: 'run_1', messages: [] },
        lastEventId: '2',
        transport: 'eventsource',
      });

      const es = MockEventSource.instances[0];
      expect(es).toBeDefined();
      expect(createdUrls[0]).toContain('lastEventId=2');

      es.emitMessage({ type: EventType.RUN_STARTED, threadId: 'thr_1', runId: 'run_1' }, '3');
      es.emitMessage(
        {
          type: EventType.STATE_DELTA,
          delta: [
            {
              op: 'add',
              path: '/hypotheses/-',
              value: {
                id: 'H1',
                title: 'Live SSE hypothesis',
                status: 'supported',
                confidence: 0.96,
              },
            },
            {
              op: 'replace',
              path: '/verdict',
              value: {
                summary: 'Live SSE verdict delivered',
                rootCauseUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
                confidence: 0.96,
                degradedMode: false,
                paveScore: 0.93,
              },
            },
          ],
        },
        '4',
      );
      es.emitMessage({ type: EventType.RUN_FINISHED, threadId: 'thr_1', runId: 'run_1' }, '5');

      const ok = await connectPromise;
      expect(ok).toBe(true);
      expect(onError).not.toHaveBeenCalled();
      expect(onComplete).toHaveBeenCalledTimes(1);
      expect(closedCount).toBe(1);
      expect(client.getLastEventId()).toBe('5');

      const latest = states[states.length - 1];
      expect(latest.hypotheses).toHaveLength(1);
      expect(latest.hypotheses[0].title).toBe('Live SSE hypothesis');
      expect(latest.verdict?.summary).toBe('Live SSE verdict delivered');

      client.close();
      client.dispose();
    });

    it('rejects prototype-pollution STATE_DELTA frames received over EventSource without mutating Object.prototype', async () => {
      class MaliciousEventSource {
        static latest: MaliciousEventSource | null = null;
        private listeners = new Map<string, Array<(ev: Event) => void>>();

        constructor() {
          MaliciousEventSource.latest = this;
        }

        addEventListener(type: string, listener: EventListener) {
          const list = this.listeners.get(type) ?? [];
          list.push(listener as (ev: Event) => void);
          this.listeners.set(type, list);
        }

        emit(data: unknown, lastEventId?: string) {
          const ev = { data: JSON.stringify(data), lastEventId: lastEventId ?? '' } as unknown as Event;
          for (const fn of this.listeners.get('message') ?? []) fn(ev);
        }

        close() {}
      }

      vi.stubGlobal('EventSource', MaliciousEventSource as unknown as typeof EventSource);

      const onError = vi.fn();
      const client = new IntermindAgUiClient(baseState, {
        onState: vi.fn(),
        onError,
      });

      const promise = client.connectSse({
        url: 'http://harness.test/api/v1/investigations/INC-2041/stream',
        body: { threadId: 'thr_sec', runId: 'run_sec', messages: [] },
        transport: 'eventsource',
      });

      const es = MaliciousEventSource.latest!;
      es.emit(
        {
          type: EventType.STATE_DELTA,
          delta: [{ op: 'add', path: '/__proto__/polluted', value: true }],
        },
        '1',
      );
      es.emit({ type: EventType.RUN_FINISHED, threadId: 'thr_sec', runId: 'run_sec' }, '2');

      const ok = await promise;
      expect(ok).toBe(false);
      expect(onError).toHaveBeenCalledTimes(1);
      expect(onError.mock.calls[0][0].message).toMatch(/Forbidden JSON Pointer segment "__proto__"/);
      expect(('polluted' in ({} as Record<string, unknown>))).toBe(false);

      client.dispose();
    });

    it('consumes CRLF-delimited POST SSE stream with Last-Event-ID header and flushes trailing frame', async () => {
      const encoder = new TextEncoder();
      const payload = [
        `id: 1\r\ndata: ${JSON.stringify({ type: EventType.RUN_STARTED, threadId: 't1', runId: 'r1' })}\r\n\r\n`,
        `id: 2\r\ndata: ${JSON.stringify({
          type: EventType.STATE_DELTA,
          delta: [{ op: 'replace', path: '/hypotheses/0/confidence', value: 0.99 }],
        })}\r\n\r\n`,
        `id: 3\ndata: ${JSON.stringify({ type: EventType.RUN_FINISHED, threadId: 't1', runId: 'r1' })}`,
      ];
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          for (const chunk of payload) {
            controller.enqueue(encoder.encode(chunk));
          }
          controller.close();
        },
      });

      const fetchMock = vi.fn().mockResolvedValue(
        new Response(stream, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        }),
      );
      vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

      const committed: InvestigationState[] = [];
      const onComplete = vi.fn();
      const client = new IntermindAgUiClient(baseState, {
        onState: (s) => committed.push(s),
        onComplete,
      });

      const ok = await client.connectSse({
        url: 'http://harness.test/api/v1/investigations/INC-2041/stream',
        body: { threadId: 't1', runId: 'r1', messages: [] },
        lastEventId: '0',
      });

      expect(ok).toBe(true);
      expect(onComplete).toHaveBeenCalledTimes(1);
      expect(client.getLastEventId()).toBe('3');
      expect(committed[committed.length - 1].hypotheses[0].confidence).toBe(0.99);
      expect(fetchMock).toHaveBeenCalledWith(
        'http://harness.test/api/v1/investigations/INC-2041/stream',
        expect.objectContaining({
          method: 'POST',
          headers: expect.objectContaining({
            Accept: 'text/event-stream',
            'Last-Event-ID': '0',
          }),
        }),
      );

      client.dispose();
    });
  });
});
