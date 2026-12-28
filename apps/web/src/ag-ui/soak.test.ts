import { afterEach, describe, expect, it, vi } from 'vitest';
import { StateDeltaBatcher, type RafScheduler } from './batcher';
import { IntermindAgUiClient } from './client';
import { EventType, type CausalEdge, type InvestigationState, type JsonPatchOp } from './types';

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

function makeInitialState(label = 'base'): InvestigationState {
  return {
    hypotheses: [{ id: 'H1', title: `Initial ${label}`, status: 'proposed', confidence: 0 }],
    causalChain: [],
    verdict: null,
  };
}

describe('AG-UI frontend stability soak tests', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('enqueues 2,000 sequential RFC 6902 patch ops across batches exceeding maxPending with exact order and bounded queue', () => {
    const TOTAL_OPS = 2_000;
    const MAX_PENDING = 120;
    const manual = createManualScheduler();

    const committedEvidenceIds: string[] = [];
    let maxObservedPending = 0;

    const onError = vi.fn();
    const onCommit = vi.fn((_next: InvestigationState, appliedOps: JsonPatchOp[]) => {
      for (const op of appliedOps) {
        if (op.op === 'add' && op.path === '/causalChain/-' && op.value && typeof op.value === 'object') {
          committedEvidenceIds.push((op.value as CausalEdge).evidenceId);
        }
      }
    });

    const batcher = new StateDeltaBatcher<InvestigationState>({
      initialState: makeInitialState('soak-2000'),
      onCommit,
      onError,
      scheduler: manual.scheduler,
      maxPending: MAX_PENDING,
    });

    // Mix small batches, boundary batches, and batches larger than maxPending (120).
    const batchSizes = [1, 17, 150, 250, 53, 121, 300, 119, 120, 400];
    let seq = 0;
    let sizeIdx = 0;

    while (seq < TOTAL_OPS) {
      const remaining = TOTAL_OPS - seq;
      const take = Math.min(remaining, batchSizes[sizeIdx % batchSizes.length]);
      sizeIdx += 1;

      const ops: JsonPatchOp[] = [];
      for (let j = 0; j < take; j += 1) {
        const current = seq++;
        const edge: CausalEdge = {
          fromUrn: `urn:svc:${current}`,
          toUrn: `urn:svc:${current + 1}`,
          relation: 'calls',
          evidenceId: `ev-${current}`,
          verified: true,
        };
        ops.push({ op: 'add', path: '/causalChain/-', value: edge });
      }

      batcher.enqueue(ops);
      const pending = batcher.getPendingCount();
      if (pending > maxObservedPending) {
        maxObservedPending = pending;
      }
      expect(pending).toBeLessThanOrEqual(MAX_PENDING);
    }

    // Drain any remaining scheduled frame(s).
    while (manual.pendingFrames() > 0) {
      manual.flushFrame();
    }

    expect(onError).not.toHaveBeenCalled();
    expect(batcher.getPendingCount()).toBe(0);
    expect(maxObservedPending).toBeLessThanOrEqual(MAX_PENDING);

    const expectedIds = Array.from({ length: TOTAL_OPS }, (_, idx) => `ev-${idx}`);
    expect(committedEvidenceIds).toHaveLength(TOTAL_OPS);
    expect(committedEvidenceIds).toEqual(expectedIds);

    const finalState = batcher.getState();
    expect(finalState.causalChain).toHaveLength(TOTAL_OPS);
    expect(finalState.causalChain.map((edge) => edge.evidenceId)).toEqual(expectedIds);
    expect(finalState.causalChain[0].fromUrn).toBe('urn:svc:0');
    expect(finalState.causalChain[TOTAL_OPS - 1].toUrn).toBe(`urn:svc:${TOTAL_OPS}`);
    expect(onCommit.mock.calls.length).toBeGreaterThanOrEqual(Math.ceil(TOTAL_OPS / MAX_PENDING));

    batcher.dispose();
  });

  it('survives 25 rapid connect -> partial SSE -> abort/reset -> reconnect cycles without unhandled rejections or leaked state', async () => {
    const CYCLES = 25;
    const encoder = new TextEncoder();
    const unhandledRejections: unknown[] = [];
    const onUnhandledRejection = (reason: unknown) => {
      unhandledRejections.push(reason);
    };
    process.on('unhandledRejection', onUnhandledRejection);

    const activeControllers: ReadableStreamDefaultController<Uint8Array>[] = [];
    const fetchMock = vi.fn((_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as { runId?: string };
      const runId = body.runId ?? 'unknown';
      const isFinal = runId === 'run-final';

      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          activeControllers.push(controller);
          if (isFinal) {
            controller.enqueue(
              encoder.encode(
                `id: 100\ndata: ${JSON.stringify({ type: EventType.RUN_STARTED, threadId: 'thr-soak', runId })}\n\n` +
                  `id: 101\ndata: ${JSON.stringify({
                    type: EventType.STATE_SNAPSHOT,
                    snapshot: {
                      hypotheses: [
                        { id: 'H-FINAL', title: 'Clean final hypothesis', status: 'supported', confidence: 0.99 },
                      ],
                      causalChain: [
                        {
                          fromUrn: 'urn:final:a',
                          toUrn: 'urn:final:b',
                          relation: 'root_cause',
                          evidenceId: 'ev-final',
                          verified: true,
                        },
                      ],
                      verdict: {
                        summary: 'Final run completed cleanly',
                        rootCauseUrn: 'urn:final:a',
                        confidence: 0.99,
                        degradedMode: false,
                      },
                    },
                  })}\n\n` +
                  `id: 102\ndata: ${JSON.stringify({ type: EventType.RUN_FINISHED, threadId: 'thr-soak', runId })}\n\n`,
              ),
            );
            controller.close();
          } else {
            // Deliver a partial SSE frame (no terminator yet) plus one complete stale delta.
            controller.enqueue(
              encoder.encode(
                `id: 1\ndata: ${JSON.stringify({
                  type: EventType.STATE_DELTA,
                  delta: [
                    {
                      op: 'add',
                      path: '/hypotheses/-',
                      value: {
                        id: `H-STALE-${runId}`,
                        title: `Stale ${runId}`,
                        status: 'testing',
                        confidence: 0.1,
                      },
                    },
                  ],
                })}\n\n` +
                  `id: 2\ndata: {"type":"STATE_DELTA","delta":[{"op":"replace"`,
              ),
            );
          }
        },
      });

      return Promise.resolve(
        new Response(stream, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        }),
      );
    });
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    try {
      let latestState: InvestigationState = makeInitialState('cycle-0');
      const onError = vi.fn();
      const onComplete = vi.fn();
      const client = new IntermindAgUiClient(latestState, {
        onState: (next) => {
          latestState = next;
        },
        onError,
        onComplete,
      });

      for (let i = 0; i < CYCLES; i += 1) {
        const pending = client.connectSse({
          url: `http://harness.test/api/v1/investigations/INC-SOAK-${i}/stream`,
          body: { threadId: 'thr-soak', runId: `stale-${i}` },
        });
        await Promise.resolve();
        await Promise.resolve();
        if (i % 2 === 0) {
          client.abortActiveStream();
        }
        client.reset(makeInitialState(`cycle-${i + 1}`));
        const ok = await pending;
        expect(ok).toBe(false);
        expect(client.getLastEventId()).toBeUndefined();
      }

      // Close any leftover mock stream controllers quietly.
      for (const ctrl of activeControllers) {
        try {
          ctrl.close();
        } catch {
          // Already closed or canceled.
        }
      }

      const finalOk = await client.connectSse({
        url: 'http://harness.test/api/v1/investigations/INC-SOAK-FINAL/stream',
        body: { threadId: 'thr-soak', runId: 'run-final' },
      });

      expect(finalOk).toBe(true);
      expect(onError).not.toHaveBeenCalled();
      expect(onComplete).toHaveBeenCalledTimes(1);
      expect(client.getLastEventId()).toBe('102');
      expect(latestState.hypotheses).toHaveLength(1);
      expect(latestState.hypotheses[0].id).toBe('H-FINAL');
      expect(latestState.hypotheses.some((h) => h.id.startsWith('H-STALE-'))).toBe(false);
      expect(latestState.causalChain).toHaveLength(1);
      expect(latestState.causalChain[0].evidenceId).toBe('ev-final');
      expect(latestState.verdict?.summary).toBe('Final run completed cleanly');

      // Allow microtasks to settle before verifying zero unhandled rejections.
      await new Promise((resolve) => setTimeout(resolve, 10));
      expect(unhandledRejections).toEqual([]);

      client.dispose();
    } finally {
      process.off('unhandledRejection', onUnhandledRejection);
    }
  });

  it('handles interleaved STATE_SNAPSHOT, STATE_DELTA, and poisoned patch recovery via reset()', async () => {
    const encoder = new TextEncoder();
    const states: InvestigationState[] = [];
    const onError = vi.fn();
    const onComplete = vi.fn();

    const makeSseResponse = (frames: string[]) =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            for (const frame of frames) {
              controller.enqueue(encoder.encode(frame));
            }
            controller.close();
          },
        }),
        { status: 200, headers: { 'content-type': 'text/event-stream' } },
      );

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        makeSseResponse([
          `id: 1\ndata: ${JSON.stringify({
            type: EventType.STATE_SNAPSHOT,
            snapshot: {
              hypotheses: [{ id: 'H-S1', title: 'Snap 1', status: 'proposed', confidence: 0.2 }],
              causalChain: [],
              verdict: null,
            },
          })}\n\n`,
          `id: 2\ndata: ${JSON.stringify({
            type: EventType.STATE_DELTA,
            delta: [{ op: 'replace', path: '/hypotheses/0/confidence', value: 0.5 }],
          })}\n\n`,
          `id: 3\ndata: ${JSON.stringify({
            type: EventType.STATE_SNAPSHOT,
            snapshot: {
              hypotheses: [{ id: 'H-S2', title: 'Snap 2', status: 'testing', confidence: 0.7 }],
              causalChain: [],
              verdict: null,
            },
          })}\n\n`,
          // Poisoned patch targeting nonexistent path — must trigger onError and suppress onComplete.
          `id: 4\ndata: ${JSON.stringify({
            type: EventType.STATE_DELTA,
            delta: [{ op: 'replace', path: '/hypotheses/99/confidence', value: 0.99 }],
          })}\n\n`,
          `id: 5\ndata: ${JSON.stringify({
            type: EventType.RUN_FINISHED,
            threadId: 'thr-poison',
            runId: 'run-poison',
          })}\n\n`,
        ]),
      )
      .mockResolvedValueOnce(
        makeSseResponse([
          `id: 10\ndata: ${JSON.stringify({
            type: EventType.STATE_SNAPSHOT,
            snapshot: {
              hypotheses: [{ id: 'H-REC', title: 'Recovered', status: 'proposed', confidence: 0.3 }],
              causalChain: [],
              verdict: null,
            },
          })}\n\n`,
          `id: 11\ndata: ${JSON.stringify({
            type: EventType.STATE_DELTA,
            delta: [
              { op: 'replace', path: '/hypotheses/0/status', value: 'supported' },
              { op: 'replace', path: '/hypotheses/0/confidence', value: 0.95 },
              {
                op: 'replace',
                path: '/verdict',
                value: {
                  summary: 'Recovered cleanly after reset',
                  rootCauseUrn: 'urn:recovered',
                  confidence: 0.95,
                  degradedMode: false,
                },
              },
            ],
          })}\n\n`,
          `id: 12\ndata: ${JSON.stringify({
            type: EventType.RUN_FINISHED,
            threadId: 'thr-recover',
            runId: 'run-recover',
          })}\n\n`,
        ]),
      );
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const client = new IntermindAgUiClient(makeInitialState('interleaved'), {
      onState: (s) => states.push(s),
      onError,
      onComplete,
    });

    const poisonedOk = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-POISON/stream',
      body: { threadId: 'thr-poison', runId: 'run-poison' },
    });

    expect(poisonedOk).toBe(false);
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0].message).toMatch(/out of bounds/i);
    expect(onComplete).not.toHaveBeenCalled();

    // Events processed after a failed stream before reset() must be ignored.
    client.processEnvelope({
      seq: 99,
      event: { type: EventType.RUN_FINISHED, threadId: 'thr-poison', runId: 'run-poison' },
    });
    expect(onComplete).not.toHaveBeenCalled();

    // Reset clears failed flag and lets a subsequent valid stream complete cleanly.
    client.reset(makeInitialState('post-reset'));
    expect(client.getLastEventId()).toBeUndefined();

    const recoveredOk = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-RECOVER/stream',
      body: { threadId: 'thr-recover', runId: 'run-recover' },
    });

    expect(recoveredOk).toBe(true);
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onComplete).toHaveBeenCalledTimes(1);
    expect(client.getLastEventId()).toBe('12');

    const finalState = states[states.length - 1];
    expect(finalState.hypotheses).toEqual([
      { id: 'H-REC', title: 'Recovered', status: 'supported', confidence: 0.95 },
    ]);
    expect(finalState.verdict?.summary).toBe('Recovered cleanly after reset');
    expect(finalState.verdict?.rootCauseUrn).toBe('urn:recovered');

    client.dispose();
  });
});
