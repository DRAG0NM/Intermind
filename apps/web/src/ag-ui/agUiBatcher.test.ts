import { describe, expect, it, vi } from 'vitest';
import { applyJsonPatch, MAX_PATCH_OPS } from './jsonPatch';
import { MAX_PENDING_DELTAS, StateDeltaBatcher, type RafScheduler } from './batcher';
import { parseSseChunk } from './client';
import type { InvestigationState, JsonPatchOp } from './types';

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

  it('parses SSE frames including id for Last-Event-ID resume', () => {
    const frames = parseSseChunk(
      'id: 4\ndata: {"type":"STATE_DELTA","delta":[]}\n\nid: 5\ndata: {"type":"RUN_FINISHED"}\n\n',
    );
    expect(frames).toHaveLength(2);
    expect(frames[0].id).toBe('4');
    expect(frames[1].id).toBe('5');
  });
});
