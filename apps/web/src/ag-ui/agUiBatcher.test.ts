import { describe, expect, it, vi } from 'vitest';
import { applyJsonPatch } from './jsonPatch';
import { StateDeltaBatcher, type RafScheduler } from './batcher';
import { parseSseChunk } from './client';
import type { InvestigationState } from './types';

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

  it('applies RFC 6902 add, replace, array append (/-), and remove immutably', () => {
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

    const removed = applyJsonPatch(next, [{ op: 'remove', path: '/hypotheses/1' }]);
    expect(removed.hypotheses).toHaveLength(1);
  });

  it('coalesces multiple STATE_DELTA events into a single rAF commit', () => {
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
