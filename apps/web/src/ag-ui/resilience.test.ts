import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  clearAuthSession,
  getAuthHeaders,
  isAuthenticated,
  setAuthSession,
} from '../shared/auth';
import { IntermindAgUiClient, MAX_LAST_EVENT_ID_LENGTH, MAX_SSE_BUFFER_BYTES } from './client';
import { EventType, type InvestigationState, type ToolTraceStep } from './types';

function makeInitialState(): InvestigationState {
  return {
    hypotheses: [{ id: 'H1', title: 'Initial hypothesis', status: 'proposed', confidence: 0.3 }],
    causalChain: [],
    verdict: null,
  };
}

function makeSseResponse(chunks: Uint8Array[], status = 200): Response {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
      controller.close();
    },
  });
  return new Response(stream, {
    status,
    headers: { 'content-type': 'text/event-stream' },
  });
}

describe('ag-ui SSE resilience suite (v1.34.0)', () => {
  afterEach(() => {
    clearAuthSession();
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('preserves sanitized Last-Event-ID across disconnects and rejects CRLF/control/oversized IDs', async () => {
    const encoder = new TextEncoder();
    const fetchMock = vi
      .fn()
      // First connection emits valid id 41, then adversarial ids (embedded NUL & oversized), then terminates abruptly.
      .mockResolvedValueOnce(
        makeSseResponse([
          encoder.encode(
            `id: 41\ndata: ${JSON.stringify({ type: EventType.RUN_STARTED, threadId: 't1', runId: 'r1' })}\n\n` +
              `id: 42\x00evil\ndata: ${JSON.stringify({ type: EventType.TOOL_CALL_START, toolCallId: 'tc-bad', toolCallName: 'noop' })}\n\n` +
              `id: ${'x'.repeat(MAX_LAST_EVENT_ID_LENGTH + 10)}\ndata: ${JSON.stringify({ type: EventType.TOOL_CALL_END, toolCallId: 'tc-bad' })}\n\n`,
          ),
        ]),
      )
      // Second connection (reconnect) MUST send Last-Event-ID: 41.
      .mockResolvedValueOnce(
        makeSseResponse([
          encoder.encode(
            `id: 43\ndata: ${JSON.stringify({ type: EventType.RUN_FINISHED, threadId: 't1', runId: 'r1' })}\n\n`,
          ),
        ]),
      );
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const client = new IntermindAgUiClient(makeInitialState(), {
      onState: vi.fn(),
    });

    await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-RECON/stream',
      body: { threadId: 't1', runId: 'r1' },
    });
    expect(client.getLastEventId()).toBe('41');

    // Direct CRLF injection in rawId must be rejected without clobbering "41".
    client.processEnvelope(
      { seq: 99, event: { type: EventType.RUN_STARTED, threadId: 't1', runId: 'r1' } },
      '42\r\nX-Injected: yes',
    );
    expect(client.getLastEventId()).toBe('41');

    const ok = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-RECON/stream',
      body: { threadId: 't1', runId: 'r1' },
    });
    expect(ok).toBe(true);
    expect(client.getLastEventId()).toBe('43');

    const reconnectHeaders = fetchMock.mock.calls[1][1]?.headers as Record<string, string>;
    expect(reconnectHeaders['Last-Event-ID']).toBe('41');

    client.dispose();
  });

  it('surfaces malformed JSON and non-object SSE frames via onError without freezing subsequent frames', async () => {
    const encoder = new TextEncoder();
    const payload =
      `id: 1\ndata: {corrupt-json\n\n` +
      `id: 2\ndata: null\n\n` +
      `id: 3\ndata: ${JSON.stringify({ type: EventType.TOOL_CALL_START, toolCallId: 'tc-after', toolCallName: 'fetch_logs' })}\n\n` +
      `id: 4\ndata: ${JSON.stringify({ type: EventType.RUN_FINISHED, threadId: 't2', runId: 'r2' })}\n\n`;

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(makeSseResponse([encoder.encode(payload)])) as unknown as typeof fetch,
    );

    const toolTraces: ToolTraceStep[][] = [];
    const onError = vi.fn();
    const onComplete = vi.fn();
    const client = new IntermindAgUiClient(makeInitialState(), {
      onState: vi.fn(),
      onToolTrace: (steps) => toolTraces.push(steps.map((s) => ({ ...s }))),
      onError,
      onComplete,
    });

    const ok = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-CORRUPT/stream',
      body: { threadId: 't2', runId: 'r2' },
    });

    expect(ok).toBe(true);
    expect(onError).toHaveBeenCalledTimes(2);
    expect(toolTraces).toHaveLength(1);
    expect(toolTraces[0][0]).toEqual({
      id: 'tc-after',
      name: 'fetch_logs',
      status: 'running',
    });
    expect(onComplete).toHaveBeenCalledTimes(1);
    expect(client.getLastEventId()).toBe('4');

    client.dispose();
  });

  it('clears auth session cleanly when SSE endpoint returns HTTP 401', async () => {
    setAuthSession({ token: 'sse-expiring-token-123', actorRole: 'operator' });
    expect(isAuthenticated()).toBe(true);

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response('Unauthorized', { status: 401 }),
      ) as unknown as typeof fetch,
    );

    const onError = vi.fn();
    const onComplete = vi.fn();
    const client = new IntermindAgUiClient(makeInitialState(), {
      onState: vi.fn(),
      onError,
      onComplete,
    });

    const ok = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-401/stream',
      body: { threadId: 't3', runId: 'r3' },
      headers: getAuthHeaders(),
    });

    expect(ok).toBe(false);
    expect(isAuthenticated()).toBe(false);
    expect(getAuthHeaders()).toEqual({});
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0].message).toContain('401');
    expect(onComplete).not.toHaveBeenCalled();

    client.dispose();
  });

  it('aborts oversized single SSE frame exceeding 4 MiB cap before JSON.parse is invoked', async () => {
    const encoder = new TextEncoder();
    const prefix = encoder.encode('id: 1\ndata: {"type":"STATE_DELTA","delta":[],"pad":"');
    const suffix = encoder.encode('"}\n\n');
    const padLength = MAX_SSE_BUFFER_BYTES + 1 - prefix.byteLength - suffix.byteLength;
    const oversizedFrame = new Uint8Array(prefix.byteLength + padLength + suffix.byteLength);
    oversizedFrame.set(prefix, 0);
    oversizedFrame.fill(0x61, prefix.byteLength, prefix.byteLength + padLength);
    oversizedFrame.set(suffix, prefix.byteLength + padLength);

    let canceled = false;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(oversizedFrame);
      },
      cancel() {
        canceled = true;
      },
    });

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(stream, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        }),
      ) as unknown as typeof fetch,
    );

    const jsonParseSpy = vi.spyOn(JSON, 'parse');
    const onError = vi.fn();
    const onComplete = vi.fn();
    const client = new IntermindAgUiClient(makeInitialState(), {
      onState: vi.fn(),
      onError,
      onComplete,
    });

    const ok = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-4MIB/stream',
      body: { threadId: 't4', runId: 'r4' },
    });

    expect(ok).toBe(false);
    expect(canceled).toBe(true);
    expect(jsonParseSpy).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0].message).toContain(String(MAX_SSE_BUFFER_BYTES));
    expect(onComplete).not.toHaveBeenCalled();

    client.dispose();
  });

  it('cancels all pending timers cleanly on close() and dispose() (zero leaked timers)', async () => {
    vi.useFakeTimers();

    // Simulate hidden tab so StateDeltaBatcher schedules a fallback setTimeout timer too.
    const originalHidden = Object.getOwnPropertyDescriptor(document, 'hidden');
    Object.defineProperty(document, 'hidden', { value: true, configurable: true });

    try {
      const fetchMock = vi.fn((_url: string, init?: RequestInit) => {
        const signal = init?.signal;
        return new Promise<Response>((_resolve, reject) => {
          signal?.addEventListener(
            'abort',
            () => reject(Object.assign(new Error('Aborted'), { name: 'AbortError' })),
            { once: true },
          );
        });
      });
      vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

      const onEventCount = vi.fn();
      const onState = vi.fn();
      const client = new IntermindAgUiClient(makeInitialState(), {
        onState,
        onEventCount,
      });

      const pending = client.connectSse({
        url: 'http://harness.test/api/v1/investigations/INC-TIMER/stream',
        body: { threadId: 't5', runId: 'r5' },
      });

      // Trigger both eventCount throttle timer AND batcher hidden-tab fallback timer.
      client.processEnvelope({
        seq: 1,
        event: {
          type: EventType.STATE_DELTA,
          delta: [{ op: 'replace', path: '/hypotheses/0/confidence', value: 0.9 }],
        },
      });
      expect(vi.getTimerCount()).toBeGreaterThanOrEqual(2);

      client.close();
      expect(vi.getTimerCount()).toBe(0);

      const ok = await pending;
      expect(ok).toBe(false);

      // Advance well past throttle/fallback windows — no stale callbacks may fire.
      await vi.advanceTimersByTimeAsync(1_000);
      expect(onEventCount).not.toHaveBeenCalled();
      expect(onState).not.toHaveBeenCalled();

      client.dispose();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      if (originalHidden) {
        Object.defineProperty(document, 'hidden', originalHidden);
      } else {
        Object.defineProperty(document, 'hidden', { value: false, configurable: true });
      }
    }
  });
});
