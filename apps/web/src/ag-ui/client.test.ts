import { afterEach, describe, expect, it, vi } from 'vitest';
import { IntermindAgUiClient, MAX_LAST_EVENT_ID_LENGTH, MAX_SSE_BUFFER_BYTES } from './client';
import {
  EventType,
  type InvestigationState,
  type TnrInterruptPayload,
  type ToolTraceStep,
} from './types';

function makeBaseState(): InvestigationState {
  return {
    hypotheses: [{ id: 'H1', title: 'Base hypothesis', status: 'proposed', confidence: 0.4 }],
    causalChain: [],
    verdict: null,
  };
}

function makeChunkedSseResponse(chunks: Uint8Array[]): Response {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
      controller.close();
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  });
}

describe('IntermindAgUiClient hardening', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('parses multi-frame chunked SSE with LF and CRLF boundaries, Last-Event-ID, tool calls, TNR interrupt, and RUN_FINISHED', async () => {
    const encoder = new TextEncoder();
    const interruptPayload: TnrInterruptPayload = {
      txn_id: 'txn-901',
      action: 'rollback_deployment',
      target: 'urn:k8s:prod:checkout/deployment/checkout-api',
      idempotency_key: 'idem-901',
      snapshot_id: 'snap-42',
      observation_window_sec: 120,
    };

    const fullPayload =
      `id: 10\ndata: ${JSON.stringify({ type: EventType.TOOL_CALL_START, toolCallId: 'tc-1', toolCallName: 'query_metrics' })}\n` +
      `\nid: 11\r\ndata: ${JSON.stringify({ type: EventType.TOOL_CALL_END, toolCallId: 'tc-1' })}\r\n\r\n` +
      `id: 12\ndata: ${JSON.stringify({ type: EventType.CUSTOM, name: 'intermind.tnr_interrupt', value: interruptPayload })}\r\n\r\n` +
      `id: 13\ndata: ${JSON.stringify({ type: EventType.RUN_FINISHED, threadId: 'thr-1', runId: 'run-1' })}\n\n`;

    // Split mid-frame and mid-delimiter to exercise streaming buffer reassembly.
    const rawBytes = encoder.encode(fullPayload);
    const chunks: Uint8Array[] = [];
    for (let offset = 0; offset < rawBytes.byteLength; offset += 19) {
      chunks.push(rawBytes.slice(offset, offset + 19));
    }

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(makeChunkedSseResponse(chunks))
      .mockResolvedValueOnce(
        makeChunkedSseResponse([
          encoder.encode(
            `id: 14\ndata: ${JSON.stringify({ type: EventType.RUN_FINISHED, threadId: 'thr-1', runId: 'run-2' })}\n\n`,
          ),
        ]),
      );
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const toolTraces: ToolTraceStep[][] = [];
    const interrupts: TnrInterruptPayload[] = [];
    const eventCounts: number[] = [];
    const onComplete = vi.fn();
    const onError = vi.fn();

    const client = new IntermindAgUiClient(makeBaseState(), {
      onState: vi.fn(),
      onToolTrace: (steps) => toolTraces.push(steps.map((s) => ({ ...s }))),
      onInterrupt: (payload) => interrupts.push(payload),
      onEventCount: (count) => eventCounts.push(count),
      onComplete,
      onError,
    });

    const ok = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-300/stream',
      body: { threadId: 'thr-1', runId: 'run-1' },
    });

    expect(ok).toBe(true);
    expect(onError).not.toHaveBeenCalled();
    expect(onComplete).toHaveBeenCalledTimes(1);
    expect(client.getLastEventId()).toBe('13');

    expect(toolTraces).toHaveLength(2);
    expect(toolTraces[0]).toEqual([{ id: 'tc-1', name: 'query_metrics', status: 'running' }]);
    expect(toolTraces[1]).toHaveLength(1);
    expect(toolTraces[1][0].id).toBe('tc-1');
    expect(toolTraces[1][0].status).toBe('completed');
    expect(toolTraces[1][0].durationMs).toBeGreaterThanOrEqual(120);

    expect(interrupts).toEqual([interruptPayload]);
    expect(eventCounts[eventCounts.length - 1]).toBe(4);

    // Reconnect automatically forwards Last-Event-ID from the prior stream.
    const reconnectOk = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-300/stream',
      body: { threadId: 'thr-1', runId: 'run-2' },
    });

    expect(reconnectOk).toBe(true);
    expect(client.getLastEventId()).toBe('14');
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      'http://harness.test/api/v1/investigations/INC-300/stream',
      expect.objectContaining({
        headers: expect.objectContaining({
          'Last-Event-ID': '13',
        }),
      }),
    );

    client.dispose();
  });

  it('fails cleanly via onError when an unterminated SSE stream exceeds MAX_SSE_BUFFER_BYTES', async () => {
    const chunkSize = 1024 * 1024; // 1 MiB per chunk
    const maxChunks = 6; // exceeds 4 MiB without any \n\n boundary
    let emitted = 0;
    let canceled = false;
    const filler = new Uint8Array(chunkSize).fill(0x61); // 'a'

    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (emitted === 0) {
          controller.enqueue(new TextEncoder().encode('data: '));
        }
        if (emitted < maxChunks) {
          emitted += 1;
          controller.enqueue(filler);
          return;
        }
        controller.close();
      },
      cancel() {
        canceled = true;
      },
    });

    const fetchMock = vi.fn().mockResolvedValue(
      new Response(stream, {
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const onError = vi.fn();
    const onComplete = vi.fn();
    const client = new IntermindAgUiClient(makeBaseState(), {
      onState: vi.fn(),
      onError,
      onComplete,
    });

    const ok = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-OOM/stream',
      body: { threadId: 'thr-oom', runId: 'run-oom' },
    });

    expect(ok).toBe(false);
    expect(onComplete).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0].message).toContain(String(MAX_SSE_BUFFER_BYTES));
    expect(canceled).toBe(true);
    expect(emitted).toBeLessThan(maxChunks);

    client.dispose();
  });

  it('fails cleanly when trailing unterminated data after a valid frame exceeds MAX_SSE_BUFFER_BYTES', async () => {
    const encoder = new TextEncoder();
    const validFrame = encoder.encode(
      `id: 1\ndata: ${JSON.stringify({ type: EventType.TOOL_CALL_START, toolCallId: 'tc-ok', toolCallName: 'ping' })}\n\n`,
    );
    const oversizedTail = new Uint8Array(MAX_SSE_BUFFER_BYTES + 128).fill(0x78); // 'x'
    let canceled = false;

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const combined = new Uint8Array(validFrame.byteLength + oversizedTail.byteLength);
        combined.set(validFrame, 0);
        combined.set(oversizedTail, validFrame.byteLength);
        controller.enqueue(combined);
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

    const onError = vi.fn();
    const onComplete = vi.fn();
    const onToolTrace = vi.fn();
    const client = new IntermindAgUiClient(makeBaseState(), {
      onState: vi.fn(),
      onToolTrace,
      onError,
      onComplete,
    });

    const ok = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-TAIL/stream',
      body: { threadId: 'thr-tail', runId: 'run-tail' },
    });

    expect(ok).toBe(false);
    expect(onComplete).not.toHaveBeenCalled();
    expect(onToolTrace).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0].message).toContain(String(MAX_SSE_BUFFER_BYTES));
    expect(canceled).toBe(true);

    client.dispose();
  });

  it('rejects a single oversized SSE frame containing a \\n\\n boundary before decoding', async () => {
    const encoder = new TextEncoder();
    const prefix = encoder.encode('id: 1\ndata: {"type":"STATE_DELTA","delta":[],"pad":"');
    const suffix = encoder.encode('"}\n\n');
    const padLen = MAX_SSE_BUFFER_BYTES + 1 - prefix.byteLength - suffix.byteLength;
    const singleChunk = new Uint8Array(prefix.byteLength + padLen + suffix.byteLength);
    singleChunk.set(prefix, 0);
    singleChunk.fill(0x61, prefix.byteLength, prefix.byteLength + padLen);
    singleChunk.set(suffix, prefix.byteLength + padLen);
    let canceled = false;

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(singleChunk);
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

    const onState = vi.fn();
    const onError = vi.fn();
    const onComplete = vi.fn();
    const client = new IntermindAgUiClient(makeBaseState(), {
      onState,
      onError,
      onComplete,
    });

    const ok = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-SINGLE-FRAME/stream',
      body: { threadId: 'thr-sf', runId: 'run-sf' },
    });

    expect(ok).toBe(false);
    expect(onState).not.toHaveBeenCalled();
    expect(onComplete).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0].message).toContain(String(MAX_SSE_BUFFER_BYTES));
    expect(canceled).toBe(true);

    client.dispose();
  });

  it('rejects multi-chunk SSE payload summing over MAX_SSE_BUFFER_BYTES even when terminated by \\n\\n', async () => {
    const encoder = new TextEncoder();
    const firstChunkSize = Math.floor(MAX_SSE_BUFFER_BYTES / 2) + 512;
    const firstChunk = new Uint8Array(firstChunkSize).fill(0x61);
    firstChunk.set(encoder.encode('id: 1\ndata: {"pad":"'), 0);

    const secondSuffix = encoder.encode('"}\n\n');
    const secondChunkSize = Math.floor(MAX_SSE_BUFFER_BYTES / 2) + 512;
    const secondChunk = new Uint8Array(secondChunkSize).fill(0x62);
    secondChunk.set(secondSuffix, secondChunkSize - secondSuffix.byteLength);

    let chunkIdx = 0;
    let canceled = false;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (chunkIdx === 0) {
          chunkIdx += 1;
          controller.enqueue(firstChunk);
          return;
        }
        if (chunkIdx === 1) {
          chunkIdx += 1;
          controller.enqueue(secondChunk);
        }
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

    const onState = vi.fn();
    const onError = vi.fn();
    const onComplete = vi.fn();
    const client = new IntermindAgUiClient(makeBaseState(), {
      onState,
      onError,
      onComplete,
    });

    const ok = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-TWO-CHUNK-FRAME/stream',
      body: { threadId: 'thr-2c', runId: 'run-2c' },
    });

    expect(ok).toBe(false);
    expect(onState).not.toHaveBeenCalled();
    expect(onComplete).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0].message).toContain(String(MAX_SSE_BUFFER_BYTES));
    expect(canceled).toBe(true);

    client.dispose();
  });

  it('abortActiveStream cleanly aborts active AbortController, closes EventSource, and clears eventCountTimer', async () => {
    vi.useFakeTimers();

    // 1. Verify fetch AbortController + throttled eventCountTimer cleanup
    let capturedSignal: AbortSignal | undefined;
    const fetchMock = vi.fn((_url: string, init?: RequestInit) => {
      capturedSignal = init?.signal ?? undefined;
      return new Promise<Response>((_resolve, reject) => {
        capturedSignal?.addEventListener(
          'abort',
          () => reject(Object.assign(new Error('Aborted'), { name: 'AbortError' })),
          { once: true },
        );
      });
    });
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const onEventCount = vi.fn();
    const onError = vi.fn();
    const onComplete = vi.fn();
    const client = new IntermindAgUiClient(makeBaseState(), {
      onState: vi.fn(),
      onEventCount,
      onError,
      onComplete,
    });

    const pendingFetch = client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-ABORT/stream',
      body: { threadId: 'thr-a', runId: 'run-a' },
    });

    // Trigger a throttled eventCountTimer via processEnvelope
    client.processEnvelope({
      seq: 1,
      event: { type: EventType.RUN_STARTED, threadId: 'thr-a', runId: 'run-a' },
    });
    expect(vi.getTimerCount()).toBe(1);
    expect(capturedSignal?.aborted).toBe(false);

    client.abortActiveStream();

    expect(capturedSignal?.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);

    const fetchOk = await pendingFetch;
    expect(fetchOk).toBe(false);
    expect(onError).not.toHaveBeenCalled();
    expect(onComplete).not.toHaveBeenCalled();

    vi.advanceTimersByTime(500);
    expect(onEventCount).not.toHaveBeenCalled();

    // 2. Verify EventSource close + timer cleanup
    let esClosed = 0;
    class MockEventSource {
      addEventListener() {}
      close() {
        esClosed += 1;
      }
    }
    vi.stubGlobal('EventSource', MockEventSource as unknown as typeof EventSource);

    const pendingEs = client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-ES-ABORT/stream',
      body: { threadId: 'thr-b', runId: 'run-b' },
      transport: 'eventsource',
    });

    client.processEnvelope({
      seq: 2,
      event: { type: EventType.RUN_STARTED, threadId: 'thr-b', runId: 'run-b' },
    });
    expect(vi.getTimerCount()).toBe(1);

    client.abortActiveStream();

    expect(esClosed).toBeGreaterThanOrEqual(1);
    expect(vi.getTimerCount()).toBe(0);

    const esOk = await pendingEs;
    expect(esOk).toBe(false);

    vi.advanceTimersByTime(500);
    expect(onEventCount).not.toHaveBeenCalled();

    client.dispose();
  });

  it('does not store or forward CRLF, control-char, or oversized SSE id values in Last-Event-ID', async () => {
    const encoder = new TextEncoder();
    const oversizedId = 'a'.repeat(MAX_LAST_EVENT_ID_LENGTH + 44);
    const crlfId = '12\r\nX-Injected: evil';
    const nulId = '13\x00evil';

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        makeChunkedSseResponse([
          encoder.encode(
            `id: 7\ndata: ${JSON.stringify({ type: EventType.RUN_STARTED, threadId: 't', runId: 'r1' })}\n\n` +
              `id: ${nulId}\ndata: ${JSON.stringify({ type: EventType.TOOL_CALL_START, toolCallId: 'tc-1', toolCallName: 'ping' })}\n\n` +
              `id: ${oversizedId}\ndata: ${JSON.stringify({ type: EventType.RUN_FINISHED, threadId: 't', runId: 'r1' })}\n\n`,
          ),
        ]),
      )
      .mockResolvedValueOnce(
        makeChunkedSseResponse([
          encoder.encode(
            `id: 8\ndata: ${JSON.stringify({ type: EventType.RUN_FINISHED, threadId: 't', runId: 'r2' })}\n\n`,
          ),
        ]),
      )
      .mockResolvedValueOnce(
        makeChunkedSseResponse([
          encoder.encode(
            `id: 9\ndata: ${JSON.stringify({ type: EventType.RUN_FINISHED, threadId: 't', runId: 'r3' })}\n\n`,
          ),
        ]),
      );
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const client = new IntermindAgUiClient(makeBaseState(), {
      onState: vi.fn(),
    });

    // Adversarial SSE ids must not overwrite the last valid id ("7").
    await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-HDR/stream',
      body: { threadId: 't', runId: 'r1' },
    });
    expect(client.getLastEventId()).toBe('7');

    // Direct processEnvelope with CRLF id must also be rejected.
    client.processEnvelope(
      { seq: 99, event: { type: EventType.RUN_STARTED, threadId: 't', runId: 'r2' } },
      crlfId,
    );
    expect(client.getLastEventId()).toBe('7');

    // Reconnect forwards only the clean last valid id ("7").
    await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-HDR/stream',
      body: { threadId: 't', runId: 'r2' },
    });
    const secondHeaders = fetchMock.mock.calls[1][1]?.headers as Record<string, string>;
    expect(secondHeaders['Last-Event-ID']).toBe('7');

    // Explicit adversarial lastEventId option must be omitted from request headers.
    await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-HDR/stream',
      body: { threadId: 't', runId: 'r3' },
      lastEventId: crlfId,
    });
    const thirdHeaders = fetchMock.mock.calls[2][1]?.headers as Record<string, string>;
    expect(thirdHeaders['Last-Event-ID']).toBeUndefined();

    // EventSource transport must also omit adversarial lastEventId from URL query string.
    const capturedUrls: string[] = [];
    class MockEventSource {
      constructor(url: string) {
        capturedUrls.push(url);
      }
      addEventListener() {}
      close() {}
    }
    vi.stubGlobal('EventSource', MockEventSource as unknown as typeof EventSource);
    const pendingEs = client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-HDR/stream',
      body: { threadId: 't', runId: 'r4' },
      lastEventId: oversizedId,
      transport: 'eventsource',
    });
    expect(capturedUrls[0]).toBe('http://harness.test/api/v1/investigations/INC-HDR/stream');
    client.abortActiveStream();
    await pendingEs;

    client.dispose();
  });

  it('aborts stream, invokes onError, and NEVER invokes onComplete on poisoned STATE_DELTA during async rAF flush (M4-06)', async () => {
    vi.useFakeTimers();
    const rafCallbacks: FrameRequestCallback[] = [];
    vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => {
      rafCallbacks.push(cb);
      return rafCallbacks.length;
    });
    vi.stubGlobal('cancelAnimationFrame', vi.fn());

    const encoder = new TextEncoder();
    const streamRef: { controller: ReadableStreamDefaultController<Uint8Array> | null } = {
      controller: null,
    };
    let canceled = false;
    let capturedSignal: AbortSignal | undefined;

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        streamRef.controller = controller;
        controller.enqueue(
          encoder.encode(
            `id: 1\ndata: ${JSON.stringify({
              type: EventType.STATE_DELTA,
              delta: [{ op: 'add', path: '/__proto__/polluted', value: true }],
            })}\n\n`,
          ),
        );
      },
      cancel() {
        canceled = true;
      },
    });

    const fetchMock = vi.fn((_url: string, init?: RequestInit) => {
      capturedSignal = init?.signal ?? undefined;
      return Promise.resolve(
        new Response(stream, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        }),
      );
    });
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const onError = vi.fn();
    const onComplete = vi.fn();
    const client = new IntermindAgUiClient(makeBaseState(), {
      onState: vi.fn(),
      onError,
      onComplete,
    });

    const pending = client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-POISON-RAF/stream',
      body: { threadId: 'thr-poison', runId: 'run-poison' },
    });

    // Wait for the first frame to be read and enqueue the rAF flush (or hidden-tab timer).
    await vi.advanceTimersByTimeAsync(0);
    // Fire queued rAF callback (or timer fallback in non-window environments).
    if (rafCallbacks.length > 0) {
      const cb = rafCallbacks.shift()!;
      cb(performance.now());
    } else {
      await vi.advanceTimersByTimeAsync(200);
    }

    // Attempt to send RUN_FINISHED after poisoned delta failed.
    try {
      streamRef.controller?.enqueue(
        encoder.encode(
          `id: 2\ndata: ${JSON.stringify({
            type: EventType.RUN_FINISHED,
            threadId: 'thr-poison',
            runId: 'run-poison',
          })}\n\n`,
        ),
      );
      streamRef.controller?.close();
    } catch {
      // Expected if stream was already canceled by onError handler.
    }

    const ok = await pending;
    expect(ok).toBe(false);
    expect(capturedSignal?.aborted).toBe(true);
    expect(canceled).toBe(true);
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0].message).toMatch(/Forbidden JSON Pointer segment|__proto__/);
    expect(onComplete).not.toHaveBeenCalled();

    client.dispose();
  });

  it('invokes onError and suppresses onComplete when poisoned STATE_DELTA fails during synchronous EOF flush (M4-06)', async () => {
    const encoder = new TextEncoder();
    const stream = makeChunkedSseResponse([
      encoder.encode(
        `id: 1\ndata: ${JSON.stringify({
          type: EventType.STATE_DELTA,
          delta: [{ op: 'test', path: '/verdict', value: 'non-matching-value' }],
        })}\n\n`,
      ),
    ]);

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(stream) as unknown as typeof fetch,
    );

    const onError = vi.fn();
    const onComplete = vi.fn();
    const client = new IntermindAgUiClient(makeBaseState(), {
      onState: vi.fn(),
      onError,
      onComplete,
    });

    const ok = await client.connectSse({
      url: 'http://harness.test/api/v1/investigations/INC-POISON-EOF/stream',
      body: { threadId: 'thr-eof', runId: 'run-eof' },
    });

    expect(ok).toBe(false);
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0].message).toContain('JSON Patch test failed');
    expect(onComplete).not.toHaveBeenCalled();

    client.dispose();
  });
});
