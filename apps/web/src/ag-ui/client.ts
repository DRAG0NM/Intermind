import { clearAuthSession, isAuthenticated } from '../shared/auth';
import { StateDeltaBatcher } from './batcher';
import {
  EventType,
  type AgUiEnvelope,
  type InvestigationState,
  type TnrInterruptPayload,
  type ToolTraceStep,
} from './types';

const EVENT_COUNT_THROTTLE_MS = 80;
export const MAX_SSE_BUFFER_BYTES = 4 * 1024 * 1024; // 4 MiB
export const MAX_LAST_EVENT_ID_LENGTH = 256;

// Reject CR/LF/NUL and other C0/DEL control characters to prevent header injection.
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;

export function sanitizeLastEventId(raw: string | undefined): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_LAST_EVENT_ID_LENGTH) {
    return undefined;
  }
  if (CONTROL_CHARS_RE.test(trimmed)) {
    return undefined;
  }
  return trimmed;
}

const NAMED_AG_UI_EVENTS: readonly string[] = [
  EventType.RUN_STARTED,
  EventType.RUN_FINISHED,
  EventType.STATE_SNAPSHOT,
  EventType.STATE_DELTA,
  EventType.TOOL_CALL_START,
  EventType.TOOL_CALL_ARGS,
  EventType.TOOL_CALL_END,
  EventType.CUSTOM,
];

export interface AgUiClientCallbacks {
  onState: (state: InvestigationState) => void;
  onToolTrace?: (steps: ToolTraceStep[]) => void;
  onInterrupt?: (payload: TnrInterruptPayload) => void;
  onEventCount?: (count: number) => void;
  onComplete?: () => void;
  onError?: (err: Error) => void;
}

export interface ConnectSseOptions {
  url: string;
  body: Record<string, unknown>;
  lastEventId?: string;
  signal?: AbortSignal;
  locale?: string;
  headers?: Record<string, string>;
  transport?: 'auto' | 'fetch' | 'eventsource';
  eventSourceFactory?: (url: string) => EventSource;
}

export interface ParsedSseFrame {
  id?: string;
  data: string;
}

function findLastSseBoundary(buffer: string): { index: number; length: number } {
  const lfIdx = buffer.lastIndexOf('\n\n');
  const crlfIdx = buffer.lastIndexOf('\r\n\r\n');
  if (crlfIdx > lfIdx) {
    return { index: crlfIdx, length: 4 };
  }
  return { index: lfIdx, length: 2 };
}

function appendLastEventIdParam(url: string, lastEventId: string): string {
  try {
    const parsed = new URL(url, typeof window !== 'undefined' ? window.location.origin : 'http://localhost');
    parsed.searchParams.set('lastEventId', lastEventId);
    return url.startsWith('http://') || url.startsWith('https://')
      ? parsed.toString()
      : `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    const sep = url.includes('?') ? '&' : '?';
    return `${url}${sep}lastEventId=${encodeURIComponent(lastEventId)}`;
  }
}

export function parseSseChunk(rawChunk: string): ParsedSseFrame[] {
  const frames: ParsedSseFrame[] = [];
  const blocks = rawChunk.split(/\r?\n\r?\n/);
  for (const block of blocks) {
    const trimmed = block.trim();
    if (!trimmed) continue;
    let id: string | undefined;
    const dataLines: string[] = [];
    for (const line of trimmed.split(/\r?\n/)) {
      if (line.startsWith('id:')) {
        id = line.slice(3).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trim());
      }
    }
    if (dataLines.length > 0) {
      frames.push({ id, data: dataLines.join('\n') });
    }
  }
  return frames;
}

export class IntermindAgUiClient {
  private readonly batcher: StateDeltaBatcher<InvestigationState>;
  private readonly callbacks: AgUiClientCallbacks;
  private lastEventId: string | undefined;
  private eventCount = 0;
  private lastEmittedEventCount = -1;
  private eventCountTimer: ReturnType<typeof setTimeout> | null = null;
  private toolSteps: ToolTraceStep[] = [];
  private toolStartTimes = new Map<string, number>();
  private activeAbortController: AbortController | null = null;
  private activeEventSource: EventSource | null = null;
  private activeReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  private completedCurrentStream = false;
  private streamFailed = false;

  constructor(initialState: InvestigationState, callbacks: AgUiClientCallbacks) {
    this.callbacks = callbacks;
    this.batcher = new StateDeltaBatcher<InvestigationState>({
      initialState,
      onCommit: (nextState) => {
        this.callbacks.onState(nextState);
      },
      onError: (err) => {
        this.handleBatcherError(err);
      },
    });
  }

  getLastEventId(): string | undefined {
    return this.lastEventId;
  }

  processEnvelope(envelope: AgUiEnvelope, rawId?: string): void {
    if (this.streamFailed) {
      return;
    }
    if (rawId && rawId.length > 0) {
      const safeId = sanitizeLastEventId(rawId);
      if (safeId !== undefined) {
        this.lastEventId = safeId;
      }
    } else {
      this.lastEventId = sanitizeLastEventId(String(envelope.seq));
    }
    this.eventCount += 1;
    this.scheduleEventCountEmit();

    const event = envelope.event;
    if (event.type === EventType.STATE_SNAPSHOT) {
      this.batcher.setSnapshot(event.snapshot as InvestigationState);
      return;
    }

    if (event.type === EventType.STATE_DELTA) {
      if ('delta' in event && Array.isArray(event.delta)) {
        this.batcher.enqueue(event.delta);
      }
      return;
    }

    if (event.type === EventType.TOOL_CALL_START) {
      const toolCallId = String(event.toolCallId);
      const toolCallName = String(event.toolCallName);
      this.toolStartTimes.set(toolCallId, Date.now());
      this.toolSteps = [
        ...this.toolSteps,
        { id: toolCallId, name: toolCallName, status: 'running' },
      ];
      this.callbacks.onToolTrace?.(this.toolSteps);
      return;
    }

    if (event.type === EventType.TOOL_CALL_END) {
      const toolCallId = String(event.toolCallId);
      const startedAt = this.toolStartTimes.get(toolCallId);
      const elapsed = startedAt ? Math.max(120, Date.now() - startedAt) : undefined;
      this.toolSteps = this.toolSteps.map((step) =>
        step.id === toolCallId
          ? { ...step, status: 'completed', durationMs: step.durationMs ?? elapsed }
          : step,
      );
      this.callbacks.onToolTrace?.(this.toolSteps);
      return;
    }

    if (event.type === EventType.CUSTOM && event.name === 'intermind.tnr_interrupt') {
      this.batcher.flush();
      if (this.streamFailed) {
        return;
      }
      this.flushEventCountEmit();
      this.callbacks.onInterrupt?.(event.value as TnrInterruptPayload);
      return;
    }

    if (event.type === EventType.RUN_FINISHED) {
      this.batcher.flush();
      if (this.streamFailed) {
        return;
      }
      this.flushEventCountEmit();
      this.completedCurrentStream = true;
      this.callbacks.onComplete?.();
    }
  }

  async connectSse(options: ConnectSseOptions): Promise<boolean> {
    this.abortActiveStream();
    this.completedCurrentStream = false;
    this.streamFailed = false;

    const controller = new AbortController();
    this.activeAbortController = controller;

    const onExternalAbort = () => controller.abort();
    if (options.signal) {
      if (options.signal.aborted) {
        this.activeAbortController = null;
        return false;
      }
      options.signal.addEventListener('abort', onExternalAbort, { once: true });
    }

    const resumeId = sanitizeLastEventId(options.lastEventId ?? this.lastEventId);
    const requestedTransport = options.transport ?? 'auto';
    const hasFetch = typeof globalThis.fetch === 'function';
    const hasEventSource =
      typeof options.eventSourceFactory === 'function' ||
      typeof globalThis.EventSource === 'function';

    try {
      if (requestedTransport === 'eventsource' || (requestedTransport === 'auto' && !hasFetch && hasEventSource)) {
        return await this.connectViaEventSource(options, controller.signal, resumeId);
      }
      if (!hasFetch) {
        this.callbacks.onError?.(new Error('AG-UI SSE transport unavailable: neither fetch nor EventSource is defined'));
        return false;
      }
      return await this.connectViaFetch(options, controller.signal, resumeId);
    } finally {
      if (options.signal) {
        options.signal.removeEventListener('abort', onExternalAbort);
      }
      if (this.activeAbortController === controller) {
        this.activeAbortController = null;
      }
    }
  }

  private handleSseFrame(data: string, rawId?: string): void {
    const parsed = JSON.parse(data) as AgUiEnvelope['event'] | null;
    if (!parsed || typeof parsed !== 'object' || typeof parsed.type !== 'string') {
      throw new Error('Malformed AG-UI SSE event payload');
    }
    const parsedId = rawId ? Number(rawId) : NaN;
    const seq = Number.isFinite(parsedId) ? parsedId : this.eventCount + 1;
    this.processEnvelope({ seq, event: parsed }, rawId);
  }

  private async connectViaFetch(
    options: ConnectSseOptions,
    signal: AbortSignal,
    resumeId: string | undefined,
  ): Promise<boolean> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'text/event-stream',
      ...(options.headers ?? {}),
    };
    const safeResumeId = sanitizeLastEventId(resumeId);
    if (safeResumeId) {
      headers['Last-Event-ID'] = safeResumeId;
    }
    if (options.locale) {
      headers['Accept-Language'] = options.locale;
    }

    try {
      const response = await fetch(options.url, {
        method: 'POST',
        headers,
        body: JSON.stringify(options.body),
        signal,
      });

      if (response.status === 401 && isAuthenticated()) {
        clearAuthSession();
      }
      if (!response.ok || !response.body) {
        throw new Error(`AG-UI SSE stream failed with HTTP ${response.status}`);
      }

      const reader = response.body.getReader();
      this.activeReader = reader;
      const decoder = new TextDecoder();
      const encoder = new TextEncoder();
      let buffer = '';
      let bufferBytes = 0;

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done || this.streamFailed || signal.aborted) break;
          bufferBytes += value ? value.byteLength : 0;
          if (bufferBytes > MAX_SSE_BUFFER_BYTES) {
            return await this.failOversizedSseBuffer(reader);
          }
          buffer += decoder.decode(value, { stream: true });
          const boundary = findLastSseBoundary(buffer);
          if (boundary.index === -1) {
            continue;
          }
          const complete = buffer.slice(0, boundary.index + boundary.length);
          buffer = buffer.slice(boundary.index + boundary.length);
          bufferBytes = buffer.length > 0 ? encoder.encode(buffer).byteLength : 0;

          if (bufferBytes > MAX_SSE_BUFFER_BYTES) {
            return await this.failOversizedSseBuffer(reader);
          }

          for (const frame of parseSseChunk(complete)) {
            try {
              this.handleSseFrame(frame.data, frame.id);
            } catch (frameErr) {
              this.callbacks.onError?.(
                frameErr instanceof Error ? frameErr : new Error(String(frameErr)),
              );
              continue;
            }
            if (this.streamFailed || signal.aborted) {
              return false;
            }
          }
        }
      } finally {
        if (this.activeReader === reader) {
          this.activeReader = null;
        }
        try {
          reader.releaseLock();
        } catch {
          // Ignore releaseLock errors when the stream is already closed or canceled.
        }
      }

      if (this.streamFailed || signal.aborted) {
        return false;
      }

      buffer += decoder.decode();
      if (buffer.trim()) {
        for (const frame of parseSseChunk(buffer)) {
          try {
            this.handleSseFrame(frame.data, frame.id);
          } catch (frameErr) {
            this.callbacks.onError?.(
              frameErr instanceof Error ? frameErr : new Error(String(frameErr)),
            );
            continue;
          }
          if (this.streamFailed || signal.aborted) {
            return false;
          }
        }
      }

      if (this.streamFailed || signal.aborted) {
        return false;
      }

      this.batcher.flush();
      if (this.streamFailed || signal.aborted) {
        return false;
      }
      this.flushEventCountEmit();
      if (!this.completedCurrentStream) {
        this.completedCurrentStream = true;
        this.callbacks.onComplete?.();
      }
      return true;
    } catch (err) {
      if (!this.streamFailed && (err as Error)?.name !== 'AbortError' && !signal.aborted) {
        this.callbacks.onError?.(err instanceof Error ? err : new Error(String(err)));
      }
      return false;
    }
  }

  private connectViaEventSource(
    options: ConnectSseOptions,
    signal: AbortSignal,
    resumeId: string | undefined,
  ): Promise<boolean> {
    const safeResumeId = sanitizeLastEventId(resumeId);
    const targetUrl = safeResumeId ? appendLastEventIdParam(options.url, safeResumeId) : options.url;

    return new Promise<boolean>((resolve) => {
      let settled = false;
      let es: EventSource;

      const finish = (ok: boolean, error?: Error) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        if (this.activeEventSource === es) {
          this.activeEventSource = null;
        }
        try {
          es.close();
        } catch {
          // Ignore close errors from mocked or already-closed EventSource instances.
        }
        if (error && !signal.aborted) {
          this.callbacks.onError?.(error);
        }
        resolve(ok);
      };

      const onAbort = () => {
        this.batcher.cancel();
        this.clearEventCountTimer();
        finish(false);
      };

      const onMessage = (event: MessageEvent) => {
        if (settled || signal.aborted) return;
        try {
          const rawId =
            typeof event.lastEventId === 'string' && event.lastEventId.length > 0
              ? event.lastEventId
              : undefined;
          this.handleSseFrame(String(event.data), rawId);
          if (this.completedCurrentStream) {
            finish(true);
          }
        } catch (err) {
          finish(false, err instanceof Error ? err : new Error(String(err)));
        }
      };

      const onError = () => {
        if (settled || signal.aborted) return;
        if (this.completedCurrentStream) {
          finish(true);
          return;
        }
        finish(false, new Error(`AG-UI EventSource stream failed for ${targetUrl}`));
      };

      try {
        es = options.eventSourceFactory
          ? options.eventSourceFactory(targetUrl)
          : new globalThis.EventSource(targetUrl);
      } catch (err) {
        if (!signal.aborted) {
          this.callbacks.onError?.(err instanceof Error ? err : new Error(String(err)));
        }
        resolve(false);
        return;
      }

      this.activeEventSource = es;
      signal.addEventListener('abort', onAbort, { once: true });

      if (typeof es.addEventListener === 'function') {
        es.addEventListener('message', onMessage as EventListener);
        es.addEventListener('error', onError);
        for (const eventName of NAMED_AG_UI_EVENTS) {
          es.addEventListener(eventName, onMessage as EventListener);
        }
      } else {
        es.onmessage = onMessage;
        es.onerror = onError;
      }
    });
  }

  close(): void {
    this.abortActiveStream();
    this.clearEventCountTimer();
    this.batcher.cancel();
  }

  reset(initialState: InvestigationState): void {
    this.abortActiveStream();
    this.clearEventCountTimer();
    this.completedCurrentStream = false;
    this.streamFailed = false;
    this.eventCount = 0;
    this.lastEmittedEventCount = 0;
    this.lastEventId = undefined;
    this.toolSteps = [];
    this.toolStartTimes.clear();
    this.batcher.setSnapshot(initialState);
    this.callbacks.onToolTrace?.([]);
    this.callbacks.onEventCount?.(0);
  }

  dispose(): void {
    this.close();
    this.batcher.dispose();
  }

  abortActiveStream(): void {
    this.clearEventCountTimer();
    if (this.activeReader) {
      const reader = this.activeReader;
      this.activeReader = null;
      void reader.cancel('AG-UI stream aborted').catch(() => {});
    }
    if (this.activeAbortController) {
      this.activeAbortController.abort();
      this.activeAbortController = null;
    }
    if (this.activeEventSource) {
      try {
        this.activeEventSource.close();
      } catch {
        // Ignore close errors.
      }
      this.activeEventSource = null;
    }
  }

  private handleBatcherError(err: unknown): void {
    if (this.streamFailed) {
      return;
    }
    this.streamFailed = true;
    this.batcher.cancel();
    this.abortActiveStream();
    this.callbacks.onError?.(err instanceof Error ? err : new Error(String(err)));
  }

  private async failOversizedSseBuffer(
    reader: ReadableStreamDefaultReader<Uint8Array>,
  ): Promise<false> {
    const err = new Error(
      `AG-UI SSE buffer exceeded ${MAX_SSE_BUFFER_BYTES} bytes`,
    );
    if (this.activeReader === reader) {
      this.activeReader = null;
    }
    await reader.cancel(err.message).catch(() => {});
    this.streamFailed = true;
    this.abortActiveStream();
    this.callbacks.onError?.(err);
    return false;
  }

  private scheduleEventCountEmit(): void {
    if (!this.callbacks.onEventCount) return;
    if (this.eventCountTimer !== null) return;
    this.eventCountTimer = setTimeout(() => {
      this.eventCountTimer = null;
      this.flushEventCountEmit();
    }, EVENT_COUNT_THROTTLE_MS);
  }

  private flushEventCountEmit(): void {
    this.clearEventCountTimer();
    if (!this.callbacks.onEventCount) return;
    if (this.lastEmittedEventCount === this.eventCount) return;
    this.lastEmittedEventCount = this.eventCount;
    this.callbacks.onEventCount(this.eventCount);
  }

  private clearEventCountTimer(): void {
    if (this.eventCountTimer !== null) {
      clearTimeout(this.eventCountTimer);
      this.eventCountTimer = null;
    }
  }
}
