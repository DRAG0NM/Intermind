import { StateDeltaBatcher } from './batcher';
import {
  EventType,
  type AgUiEnvelope,
  type InvestigationState,
  type TnrInterruptPayload,
  type ToolTraceStep,
} from './types';

const EVENT_COUNT_THROTTLE_MS = 80;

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
}

export interface ParsedSseFrame {
  id?: string;
  data: string;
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

  constructor(initialState: InvestigationState, callbacks: AgUiClientCallbacks) {
    this.callbacks = callbacks;
    this.batcher = new StateDeltaBatcher<InvestigationState>({
      initialState,
      onCommit: (nextState) => {
        this.callbacks.onState(nextState);
      },
    });
  }

  getLastEventId(): string | undefined {
    return this.lastEventId;
  }

  processEnvelope(envelope: AgUiEnvelope): void {
    this.lastEventId = String(envelope.seq);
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
      this.flushEventCountEmit();
      this.callbacks.onInterrupt?.(event.value as TnrInterruptPayload);
      return;
    }

    if (event.type === EventType.RUN_FINISHED) {
      this.batcher.flush();
      this.flushEventCountEmit();
      this.callbacks.onComplete?.();
    }
  }

  async connectSse(options: ConnectSseOptions): Promise<void> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'text/event-stream',
    };
    const resumeId = options.lastEventId ?? this.lastEventId;
    if (resumeId) {
      headers['Last-Event-ID'] = resumeId;
    }
    if (options.locale) {
      headers['Accept-Language'] = options.locale;
    }

    try {
      const response = await fetch(options.url, {
        method: 'POST',
        headers,
        body: JSON.stringify(options.body),
        signal: options.signal,
      });

      if (!response.ok || !response.body) {
        throw new Error(`AG-UI SSE stream failed with HTTP ${response.status}`);
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const boundary = buffer.lastIndexOf('\n\n');
        if (boundary === -1) continue;
        const complete = buffer.slice(0, boundary + 2);
        buffer = buffer.slice(boundary + 2);

        for (const frame of parseSseChunk(complete)) {
          const parsed = JSON.parse(frame.data) as AgUiEnvelope['event'];
          const seq = frame.id ? Number(frame.id) : this.eventCount + 1;
          this.processEnvelope({ seq, event: parsed });
        }
      }
      this.batcher.flush();
      this.flushEventCountEmit();
      this.callbacks.onComplete?.();
    } catch (err) {
      if ((err as Error).name !== 'AbortError') {
        this.callbacks.onError?.(err as Error);
      }
    }
  }

  reset(initialState: InvestigationState): void {
    this.clearEventCountTimer();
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
    this.clearEventCountTimer();
    this.batcher.dispose();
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
