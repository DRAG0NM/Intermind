import { applyJsonPatch } from './jsonPatch';
import type { JsonPatchOp } from './types';

export const MAX_PENDING_DELTAS = 1000;
const HIDDEN_TAB_FALLBACK_MS = 100;

export interface RafScheduler {
  request: (cb: FrameRequestCallback) => number;
  cancel: (id: number) => void;
}

const defaultScheduler: RafScheduler = {
  request: (cb) =>
    typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function'
      ? window.requestAnimationFrame(cb)
      : Number(setTimeout(() => cb(Date.now()), 16)),
  cancel: (id) => {
    if (typeof window !== 'undefined' && typeof window.cancelAnimationFrame === 'function') {
      window.cancelAnimationFrame(id);
    } else {
      clearTimeout(id);
    }
  },
};

export interface DeltaBatcherOptions<T> {
  initialState: T;
  onCommit: (nextState: T, appliedOps: JsonPatchOp[]) => void;
  onError?: (error: unknown, droppedOps: JsonPatchOp[]) => void;
  scheduler?: RafScheduler;
  maxPending?: number;
}

/**
 * Coalesces high-frequency AG-UI STATE_DELTA (RFC 6902) events into at most
 * one React state commit per animation frame (~16ms), with a bounded queue
 * and timer fallback when the browser tab is hidden.
 */
export class StateDeltaBatcher<T> {
  private state: T;
  private pendingOps: JsonPatchOp[] = [];
  private rafId: number | null = null;
  private fallbackTimerId: ReturnType<typeof setTimeout> | null = null;
  private readonly onCommit: (nextState: T, appliedOps: JsonPatchOp[]) => void;
  private readonly onError?: (error: unknown, droppedOps: JsonPatchOp[]) => void;
  private readonly scheduler: RafScheduler;
  private readonly maxPending: number;
  private readonly onVisibilityChange: (() => void) | null;

  constructor(options: DeltaBatcherOptions<T>) {
    this.state = options.initialState;
    this.onCommit = options.onCommit;
    this.onError = options.onError;
    this.scheduler = options.scheduler ?? defaultScheduler;
    const rawMaxPending = options.maxPending;
    const normalizedMaxPending =
      typeof rawMaxPending === 'number' && Number.isFinite(rawMaxPending)
        ? rawMaxPending
        : MAX_PENDING_DELTAS;
    this.maxPending = Math.max(1, Math.floor(normalizedMaxPending));

    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      this.onVisibilityChange = () => {
        if (!document.hidden && this.pendingOps.length > 0) {
          this.flush();
        }
      };
      document.addEventListener('visibilitychange', this.onVisibilityChange);
    } else {
      this.onVisibilityChange = null;
    }
  }

  getState(): T {
    return this.state;
  }

  getPendingCount(): number {
    return this.pendingOps.length;
  }

  setSnapshot(snapshot: T): void {
    this.cancelScheduled();
    this.pendingOps = [];
    this.state = snapshot;
    this.onCommit(this.state, []);
  }

  enqueue(ops: readonly JsonPatchOp[]): void {
    if (ops.length === 0) return;
    if (this.pendingOps.length + ops.length > this.maxPending) {
      // Flush accumulated ops immediately to keep memory strictly bounded.
      if (this.pendingOps.length > 0) {
        this.flush();
      }
      if (ops.length > this.maxPending) {
        this.pendingOps.push(...ops.slice(ops.length - this.maxPending));
      } else {
        this.pendingOps.push(...ops);
      }
    } else {
      this.pendingOps.push(...ops);
    }

    this.scheduleFlush();
  }

  flush(): T {
    this.cancelScheduled();
    if (this.pendingOps.length === 0) {
      return this.state;
    }
    const batch = this.pendingOps;
    this.pendingOps = [];
    // Apply in chunks matching MAX_PATCH_OPS (500) so large coalesced batches succeed.
    const chunkSize = 500;
    let next = this.state;
    try {
      for (let i = 0; i < batch.length; i += chunkSize) {
        next = applyJsonPatch(next, batch.slice(i, i + chunkSize));
      }
    } catch (err) {
      if (this.onError) {
        this.onError(err, batch);
        return this.state;
      }
      throw err;
    }
    this.state = next;
    this.onCommit(this.state, batch);
    return this.state;
  }

  cancel(): void {
    this.cancelScheduled();
    this.pendingOps = [];
  }

  dispose(): void {
    this.cancel();
    if (
      this.onVisibilityChange &&
      typeof document !== 'undefined' &&
      typeof document.removeEventListener === 'function'
    ) {
      document.removeEventListener('visibilitychange', this.onVisibilityChange);
    }
  }

  private scheduleFlush(): void {
    const isHidden = typeof document !== 'undefined' && document.hidden;
    if (isHidden) {
      if (this.fallbackTimerId === null) {
        this.fallbackTimerId = setTimeout(() => {
          this.fallbackTimerId = null;
          this.flush();
        }, HIDDEN_TAB_FALLBACK_MS);
      }
      return;
    }
    if (this.rafId === null) {
      this.rafId = this.scheduler.request(() => {
        this.rafId = null;
        this.flush();
      });
    }
  }

  private cancelScheduled(): void {
    if (this.rafId !== null) {
      this.scheduler.cancel(this.rafId);
      this.rafId = null;
    }
    if (this.fallbackTimerId !== null) {
      clearTimeout(this.fallbackTimerId);
      this.fallbackTimerId = null;
    }
  }
}
