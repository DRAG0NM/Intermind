import { applyJsonPatch } from './jsonPatch';
import type { JsonPatchOp } from './types';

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
  scheduler?: RafScheduler;
}

/**
 * Coalesces high-frequency AG-UI STATE_DELTA (RFC 6902) events into at most
 * one React state commit per animation frame (~16ms).
 */
export class StateDeltaBatcher<T> {
  private state: T;
  private pendingOps: JsonPatchOp[] = [];
  private rafId: number | null = null;
  private readonly onCommit: (nextState: T, appliedOps: JsonPatchOp[]) => void;
  private readonly scheduler: RafScheduler;

  constructor(options: DeltaBatcherOptions<T>) {
    this.state = options.initialState;
    this.onCommit = options.onCommit;
    this.scheduler = options.scheduler ?? defaultScheduler;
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
    this.pendingOps.push(...ops);
    if (this.rafId === null) {
      this.rafId = this.scheduler.request(() => {
        this.rafId = null;
        this.flush();
      });
    }
  }

  flush(): T {
    this.cancelScheduled();
    if (this.pendingOps.length === 0) {
      return this.state;
    }
    const batch = this.pendingOps;
    this.pendingOps = [];
    this.state = applyJsonPatch(this.state, batch);
    this.onCommit(this.state, batch);
    return this.state;
  }

  dispose(): void {
    this.cancelScheduled();
    this.pendingOps = [];
  }

  private cancelScheduled(): void {
    if (this.rafId !== null) {
      this.scheduler.cancel(this.rafId);
      this.rafId = null;
    }
  }
}
