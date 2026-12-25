/**
 * Zero-dependency Web Vitals telemetry built on native browser `PerformanceObserver`.
 * Captures LCP, CLS, INP, and FID into a bounded in-memory ring buffer with zero
 * external network calls and full SSR / JSDOM safety.
 */

export type WebVitalName = 'LCP' | 'CLS' | 'INP' | 'FID';

export type WebVitalRating = 'good' | 'needs-improvement' | 'poor';

export interface WebVitalMetric {
  name: WebVitalName;
  value: number;
  rating: WebVitalRating;
  timestamp: number;
  delta?: number;
  entryType: string;
}

export type WebVitalReporter = (metric: WebVitalMetric) => void;

export interface WebVitalsObserverOptions {
  /** Maximum number of metric samples retained in the ring buffer (default: 50). */
  maxBufferSize?: number;
  /** Optional callback invoked synchronously whenever a metric sample is recorded. */
  onMetric?: WebVitalReporter;
}

export interface WebVitalsSnapshot {
  metrics: ReadonlyArray<WebVitalMetric>;
  latest: Partial<Record<WebVitalName, WebVitalMetric>>;
  bufferSize: number;
  maxBufferSize: number;
  active: boolean;
}

const DEFAULT_MAX_BUFFER_SIZE = 50;
const MAX_ALLOWED_BUFFER_SIZE = 1000;

const THRESHOLDS: Record<WebVitalName, readonly [good: number, poor: number]> = {
  LCP: [2500, 4000],
  CLS: [0.1, 0.25],
  INP: [200, 500],
  FID: [100, 300],
};

interface LayoutShiftEntry extends PerformanceEntry {
  value?: number;
  hadRecentInput?: boolean;
}

interface FirstInputEntry extends PerformanceEntry {
  processingStart?: number;
}

interface EventTimingEntry extends PerformanceEntry {
  interactionId?: number;
}

interface LargestContentfulPaintEntry extends PerformanceEntry {
  renderTime?: number;
  loadTime?: number;
}

let maxBufferSize = DEFAULT_MAX_BUFFER_SIZE;
let ringBuffer: WebVitalMetric[] = [];
let latestMetrics: Partial<Record<WebVitalName, WebVitalMetric>> = {};
let activeObservers: PerformanceObserver[] = [];
let activeReporter: WebVitalReporter | undefined;
let observerActive = false;
let cumulativeCls = 0;
let worstInp = 0;

export function rateWebVital(name: WebVitalName, value: number): WebVitalRating {
  const [goodLimit, poorLimit] = THRESHOLDS[name];
  if (value <= goodLimit) return 'good';
  if (value <= poorLimit) return 'needs-improvement';
  return 'poor';
}

function pushMetric(
  name: WebVitalName,
  rawValue: number,
  entryType: string,
  delta?: number,
): WebVitalMetric | null {
  if (!Number.isFinite(rawValue) || rawValue < 0) {
    return null;
  }

  const value = name === 'CLS' ? Number(rawValue.toFixed(4)) : Number(rawValue.toFixed(2));
  const hasValidDelta = delta !== undefined && Number.isFinite(delta) && delta >= 0;
  const metric: WebVitalMetric = {
    name,
    value,
    rating: rateWebVital(name, value),
    timestamp: Date.now(),
    entryType,
    ...(hasValidDelta ? { delta: Number(delta.toFixed(4)) } : {}),
  };

  if (ringBuffer.length >= maxBufferSize) {
    ringBuffer.splice(0, ringBuffer.length - maxBufferSize + 1);
  }
  ringBuffer.push(metric);
  latestMetrics[name] = metric;

  if (activeReporter) {
    try {
      activeReporter(metric);
    } catch {
      // Never allow telemetry consumers to break application execution.
    }
  }

  return metric;
}

function isEntryTypeSupported(entryType: string): boolean {
  if (typeof PerformanceObserver === 'undefined') {
    return false;
  }
  const supported = PerformanceObserver.supportedEntryTypes;
  if (!Array.isArray(supported)) {
    // Allow custom / test stubs that omit supportedEntryTypes; try/catch guards observe().
    return true;
  }
  return supported.includes(entryType);
}

function observeEntryType(
  entryType: string,
  options: PerformanceObserverInit & { durationThreshold?: number },
  onEntries: (entries: ReadonlyArray<PerformanceEntry>) => void,
): PerformanceObserver | null {
  if (!isEntryTypeSupported(entryType)) {
    return null;
  }

  try {
    const observer = new PerformanceObserver((list) => {
      try {
        onEntries(list.getEntries());
      } catch {
        // Isolate observer callback failures.
      }
    });
    observer.observe(options);
    return observer;
  } catch {
    return null;
  }
}

/**
 * Returns a defensive snapshot of the in-memory Web Vitals ring buffer and latest values.
 */
export function getWebVitalsSnapshot(): WebVitalsSnapshot {
  return {
    metrics: ringBuffer.map((m) => ({ ...m })),
    latest: Object.fromEntries(
      Object.entries(latestMetrics).map(([k, v]) => [k, v ? { ...v } : undefined]),
    ) as Partial<Record<WebVitalName, WebVitalMetric>>,
    bufferSize: ringBuffer.length,
    maxBufferSize,
    active: observerActive,
  };
}

/**
 * Clears all buffered Web Vitals samples and resets cumulative CLS/INP accumulators.
 */
export function clearWebVitalsBuffer(): void {
  ringBuffer = [];
  latestMetrics = {};
  cumulativeCls = 0;
  worstInp = 0;
}

/**
 * Disconnects all active `PerformanceObserver` instances registered by `startWebVitalsObserver`.
 */
export function stopWebVitalsObserver(): void {
  for (const observer of activeObservers) {
    try {
      observer.disconnect();
    } catch {
      // Ignore disconnect errors.
    }
  }
  activeObservers = [];
  activeReporter = undefined;
  observerActive = false;
}

/**
 * Starts native `PerformanceObserver` listeners for LCP, CLS, INP, and FID.
 * Safe no-op in SSR / JSDOM environments without `PerformanceObserver`.
 * Returns a cleanup function that disconnects all observers.
 */
export function startWebVitalsObserver(options: WebVitalsObserverOptions = {}): () => void {
  if (typeof options.maxBufferSize === 'number' && Number.isFinite(options.maxBufferSize)) {
    maxBufferSize = Math.min(
      MAX_ALLOWED_BUFFER_SIZE,
      Math.max(1, Math.floor(options.maxBufferSize)),
    );
    if (ringBuffer.length > maxBufferSize) {
      ringBuffer = ringBuffer.slice(ringBuffer.length - maxBufferSize);
    }
  }

  if (options.onMetric !== undefined) {
    activeReporter = options.onMetric;
  }

  if (typeof window === 'undefined' || typeof PerformanceObserver === 'undefined') {
    return stopWebVitalsObserver;
  }

  if (observerActive) {
    return stopWebVitalsObserver;
  }

  const observers: PerformanceObserver[] = [];

  const lcpObserver = observeEntryType(
    'largest-contentful-paint',
    { type: 'largest-contentful-paint', buffered: true },
    (entries) => {
      const last = entries[entries.length - 1] as LargestContentfulPaintEntry | undefined;
      if (!last) return;
      const value = last.renderTime || last.loadTime || last.startTime;
      pushMetric('LCP', value, 'largest-contentful-paint');
    },
  );
  if (lcpObserver) observers.push(lcpObserver);

  const clsObserver = observeEntryType(
    'layout-shift',
    { type: 'layout-shift', buffered: true },
    (entries) => {
      let shiftDelta = 0;
      for (const raw of entries) {
        const entry = raw as LayoutShiftEntry;
        if (
          !entry.hadRecentInput &&
          typeof entry.value === 'number' &&
          Number.isFinite(entry.value) &&
          entry.value > 0
        ) {
          shiftDelta += entry.value;
        }
      }
      if (Number.isFinite(shiftDelta) && shiftDelta > 0) {
        cumulativeCls += shiftDelta;
        pushMetric('CLS', cumulativeCls, 'layout-shift', shiftDelta);
      }
    },
  );
  if (clsObserver) observers.push(clsObserver);

  const inpObserver = observeEntryType(
    'event',
    { type: 'event', buffered: true, durationThreshold: 40 },
    (entries) => {
      for (const raw of entries) {
        const entry = raw as EventTimingEntry;
        const isInteraction =
          typeof entry.interactionId === 'number' ? entry.interactionId > 0 : entry.duration > 0;
        if (
          isInteraction &&
          typeof entry.duration === 'number' &&
          Number.isFinite(entry.duration) &&
          entry.duration > 0
        ) {
          if (entry.duration >= worstInp) {
            worstInp = entry.duration;
          }
          pushMetric('INP', worstInp, 'event', entry.duration);
        }
      }
    },
  );
  if (inpObserver) observers.push(inpObserver);

  const fidObserver = observeEntryType(
    'first-input',
    { type: 'first-input', buffered: true },
    (entries) => {
      const first = entries[0] as FirstInputEntry | undefined;
      if (!first || typeof first.processingStart !== 'number') return;
      const delay = first.processingStart - first.startTime;
      pushMetric('FID', delay, 'first-input');
    },
  );
  if (fidObserver) observers.push(fidObserver);

  activeObservers = observers;
  observerActive = observers.length > 0;

  return stopWebVitalsObserver;
}
