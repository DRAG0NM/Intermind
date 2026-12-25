import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  clearWebVitalsBuffer,
  getWebVitalsSnapshot,
  rateWebVital,
  startWebVitalsObserver,
  stopWebVitalsObserver,
  type WebVitalMetric,
} from './vitals';

type ObserverCallback = (list: { getEntries: () => PerformanceEntry[] }) => void;

interface MockObserverRecord {
  type: string;
  callback: ObserverCallback;
  disconnected: boolean;
}

function installMockPerformanceObserver(options: {
  supportedEntryTypes?: string[];
  throwOnTypes?: string[];
} = {}) {
  const records: MockObserverRecord[] = [];
  const supported = options.supportedEntryTypes ?? [
    'largest-contentful-paint',
    'layout-shift',
    'event',
    'first-input',
  ];
  const throwOn = new Set(options.throwOnTypes ?? []);

  class MockPerformanceObserver {
    static supportedEntryTypes = supported;
    private callback: ObserverCallback;
    private record: MockObserverRecord | null = null;

    constructor(callback: ObserverCallback) {
      this.callback = callback;
    }

    observe(init: PerformanceObserverInit) {
      const entryType = init.type ?? '';
      if (throwOn.has(entryType)) {
        throw new TypeError(`Unsupported entryType: ${entryType}`);
      }
      this.record = {
        type: entryType,
        callback: this.callback,
        disconnected: false,
      };
      records.push(this.record);
    }

    disconnect() {
      if (this.record) {
        this.record.disconnected = true;
      }
    }
  }

  vi.stubGlobal('PerformanceObserver', MockPerformanceObserver);

  return {
    records,
    emit(entryType: string, entries: Array<Record<string, unknown>>) {
      for (const rec of records) {
        if (rec.type === entryType && !rec.disconnected) {
          rec.callback({
            getEntries: () => entries as unknown as PerformanceEntry[],
          });
        }
      }
    },
  };
}

describe('shared/vitals zero-dependency Web Vitals observer', () => {
  afterEach(() => {
    stopWebVitalsObserver();
    clearWebVitalsBuffer();
    vi.unstubAllGlobals();
  });

  it('safely no-ops when PerformanceObserver is unavailable (SSR / JSDOM)', () => {
    vi.stubGlobal('PerformanceObserver', undefined);

    const stop = startWebVitalsObserver();
    const snapshot = getWebVitalsSnapshot();

    expect(snapshot.active).toBe(false);
    expect(snapshot.metrics).toEqual([]);
    expect(() => stop()).not.toThrow();
  });

  it('captures LCP, CLS (excluding recent input), INP, and FID with Core Web Vitals ratings', () => {
    const mock = installMockPerformanceObserver();
    const reported: WebVitalMetric[] = [];

    const stop = startWebVitalsObserver({
      onMetric: (metric) => reported.push(metric),
    });

    expect(getWebVitalsSnapshot().active).toBe(true);
    expect(mock.records.map((r) => r.type)).toEqual([
      'largest-contentful-paint',
      'layout-shift',
      'event',
      'first-input',
    ]);

    // LCP: 1840ms -> good
    mock.emit('largest-contentful-paint', [{ startTime: 1840, renderTime: 1840 }]);
    // CLS: ignore hadRecentInput=true, accumulate 0.04 + 0.08 = 0.12 -> needs-improvement
    mock.emit('layout-shift', [
      { value: 0.5, hadRecentInput: true },
      { value: 0.04, hadRecentInput: false },
    ]);
    mock.emit('layout-shift', [{ value: 0.08, hadRecentInput: false }]);
    // INP: 96ms -> good, then 260ms -> needs-improvement
    mock.emit('event', [{ interactionId: 1, duration: 96 }]);
    mock.emit('event', [{ interactionId: 2, duration: 260 }]);
    // FID: 120 - 100 = 20ms -> good
    mock.emit('first-input', [{ startTime: 100, processingStart: 120 }]);

    const snap = getWebVitalsSnapshot();
    expect(snap.bufferSize).toBe(6);
    expect(reported).toHaveLength(6);

    expect(snap.latest.LCP).toMatchObject({ name: 'LCP', value: 1840, rating: 'good' });
    expect(snap.latest.CLS).toMatchObject({
      name: 'CLS',
      value: 0.12,
      delta: 0.08,
      rating: 'needs-improvement',
    });
    expect(snap.latest.INP).toMatchObject({
      name: 'INP',
      value: 260,
      rating: 'needs-improvement',
    });
    expect(snap.latest.FID).toMatchObject({ name: 'FID', value: 20, rating: 'good' });

    stop();
    expect(getWebVitalsSnapshot().active).toBe(false);
    expect(mock.records.every((r) => r.disconnected)).toBe(true);
  });

  it('enforces bounded ring buffer size and isolates throwing reporter callbacks', () => {
    const mock = installMockPerformanceObserver({
      supportedEntryTypes: ['largest-contentful-paint'],
    });
    const badReporter = vi.fn(() => {
      throw new Error('consumer crash');
    });

    startWebVitalsObserver({ maxBufferSize: 3, onMetric: badReporter });

    mock.emit('largest-contentful-paint', [{ startTime: 1000 }]);
    mock.emit('largest-contentful-paint', [{ startTime: 2600 }]);
    mock.emit('largest-contentful-paint', [{ startTime: 4100 }]);
    mock.emit('largest-contentful-paint', [{ startTime: 4500 }]);

    const snap = getWebVitalsSnapshot();
    expect(badReporter).toHaveBeenCalledTimes(4);
    expect(snap.maxBufferSize).toBe(3);
    expect(snap.bufferSize).toBe(3);
    expect(snap.metrics.map((m) => m.value)).toEqual([2600, 4100, 4500]);
    expect(snap.latest.LCP?.rating).toBe('poor');
  });

  it('gracefully handles partially supported or throwing PerformanceObserver entry types', () => {
    installMockPerformanceObserver({
      supportedEntryTypes: ['largest-contentful-paint', 'event'],
      throwOnTypes: ['event'],
    });

    expect(() => startWebVitalsObserver()).not.toThrow();
    expect(getWebVitalsSnapshot().active).toBe(true);
  });

  it('classifies Web Vital thresholds accurately', () => {
    expect(rateWebVital('LCP', 2500)).toBe('good');
    expect(rateWebVital('LCP', 3000)).toBe('needs-improvement');
    expect(rateWebVital('LCP', 4500)).toBe('poor');
    expect(rateWebVital('CLS', 0.05)).toBe('good');
    expect(rateWebVital('CLS', 0.2)).toBe('needs-improvement');
    expect(rateWebVital('CLS', 0.3)).toBe('poor');
    expect(rateWebVital('INP', 180)).toBe('good');
    expect(rateWebVital('INP', 501)).toBe('poor');
    expect(rateWebVital('FID', 100)).toBe('good');
    expect(rateWebVital('FID', 350)).toBe('poor');
  });

  it('rejects NaN, Infinity, -Infinity, and negative metric values without poisoning accumulators', () => {
    const mock = installMockPerformanceObserver();
    const reported: WebVitalMetric[] = [];

    startWebVitalsObserver({ onMetric: (m) => reported.push(m) });

    // Invalid LCP values
    mock.emit('largest-contentful-paint', [{ startTime: Number.NaN }]);
    mock.emit('largest-contentful-paint', [{ startTime: Number.POSITIVE_INFINITY }]);
    mock.emit('largest-contentful-paint', [{ startTime: Number.NEGATIVE_INFINITY }]);
    mock.emit('largest-contentful-paint', [{ startTime: -42 }]);

    // Invalid CLS values followed by a valid CLS shift
    mock.emit('layout-shift', [
      { value: Number.NaN, hadRecentInput: false },
      { value: Number.POSITIVE_INFINITY, hadRecentInput: false },
      { value: -0.2, hadRecentInput: false },
    ]);
    mock.emit('layout-shift', [{ value: 0.05, hadRecentInput: false }]);

    // Invalid INP values followed by a valid interaction
    mock.emit('event', [{ interactionId: 1, duration: Number.NaN }]);
    mock.emit('event', [{ interactionId: 2, duration: Number.POSITIVE_INFINITY }]);
    mock.emit('event', [{ interactionId: 3, duration: -15 }]);
    mock.emit('event', [{ interactionId: 4, duration: 120 }]);

    // Negative / non-finite FID values
    mock.emit('first-input', [{ startTime: 200, processingStart: 150 }]);
    mock.emit('first-input', [{ startTime: 100, processingStart: Number.NaN }]);
    mock.emit('first-input', [{ startTime: 100, processingStart: Number.POSITIVE_INFINITY }]);

    const snap = getWebVitalsSnapshot();
    expect(reported).toHaveLength(2);
    expect(snap.bufferSize).toBe(2);
    expect(snap.latest.LCP).toBeUndefined();
    expect(snap.latest.FID).toBeUndefined();
    expect(snap.latest.CLS).toMatchObject({ name: 'CLS', value: 0.05, delta: 0.05 });
    expect(snap.latest.INP).toMatchObject({ name: 'INP', value: 120, delta: 120 });
  });

  it('clamps maxBufferSize upper and lower bounds so buffers remain bounded', () => {
    installMockPerformanceObserver({ supportedEntryTypes: ['largest-contentful-paint'] });

    startWebVitalsObserver({ maxBufferSize: 1_000_000 });
    expect(getWebVitalsSnapshot().maxBufferSize).toBe(1000);
    stopWebVitalsObserver();

    startWebVitalsObserver({ maxBufferSize: -10 });
    expect(getWebVitalsSnapshot().maxBufferSize).toBe(1);
    stopWebVitalsObserver();

    startWebVitalsObserver({ maxBufferSize: Number.POSITIVE_INFINITY });
    expect(getWebVitalsSnapshot().maxBufferSize).toBe(1);
  });
});
