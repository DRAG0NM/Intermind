import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import i18n, { LOCALE_STORAGE_KEY, switchLocale } from '@/locales';
import { clearAuthSession, type SupportedLocale } from '@/shared';
import { App } from './App';
import { ErrorBoundary, MAX_ERROR_MESSAGE_LENGTH } from './ErrorBoundary';

const NATIVE_LOCALES: ReadonlyArray<{
  code: SupportedLocale;
  canvasTitle: string;
  replayBtn: string;
  demoBadge: string;
}> = [
  {
    code: 'en',
    canvasTitle: 'Entity Causal & Blast-Radius Canvas',
    replayBtn: 'Replay 502 Incident',
    demoBadge: 'Demo Mode · Offline VCR',
  },
  {
    code: 'zh-CN',
    canvasTitle: '实体因果与爆炸半径拓扑',
    replayBtn: '重播 502 故障',
    demoBadge: '演示模式 · 离线 VCR',
  },
  {
    code: 'zh-TW',
    canvasTitle: '實體因果與影響半徑拓撲',
    replayBtn: '重播 502 故障',
    demoBadge: '展示模式 · 離線 VCR',
  },
  {
    code: 'ja',
    canvasTitle: 'エンティティ因果・影響範囲キャンバス',
    replayBtn: '502 障害をリプレイ',
    demoBadge: 'デモモード · オフライン VCR',
  },
  {
    code: 'fr',
    canvasTitle: "Graphe causal et rayon d'impact",
    replayBtn: "Rejouer l'incident 502",
    demoBadge: 'Mode démo · VCR hors ligne',
  },
  {
    code: 'ru',
    canvasTitle: 'Граф причинности и радиуса поражения',
    replayBtn: 'Повторить сбой 502',
    demoBadge: 'Демо-режим · Офлайн VCR',
  },
];

describe('App resilience: 6-locale switching, ErrorBoundary soak, and offline fallback', () => {
  let consoleErrorSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(async () => {
    clearAuthSession();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    await switchLocale('en', { persist: false });
    document.documentElement.setAttribute('data-theme', 'light');
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new TypeError('network down')) as unknown as typeof fetch,
    );
    consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    cleanup();
    clearAuthSession();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    vi.unstubAllGlobals();
    consoleErrorSpy.mockRestore();
  });

  it('dynamically switches across all 6 native locales via UI with non-empty translations and zero console errors', async () => {
    const user = userEvent.setup();
    render(<App />);

    const langSelect = screen.getByLabelText('Language switcher');

    for (const locale of NATIVE_LOCALES) {
      await user.selectOptions(langSelect, locale.code);
      await waitFor(() => expect(i18n.language).toBe(locale.code));
      expect(document.documentElement.lang).toBe(locale.code);

      expect(locale.canvasTitle.trim().length).toBeGreaterThan(0);
      expect(locale.replayBtn.trim().length).toBeGreaterThan(0);
      expect(locale.demoBadge.trim().length).toBeGreaterThan(0);

      expect(await screen.findByText(locale.canvasTitle)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: locale.replayBtn })).toBeInTheDocument();
      expect(screen.getByTestId('topbar-mode-badge')).toHaveTextContent(locale.demoBadge);
    }

    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('loads and switches all 6 native locale bundles repeatedly without crashing or leaking stale state', async () => {
    const sequence: SupportedLocale[] = [
      'zh-CN',
      'ja',
      'fr',
      'ru',
      'zh-TW',
      'en',
      'ru',
      'zh-CN',
    ];

    for (const lng of sequence) {
      const resolved = await switchLocale(lng, { persist: false });
      expect(resolved).toBe(lng);
      expect(i18n.language).toBe(lng);
      expect(document.documentElement.lang).toBe(lng);
      expect(i18n.hasResourceBundle(lng, 'common')).toBe(true);
      expect(i18n.t('app.brand').trim().length).toBeGreaterThan(0);
      expect(i18n.t('investigate.canvasTitle').trim().length).toBeGreaterThan(0);
    }

    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('survives repeated consecutive ErrorBoundary crashes and Reset View recoveries', async () => {
    const user = userEvent.setup();
    const onReset = vi.fn();
    let shouldCrash = true;
    let crashCycle = 1;

    function CrashablePanel() {
      if (shouldCrash) {
        throw new Error(`Crash cycle ${crashCycle} https://user:secret@internal.local/api?token=t${crashCycle}`);
      }
      return <div data-testid="healthy-panel">Recovered after cycle {crashCycle}</div>;
    }

    const { rerender } = render(
      <ErrorBoundary scope="workspace" onReset={onReset} testId="soak-boundary">
        <CrashablePanel />
      </ErrorBoundary>,
    );

    for (let cycle = 1; cycle <= 3; cycle++) {
      crashCycle = cycle;
      const alert = screen.getByRole('alert');
      expect(alert).toHaveAttribute('aria-live', 'assertive');
      expect(alert).toHaveAttribute('data-testid', 'soak-boundary');
      expect(alert).not.toHaveTextContent('secret');
      expect(alert).not.toHaveTextContent('internal.local');

      shouldCrash = false;
      await user.click(screen.getByRole('button', { name: 'Reset View' }));
      expect(onReset).toHaveBeenCalledTimes(cycle);
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      expect(screen.getByTestId('healthy-panel')).toHaveTextContent(`Recovered after cycle ${cycle}`);

      if (cycle < 3) {
        shouldCrash = true;
        crashCycle = cycle + 1;
        rerender(
          <ErrorBoundary scope="workspace" onReset={onReset} testId="soak-boundary">
            <CrashablePanel key={`crash-${crashCycle}`} />
          </ErrorBoundary>,
        );
      }
    }
  });

  it('sanitizes URLs, tokens, file paths, stacks, and long payloads when showErrorDetails is enabled', () => {
    const payload =
      'Upstream failed for https://ops:super-secret@db.internal:5432/query?token=eyJabc123&api_key=xyz ' +
      'at file:///srv/intermind/secrets.json ' +
      'extra '.repeat(60) +
      '\n    at leakyFn (/srv/app/render.tsx:42:9)';

    function SensitiveCrash(): never {
      throw new Error(payload);
    }

    render(
      <ErrorBoundary scope="app" showErrorDetails testId="sanitized-boundary">
        <SensitiveCrash />
      </ErrorBoundary>,
    );

    const alert = screen.getByRole('alert');
    expect(alert).toHaveAttribute('aria-live', 'assertive');

    const message = screen.getByTestId('error-boundary-message').textContent ?? '';
    expect(message).toContain('[redacted-url]');
    expect(message).toContain('[redacted-path]');
    expect(message).not.toContain('super-secret');
    expect(message).not.toContain('eyJabc123');
    expect(message).not.toContain('api_key=xyz');
    expect(message).not.toContain('db.internal');
    expect(message).not.toContain('secrets.json');
    expect(message).not.toContain('leakyFn');
    expect(message).not.toContain('\n');
    expect(message.length).toBeLessThanOrEqual(MAX_ERROR_MESSAGE_LENGTH);
  });

  it('recovers from repeated route crashes via resetKey updates', () => {
    let broken = true;
    function RouteNode({ route }: { route: string }) {
      if (broken) {
        throw new Error(`Route render failure on ${route}`);
      }
      return <div data-testid="route-healthy">Active: {route}</div>;
    }

    const { rerender } = render(
      <ErrorBoundary scope="workspace" resetKey="route-1">
        <RouteNode route="route-1" />
      </ErrorBoundary>,
    );
    expect(screen.getByRole('alert')).toBeInTheDocument();

    broken = false;
    rerender(
      <ErrorBoundary scope="workspace" resetKey="route-2">
        <RouteNode route="route-2" />
      </ErrorBoundary>,
    );
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByTestId('route-healthy')).toHaveTextContent('Active: route-2');

    broken = true;
    rerender(
      <ErrorBoundary scope="workspace" resetKey="route-3">
        <RouteNode route="route-3" />
      </ErrorBoundary>,
    );
    expect(screen.getByRole('alert')).toBeInTheDocument();

    broken = false;
    rerender(
      <ErrorBoundary scope="workspace" resetKey="route-4">
        <RouteNode route="route-4" />
      </ErrorBoundary>,
    );
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByTestId('route-healthy')).toHaveTextContent('Active: route-4');
  });

  it('renders App cleanly with Offline VCR fallback when fetch rejects with a network error', async () => {
    const fetchMock = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'));
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    render(<App />);

    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const badge = screen.getByTestId('topbar-mode-badge');
    expect(badge).toHaveTextContent('Demo Mode · Offline VCR');
    expect(badge).toHaveAttribute('data-status', 'demo');
    expect(screen.getByText('Entity Causal & Blast-Radius Canvas')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });
});
