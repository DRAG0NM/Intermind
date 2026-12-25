import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { EventType } from '@/ag-ui';
import i18n, { LOCALE_STORAGE_KEY, switchLocale } from '@/locales';
import { clearAuthSession, getAuthHeaders, isAuthenticated } from '@/shared';
import { App } from './App';
import { ErrorBoundary } from './ErrorBoundary';

describe('Intermind v1.1 App Shell', () => {
  beforeEach(async () => {
    clearAuthSession();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    await switchLocale('en', { persist: false });
    document.documentElement.setAttribute('data-theme', 'light');
    // Keep unit tests hermetic against any local process listening on localhost:8000;
    // live-API tests explicitly override fetch with vi.stubGlobal('fetch', ...).
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new TypeError('offline in unit test')) as unknown as typeof fetch,
    );
  });

  afterEach(() => {
    cleanup();
    clearAuthSession();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    vi.unstubAllGlobals();
  });

  it('renders Investigate shell in Light theme by default and toggles to Dark theme', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(screen.getByTestId('topbar-version-pill')).toHaveTextContent('v1.0');
    expect(screen.getByTestId('topbar-mode-badge')).toHaveTextContent('Demo Mode · Offline VCR');
    expect(screen.getAllByText('INC-2041').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Entity Causal & Blast-Radius Canvas')).toBeInTheDocument();

    const themeBtn = screen.getByRole('button', { name: 'Toggle color theme' });
    await user.click(themeBtn);
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    await user.click(themeBtn);
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
  });

  it('lazy-loads Memory & SOP view and shows Bi-Temporal slider + MemTX queue', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: 'Memory & SOP' }));
    expect(await screen.findByText('Memory & SOP Governance')).toBeInTheDocument();
    expect(screen.getAllByText('pool=250').length).toBeGreaterThan(0);
    expect(screen.getAllByText('pool=100').length).toBeGreaterThan(0);
    expect(screen.getByText('SUPERSEDED')).toBeInTheDocument();
    expect(screen.getByText('ACTIVE TRUTH')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'MemTX Quarantine Queue' }));
    expect(screen.getByText('BLOCKED')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Temporal Rollback/i })).toBeInTheDocument();
  });

  it('lazy-loads Evals view and displays HarnessCard fingerprint', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: 'Evals' }));
    expect(await screen.findByText('Current HarnessCard Fingerprint')).toBeInTheDocument();
    expect(screen.getByText('RCA-01')).toBeInTheDocument();
  });

  it('surfaces explicit Simulated Demo status for TNR actions when in demo mode', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: 'Simulate Dry-Run' }));
    const feedback = await screen.findByTestId('tnr-decision-feedback');
    expect(feedback).toHaveTextContent('TNR invariants verified');
    expect(feedback).toHaveTextContent('Rollback-Ready');
    expect(feedback).toHaveTextContent('Simulated Demo');

    await user.click(screen.getByRole('button', { name: 'Approve & Execute' }));
    expect(
      await screen.findByText(/Simulated Demo · No live backend approval/i),
    ).toBeInTheDocument();
  });

  it('supports switching to pseudo-localization (+35% expansion) mode', async () => {
    const user = userEvent.setup();
    render(<App />);

    const langSelect = screen.getByLabelText('Language switcher');
    await user.selectOptions(langSelect, 'pseudo');
    await waitFor(() => expect(i18n.language).toBe('pseudo'));
    expect(await screen.findByText(/Pŕöď/)).toBeInTheDocument();
  });

  it('supports switching to Japanese (ja) and French (fr) locales', async () => {
    const user = userEvent.setup();
    render(<App />);

    const langSelect = screen.getByLabelText('Language switcher');
    await user.selectOptions(langSelect, 'ja');
    await waitFor(() => expect(i18n.language).toBe('ja'));
    expect(await screen.findByText('エンティティ因果・影響範囲キャンバス')).toBeInTheDocument();
    expect(await screen.findByText('承認して実行')).toBeInTheDocument();

    await user.selectOptions(langSelect, 'fr');
    await waitFor(() => expect(i18n.language).toBe('fr'));
    expect(await screen.findByText("Graphe causal et rayon d'impact")).toBeInTheDocument();
    expect(await screen.findByText('Approuver & exécuter')).toBeInTheDocument();
  });

  it('consumes live AG-UI SSE stream frames on Replay when Harness API is live and updates UI state', async () => {
    const encoder = new TextEncoder();
    const sseBody = [
      `id: 1\ndata: ${JSON.stringify({
        type: EventType.RUN_STARTED,
        threadId: 'thr_inc_9001',
        runId: 'run_live_9001',
      })}\n\n`,
      `id: 2\ndata: ${JSON.stringify({
        type: EventType.STATE_DELTA,
        delta: [
          {
            op: 'add',
            path: '/hypotheses/-',
            value: {
              id: 'H1',
              title: 'Live stream identified connection pool exhaustion',
              status: 'supported',
              confidence: 0.97,
              evidenceIds: ['ev-live-1'],
            },
          },
          {
            op: 'replace',
            path: '/verdict',
            value: {
              summary: 'Live SSE verdict: rollout rev43 exhausted orders-primary pool',
              rootCauseUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
              confidence: 0.97,
              degradedMode: false,
              paveScore: 0.95,
            },
          },
        ],
      })}\n\n`,
      `id: 3\ndata: ${JSON.stringify({
        type: EventType.RUN_FINISHED,
        threadId: 'thr_inc_9001',
        runId: 'run_live_9001',
      })}\n\n`,
    ].join('');

    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/incidents')) {
        return new Response(
          JSON.stringify({
            incidents: [
              {
                incident_id: 'INC-9001',
                severity: 'p1',
                title: 'Live Pool Exhaustion',
                primary_urn: 'urn:k8s:prod:checkout/deployment/checkout-api',
                alert_codes: ['HTTP_5XX_SPIKE'],
                status: 'investigating',
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.includes('/api/v1/investigations/INC-9001/stream')) {
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(encoder.encode(sseBody));
            controller.close();
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        });
      }
      return new Response('{}', { status: 404 });
    });

    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const user = userEvent.setup();
    render(<App />);

    // Wait for live incidents fetch to switch shell to Live mode
    expect(await screen.findByText('Live Pool Exhaustion')).toBeInTheDocument();
    expect(screen.getByTestId('topbar-mode-badge')).toHaveTextContent('Live API');

    // Selecting INC-9001 triggers live SSE consumption and updates the verdict card
    await user.click(screen.getByText('Live Pool Exhaustion'));
    expect(
      await screen.findByText('Live SSE verdict: rollout rev43 exhausted orders-primary pool'),
    ).toBeInTheDocument();
    expect(screen.getByText('97%')).toBeInTheDocument();

    // Replay re-invokes the live SSE stream endpoint
    await user.click(screen.getByRole('button', { name: 'Replay 502 Incident' }));
    expect(
      await screen.findByText('Live SSE verdict: rollout rev43 exhausted orders-primary pool'),
    ).toBeInTheDocument();

    const streamCalls = fetchMock.mock.calls.filter(([url]) =>
      String(url).includes('/api/v1/investigations/INC-9001/stream'),
    );
    expect(streamCalls.length).toBeGreaterThanOrEqual(2);
    expect(streamCalls[0][1]).toEqual(
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ Accept: 'text/event-stream' }),
      }),
    );
  });

  it('falls back seamlessly to offline VCR replay when live SSE endpoint fails', async () => {
    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/incidents')) {
        return new Response(
          JSON.stringify({
            incidents: [
              {
                incident_id: 'INC-2041',
                severity: 'p1',
                title: 'Checkout 502 Spike',
                primary_urn: 'urn:k8s:prod:checkout/deployment/checkout-api',
                alert_codes: ['HTTP_5XX_SPIKE'],
                status: 'awaiting_hitl',
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('Stream unavailable', { status: 503 });
    });

    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const user = userEvent.setup();
    render(<App />);

    expect(await screen.findByTestId('topbar-mode-badge')).toHaveTextContent('Live API');

    await user.click(screen.getByRole('button', { name: 'Replay 502 Incident' }));

    // SSE failure MUST immediately downgrade badge from "Live API" to offline fallback
    expect(await screen.findByText('Offline VCR · Fallback')).toBeInTheDocument();
    const badge = screen.getByTestId('topbar-mode-badge');
    expect(badge).toHaveAttribute('data-status', 'demo_fallback');
    expect(badge).not.toHaveTextContent('Live API');

    // Fallback immediately starts offline VCR replay without throwing
    expect(
      await screen.findByText(/checkout-api rev42 reduced db\.max_pool_size/i, {}, { timeout: 5000 }),
    ).toBeInTheDocument();
  });

  it('allows setting and clearing a Bearer session token via the header Auth control', async () => {
    const user = userEvent.setup();
    render(<App />);

    const trigger = screen.getByTestId('auth-session-trigger');
    expect(trigger).toHaveTextContent('Demo Read-Only');

    await user.click(trigger);
    expect(screen.getByTestId('auth-session-panel')).toBeInTheDocument();

    await user.type(screen.getByTestId('auth-token-input'), 'signed-operator-token-xyz');
    await user.selectOptions(screen.getByTestId('auth-role-select'), 'operator');
    await user.click(screen.getByTestId('auth-save-btn'));

    expect(screen.getByTestId('auth-session-trigger')).toHaveTextContent('Bearer · operator');
    expect(getAuthHeaders()).toEqual({ Authorization: 'Bearer signed-operator-token-xyz' });

    await user.click(screen.getByTestId('auth-session-trigger'));
    await user.click(screen.getByTestId('auth-clear-btn'));

    expect(screen.getByTestId('auth-session-trigger')).toHaveTextContent('Demo Read-Only');
    expect(getAuthHeaders()).toEqual({});
  });

  it('re-triggers live fetch when Bearer token is set and clears token on HTTP 401 (M3-09)', async () => {
    const fetchMock = vi.fn().mockImplementation(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const auth = headers.Authorization ?? '';
      if (auth === 'Bearer valid-live-token') {
        return new Response(
          JSON.stringify({
            incidents: [
              {
                incident_id: 'INC-7777',
                severity: 'p1',
                title: 'Authenticated Live Incident',
                primary_urn: 'urn:k8s:prod:checkout/deployment/checkout-api',
                alert_codes: ['HTTP_5XX_SPIKE'],
                status: 'investigating',
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ message: 'Invalid token' }), {
        status: 401,
        headers: { 'content-type': 'application/json' },
      });
    });

    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const user = userEvent.setup();
    render(<App />);

    expect(screen.getByTestId('topbar-mode-badge')).toHaveTextContent('Demo Mode · Offline VCR');

    // Setting a valid Bearer token immediately reloads live incidents via subscribeAuthSession
    await user.click(screen.getByTestId('auth-session-trigger'));
    await user.type(screen.getByTestId('auth-token-input'), 'valid-live-token');
    await user.selectOptions(screen.getByTestId('auth-role-select'), 'operator');
    await user.click(screen.getByTestId('auth-save-btn'));

    expect(await screen.findByText('Authenticated Live Incident')).toBeInTheDocument();
    expect(screen.getByTestId('topbar-mode-badge')).toHaveTextContent('Live API');
    expect(screen.getByTestId('auth-session-trigger')).toHaveTextContent('Bearer · operator');

    // Setting an expired/invalid Bearer token triggers 401 -> token is cleared automatically
    await user.click(screen.getByTestId('auth-session-trigger'));
    const input = screen.getByTestId('auth-token-input');
    await user.clear(input);
    await user.type(input, 'expired-invalid-token');
    await user.click(screen.getByTestId('auth-save-btn'));

    await waitFor(() => expect(isAuthenticated()).toBe(false));
    expect(screen.getByTestId('auth-session-trigger')).toHaveTextContent('Demo Read-Only');
    expect(screen.getByTestId('topbar-mode-badge')).toHaveTextContent('Demo Mode · Offline VCR');
    expect(getAuthHeaders()).toEqual({});
  });

  it('catches throwing child components in ErrorBoundary and renders safe recovery UI', async () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const user = userEvent.setup();

    let shouldThrow = true;
    function ThrowingChild() {
      if (shouldThrow) {
        throw new Error('Synthetic crash with secret internal stack token 0xDEADBEEF');
      }
      return <div data-testid="recovered-child">Recovered workspace content</div>;
    }

    try {
      render(
        <ErrorBoundary scope="workspace" testId="test-error-boundary">
          <ThrowingChild />
        </ErrorBoundary>,
      );

      const alert = screen.getByRole('alert');
      expect(alert).toBeInTheDocument();
      expect(alert).toHaveAttribute('data-testid', 'test-error-boundary');
      expect(alert).toHaveTextContent('Workspace view failed to render');
      expect(alert).not.toHaveTextContent('0xDEADBEEF');
      expect(alert).not.toHaveTextContent('Synthetic crash');
      expect(screen.getByRole('button', { name: 'Reset View' })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Reload' })).toBeInTheDocument();

      shouldThrow = false;
      await user.click(screen.getByRole('button', { name: 'Reset View' }));
      expect(screen.getByTestId('recovered-child')).toHaveTextContent(
        'Recovered workspace content',
      );
    } finally {
      consoleErrorSpy.mockRestore();
    }
  });
});
