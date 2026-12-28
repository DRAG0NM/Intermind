import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  INC_2041_INITIAL_STATE,
  INC_2041_INITIAL_TOOL_TRACE,
  INC_2041_VCR_STREAM,
  type TnrInterruptPayload,
} from '@/ag-ui';
import i18n, { LOCALE_STORAGE_KEY, switchLocale } from '@/locales';
import {
  clearAuthSession,
  getAuthHeaders,
  isAuthenticated,
  setAuthSession,
} from '@/shared';
import { AssetsView } from './assets';
import { ConsolesView } from './consoles';
import { EvalsView } from './evals';
import { ACTIVE_INCIDENTS, InvestigateView } from './investigate';
import { MemoryView } from './memory';

const DEFAULT_INTERRUPT: TnrInterruptPayload = {
  txn_id: 'tnr_01_inc2041',
  action: 'k8s.rollout_rollback',
  target: 'checkout-api:rev41',
  idempotency_key: 'idem_inc2041_rollback_v41',
  snapshot_id: 'snap_deploy_rev42_0439z',
  observation_window_sec: 180,
};

function makeUnhandledRejectionTracker() {
  const rejections: unknown[] = [];
  const listener = (reason: unknown) => {
    rejections.push(reason);
  };
  process.on('unhandledRejection', listener);
  return {
    rejections,
    dispose: () => process.off('unhandledRejection', listener),
  };
}

describe('Intermind v1.36.0 feature accessibility, theme resilience & view state', () => {
  let consoleErrorSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(async () => {
    clearAuthSession();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    await switchLocale('en', { persist: false });
    document.documentElement.setAttribute('data-theme', 'light');
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new TypeError('offline in unit test')) as unknown as typeof fetch,
    );
    consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    cleanup();
    clearAuthSession();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.setAttribute('data-theme', 'light');
    vi.unstubAllGlobals();
    consoleErrorSpy.mockRestore();
  });

  it('exposes accessible button names and tab switching inside InvestigateView (including Hypothesis Board)', async () => {
    const user = userEvent.setup();
    render(
      <InvestigateView
        incidents={ACTIVE_INCIDENTS}
        selectedIncidentId="INC-2041"
        onSelectIncident={() => {}}
        state={INC_2041_INITIAL_STATE}
        toolTrace={INC_2041_INITIAL_TOOL_TRACE}
        eventCount={INC_2041_VCR_STREAM.length}
        interrupt={DEFAULT_INTERRUPT}
      />,
    );

    const buttons = screen.getAllByRole('button');
    expect(buttons.length).toBeGreaterThan(0);
    for (const btn of buttons) {
      expect(btn.getAttribute('aria-label') || btn.getAttribute('title') || btn.textContent?.trim()).toBeTruthy();
    }

    await user.click(screen.getByRole('button', { name: 'Hypothesis Board' }));
    expect(screen.getAllByText(/Supported Root Cause|Falsified/i).length).toBeGreaterThanOrEqual(1);
    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('exposes accessible tablist, tab aria-selected, and filter aria-pressed states in AssetsView', async () => {
    const user = userEvent.setup();
    render(<AssetsView />);

    const tablist = screen.getByRole('tablist');
    const tabs = within(tablist).getAllByRole('tab');
    expect(tabs.length).toBe(4);
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true');

    await user.click(screen.getByTestId('assets-tab-k8s'));
    expect(screen.getByTestId('assets-tab-k8s')).toHaveAttribute('aria-selected', 'true');
    expect(tabs[0]).toHaveAttribute('aria-selected', 'false');

    const apFilter = screen.getByTestId('cluster-filter-prod-ap-sg');
    expect(apFilter).toHaveAttribute('aria-pressed', 'false');
    await user.click(apFilter);
    expect(apFilter).toHaveAttribute('aria-pressed', 'true');

    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('allows safe read-only SSH diagnostics and blocks destructive shell commands including find -exec', async () => {
    const user = userEvent.setup();
    render(<ConsolesView />);

    expect(screen.getByRole('tablist')).toBeInTheDocument();
    const input = screen.getByTestId('console-ast-input');
    const runBtn = screen.getByTestId('console-run-btn');

    // Safe read-only diagnostic succeeds
    await user.clear(input);
    await user.type(input, 'kubectl get pods -n checkout');
    await user.click(runBtn);
    expect(screen.queryByTestId('ast-violation-banner')).not.toBeInTheDocument();
    expect(screen.getByTestId('console-transcript')).toHaveTextContent('ALLOWED');

    // Destructive rm -rf / blocked
    await user.clear(input);
    await user.type(input, 'rm -rf /');
    await user.click(runBtn);
    expect(screen.getByTestId('ast-violation-banner')).toHaveTextContent('SSH-AST-001');

    // find -exec without rm still blocked fail-closed by allowlist
    fireEvent.change(input, { target: { value: 'find /var/log -exec cat {} ;' } });
    await user.click(runBtn);
    const findAllowlistBanner = screen.getByTestId('ast-violation-banner');
    expect(findAllowlistBanner).toHaveTextContent('AST Policy Violation');
    expect(findAllowlistBanner).toHaveTextContent('SSH-AST-ALLOWLIST');

    // find -exec invoking rm blocked by destructive FS rule
    fireEvent.change(input, { target: { value: 'find /tmp -name log -exec rm -f {} ;' } });
    await user.click(runBtn);
    expect(screen.getByTestId('ast-violation-banner')).toHaveTextContent('SSH-AST-001');

    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('allows safe read-only SQL queries and blocks DROP TABLE, multi-statement injection, and excessive LIMIT', async () => {
    const user = userEvent.setup();
    render(<ConsolesView />);

    await user.click(screen.getByTestId('console-tab-sql'));
    expect(screen.getByTestId('console-tab-sql')).toHaveAttribute('aria-selected', 'true');

    const input = screen.getByTestId('console-ast-input');
    const runBtn = screen.getByTestId('console-run-btn');

    // Safe SELECT allowed
    await user.clear(input);
    await user.type(input, 'SELECT * FROM pg_stat_activity LIMIT 20');
    await user.click(runBtn);
    expect(screen.queryByTestId('ast-violation-banner')).not.toBeInTheDocument();
    expect(screen.getByTestId('console-transcript')).toHaveTextContent('pg_stat_activity');

    // DROP TABLE blocked
    await user.clear(input);
    await user.type(input, 'DROP TABLE orders');
    await user.click(runBtn);
    expect(screen.getByTestId('ast-violation-banner')).toHaveTextContent('SQL-AST-001');

    // Multi-statement injection blocked
    await user.clear(input);
    await user.type(input, 'SELECT 1; DROP TABLE users');
    await user.click(runBtn);
    expect(screen.getByTestId('ast-violation-banner')).toHaveTextContent('SQL-AST-004');

    // Row limit > 500 blocked
    await user.clear(input);
    await user.type(input, 'SELECT * FROM orders LIMIT 1000');
    await user.click(runBtn);
    expect(screen.getByTestId('ast-violation-banner')).toHaveTextContent('SQL-AST-005');

    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('updates displayed Bi-Temporal pool state cleanly as the MemoryView slider moves across revisions', async () => {
    const user = userEvent.setup();
    render(<MemoryView dataMode="demo" />);

    const slider = screen.getByTestId('memory-as-of-slider');
    expect(slider).toHaveAttribute('aria-label');
    expect(screen.getAllByText('pool=250').length).toBeGreaterThanOrEqual(1);

    fireEvent.change(slider, { target: { value: '0' } });
    expect(await screen.findAllByText('pool=200')).not.toHaveLength(0);

    fireEvent.change(slider, { target: { value: '2' } });
    expect(await screen.findAllByText('pool=100')).not.toHaveLength(0);

    // Tab switching remains accessible and preserves rendered content
    await user.click(screen.getByRole('button', { name: 'MemTX Quarantine Queue' }));
    expect(screen.getByText('BLOCKED')).toBeInTheDocument();
    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('aborts in-flight live MemoryView slider timeline requests cleanly on unmount', async () => {
    const tracker = makeUnhandledRejectionTracker();
    const signals: Array<AbortSignal | null | undefined> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/memory/entities/')) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                workspaceId: 'ws_1',
                entityUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
                asOf: null,
                asOfSystemTime: null,
                facts: [
                  { fact_key: 'db.max_pool_size', value: 200, valid_from: '2026-12-20T00:00:00Z', valid_to: '2026-12-21T01:59:59Z', provenance_hash: 'sha256:r40' },
                  { fact_key: 'db.max_pool_size', value: 250, valid_from: '2026-12-21T02:00:00Z', valid_to: '2026-12-22T04:38:59Z', provenance_hash: 'sha256:r41' },
                  { fact_key: 'db.max_pool_size', value: 100, valid_from: '2026-12-22T04:39:00Z', valid_to: null, provenance_hash: 'sha256:r42' },
                ],
                activeFacts: [],
              }),
              { status: 200, headers: { 'content-type': 'application/json' } },
            ),
          );
        }
        if (url.includes('/api/v1/memory/timeline?')) {
          signals.push(init?.signal);
          return new Promise<Response>(() => {
            // intentionally unresolved until aborted on unmount
          });
        }
        return Promise.resolve(new Response('{}', { status: 404 }));
      }) as unknown as typeof fetch,
    );

    try {
      const { unmount } = render(<MemoryView dataMode="live" />);
      const slider = await screen.findByTestId('memory-as-of-slider');
      await screen.findByTestId('memory-timeline-source');

      fireEvent.change(slider, { target: { value: '0' } });
      expect(signals).toHaveLength(1);
      expect(signals[0]?.aborted).toBe(false);

      unmount();
      await Promise.resolve();
      expect(signals[0]?.aborted).toBe(true);
      expect(tracker.rejections).toHaveLength(0);
    } finally {
      tracker.dispose();
    }
  });

  it('preserves active console tab, SQL draft, and transcript across repeated Light <-> Carbon Dark theme toggles', async () => {
    const user = userEvent.setup();
    render(<ConsolesView />);

    await user.click(screen.getByTestId('console-tab-sql'));
    const input = screen.getByTestId('console-ast-input');
    await user.clear(input);
    await user.type(input, 'SELECT * FROM pg_stat_activity LIMIT 10');
    await user.click(screen.getByTestId('console-run-btn'));

    const modes = ['dark', 'light', 'dark', 'light', 'dark', 'light'] as const;
    for (const mode of modes) {
      document.documentElement.setAttribute('data-theme', mode);
      expect(document.documentElement.getAttribute('data-theme')).toBe(mode);
      expect(screen.getByTestId('console-tab-sql')).toHaveAttribute('aria-selected', 'true');
      expect(screen.getByTestId('console-ast-input')).toHaveValue(
        'SELECT * FROM pg_stat_activity LIMIT 10',
      );
      expect(screen.getByTestId('console-transcript')).toHaveTextContent('pg_stat_activity');
    }

    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('preserves auth session state across a full multi-view mount round-trip with zero console errors', async () => {
    setAuthSession({
      token: 'v136-session-token-abc',
      workspaceId: 'ws_v136',
      actorRole: 'operator',
    });

    const user = userEvent.setup();
    const views: Array<{ name: string; renderView: () => ReturnType<typeof render>; verify: () => Promise<void> }> = [
      {
        name: 'Investigate + Hypotheses',
        renderView: () =>
          render(
            <InvestigateView
              incidents={ACTIVE_INCIDENTS}
              selectedIncidentId="INC-2041"
              onSelectIncident={() => {}}
              state={INC_2041_INITIAL_STATE}
              toolTrace={INC_2041_INITIAL_TOOL_TRACE}
              eventCount={INC_2041_VCR_STREAM.length}
              interrupt={DEFAULT_INTERRUPT}
            />,
          ),
        verify: async () => {
          expect(screen.getByText('Entity Causal & Blast-Radius Canvas')).toBeInTheDocument();
          await user.click(screen.getByRole('button', { name: 'Hypothesis Board' }));
          expect(screen.getAllByText(/Supported Root Cause|Falsified/i).length).toBeGreaterThanOrEqual(1);
        },
      },
      {
        name: 'Memory & SOP',
        renderView: () => render(<MemoryView dataMode="demo" />),
        verify: async () => {
          expect(await screen.findByText('Memory & SOP Governance')).toBeInTheDocument();
        },
      },
      {
        name: 'Evals',
        renderView: () => render(<EvalsView />),
        verify: async () => {
          expect(await screen.findByText('Current HarnessCard Fingerprint')).toBeInTheDocument();
        },
      },
      {
        name: 'Assets',
        renderView: () => render(<AssetsView />),
        verify: async () => {
          expect(screen.getByText('Discovered eBPF TCP Edges')).toBeInTheDocument();
        },
      },
      {
        name: 'Consoles',
        renderView: () => render(<ConsolesView />),
        verify: async () => {
          expect(screen.getByTestId('console-ast-input')).toBeInTheDocument();
        },
      },
    ];

    for (const step of views) {
      const rendered = step.renderView();
      await step.verify();
      expect(isAuthenticated()).toBe(true);
      expect(getAuthHeaders()).toEqual({ Authorization: 'Bearer v136-session-token-abc' });
      rendered.unmount();
    }

    // Round-trip back to Investigate
    const back = render(
      <InvestigateView
        incidents={ACTIVE_INCIDENTS}
        selectedIncidentId="INC-2041"
        onSelectIncident={() => {}}
        state={INC_2041_INITIAL_STATE}
        toolTrace={INC_2041_INITIAL_TOOL_TRACE}
        eventCount={INC_2041_VCR_STREAM.length}
        interrupt={DEFAULT_INTERRUPT}
      />,
    );
    expect(screen.getByText('Entity Causal & Blast-Radius Canvas')).toBeInTheDocument();
    expect(isAuthenticated()).toBe(true);
    back.unmount();

    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('renders EvalsView accessible table semantics and survives theme switches cleanly', async () => {
    render(<EvalsView />);
    expect(await screen.findByText('Current HarnessCard Fingerprint')).toBeInTheDocument();
    const table = screen.getByTestId('chaos-scenarios-table');
    expect(table).toBeInTheDocument();
    expect(within(table).getAllByRole('row').length).toBeGreaterThanOrEqual(2);

    document.documentElement.setAttribute('data-theme', 'dark');
    expect(screen.getByTestId('chaos-benchmark-scorecard')).toBeInTheDocument();
    document.documentElement.setAttribute('data-theme', 'light');
    expect(i18n.language).toBe('en');
    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });

  it('unmounts cleanly during pending async fetches across MemoryView, AssetsView, and EvalsView with zero unhandled rejections', async () => {
    const tracker = makeUnhandledRejectionTracker();
    const resolvers: Array<(res: Response) => void> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(
        () =>
          new Promise<Response>((resolve) => {
            resolvers.push(resolve);
          }),
      ) as unknown as typeof fetch,
    );

    try {
      const m = render(<MemoryView dataMode="live" />);
      const a = render(<AssetsView />);
      const e = render(<EvalsView />);

      m.unmount();
      a.unmount();
      e.unmount();

      // Resolve late responses after unmount
      for (const resolve of resolvers) {
        resolve(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
      }
      await waitFor(() => {
        expect(tracker.rejections).toHaveLength(0);
      });
    } finally {
      tracker.dispose();
    }
  });
});
