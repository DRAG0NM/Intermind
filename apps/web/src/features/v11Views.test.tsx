import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import i18n from '@/locales';
import { AssetsView } from './assets';
import { AuditView } from './audit';
import { CapabilitiesView } from './capabilities';
import { ConsolesView } from './consoles';

describe('Intermind v1.1 Client Preview & Consoles', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en');
    vi.restoreAllMocks();
  });

  it('AssetsView switches across all 4 infrastructure domains and shows honest preview badge', async () => {
    const user = userEvent.setup();
    render(<AssetsView />);

    expect(screen.getByText('Client Preview · Demo')).toBeInTheDocument();
    expect(screen.getAllByText(/quinn ↔ quic-go/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Yamux Fallback')).toBeInTheDocument();
    expect(screen.getByText('Discovered eBPF TCP Edges')).toBeInTheDocument();
    expect(screen.getByText('1240 ms')).toBeInTheDocument();

    await user.click(screen.getByTestId('assets-tab-k8s'));
    expect(screen.getByText('rev41 → rev42')).toBeInTheDocument();
    expect(screen.getByText('Spec Drift')).toBeInTheDocument();

    await user.click(screen.getByTestId('assets-tab-databases'));
    expect(screen.getAllByText('100/100').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('checkout-pg-primary')).toBeInTheDocument();

    await user.click(screen.getByTestId('assets-tab-nginx'));
    expect(screen.getAllByText('9d left').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Expiring Soon').length).toBeGreaterThanOrEqual(1);
  });

  it('CapabilitiesView filters between All, Core MCP, L1 WASM, and L2 OCI/mTLS plugins', async () => {
    const user = userEvent.setup();
    render(<CapabilitiesView />);

    expect(screen.getByTestId('cap-card-k8s.rollout_rollback')).toBeInTheDocument();
    expect(screen.getByTestId('cap-card-l1-alert-normalizer')).toBeInTheDocument();
    expect(screen.getByTestId('cap-card-l2-finops-billing-mcp')).toBeInTheDocument();

    await user.click(screen.getByTestId('cap-filter-l1_wasm'));
    const l1Card = screen.getByTestId('cap-card-l1-alert-normalizer');
    expect(l1Card).toBeInTheDocument();
    expect(l1Card).toHaveTextContent('< 2 ms');
    expect(l1Card).toHaveTextContent('zero-FS/net');
    expect(screen.queryByTestId('cap-card-k8s.rollout_rollback')).not.toBeInTheDocument();
    expect(screen.queryByTestId('cap-card-l2-finops-billing-mcp')).not.toBeInTheDocument();

    await user.click(screen.getByTestId('cap-filter-l2_oci'));
    const l2Card = screen.getByTestId('cap-card-l2-finops-billing-mcp');
    expect(l2Card).toBeInTheDocument();
    expect(l2Card).toHaveTextContent('OCI · mTLS SPIFFE');
    expect(l2Card).toHaveTextContent('finops:billing:read');
    expect(l2Card).toHaveTextContent('TNR Guarded');
    expect(screen.queryByTestId('cap-card-l1-alert-normalizer')).not.toBeInTheDocument();

    await user.click(screen.getByTestId('cap-filter-core'));
    expect(screen.getByTestId('cap-card-k8s.rollout_rollback')).toBeInTheDocument();
    expect(screen.queryByTestId('cap-card-l2-finops-billing-mcp')).not.toBeInTheDocument();

    await user.click(screen.getByTestId('cap-filter-all'));
    expect(screen.getByTestId('cap-card-l1-alert-normalizer')).toBeInTheDocument();
    expect(screen.getByTestId('cap-card-l2-finops-billing-mcp')).toBeInTheDocument();
  });

  it('ConsolesView allows safe sample commands/SQL, blocks destructive patterns, and updates preview digest', async () => {
    const user = userEvent.setup();
    render(<ConsolesView />);

    expect(screen.getByText('Client Preview · Sample Rules')).toBeInTheDocument();
    expect(screen.getByText('Demo Preview (Unsigned)')).toBeInTheDocument();

    const initialHash = screen.getByTestId('audit-hash-bar').textContent;
    const input = screen.getByTestId('console-ast-input');
    const runBtn = screen.getByTestId('console-run-btn');

    // Web SSH allow
    await user.clear(input);
    await user.type(input, 'kubectl get pods -n checkout');
    await user.click(runBtn);
    expect(screen.queryByTestId('ast-violation-banner')).not.toBeInTheDocument();
    expect(screen.getByTestId('console-transcript')).toHaveTextContent('ALLOWED');
    const afterAllowHash = screen.getByTestId('audit-hash-bar').textContent;
    expect(afterAllowHash).not.toBe(initialHash);

    // Web SSH block
    await user.clear(input);
    await user.type(input, 'rm -rf /');
    await user.click(runBtn);
    const sshBanner = screen.getByTestId('ast-violation-banner');
    expect(sshBanner).toBeInTheDocument();
    expect(sshBanner).toHaveTextContent('AST Policy Violation');
    expect(sshBanner).toHaveTextContent('SSH-AST-001');

    // Switch to Read-Only SQL tab
    await user.click(screen.getByTestId('console-tab-sql'));
    expect(screen.queryByTestId('ast-violation-banner')).not.toBeInTheDocument();

    // SQL allow
    const sqlInput = screen.getByTestId('console-ast-input');
    await user.clear(sqlInput);
    await user.type(sqlInput, 'SELECT * FROM pg_stat_activity LIMIT 20');
    await user.click(runBtn);
    expect(screen.queryByTestId('ast-violation-banner')).not.toBeInTheDocument();
    expect(screen.getByTestId('console-transcript')).toHaveTextContent('pg_stat_activity');

    // SQL block
    await user.clear(sqlInput);
    await user.type(sqlInput, 'DROP TABLE orders');
    await user.click(runBtn);
    const sqlBanner = screen.getByTestId('ast-violation-banner');
    expect(sqlBanner).toBeInTheDocument();
    expect(sqlBanner).toHaveTextContent('SQL-AST-001');
    expect(sqlBanner).toHaveTextContent('DROP');
  });

  it('AuditView renders circuit breaker, retriever A/B, LegalHold toggle, and explicit Simulated Demo sleep result', async () => {
    const user = userEvent.setup();
    render(<AuditView />);

    expect(screen.getByTestId('circuit-breaker-card')).toHaveTextContent('L1 Normal');
    expect(screen.getByTestId('circuit-breaker-card')).toHaveTextContent('L4 Hard Trip (VCR)');
    expect(screen.getByText('Preview Only (Unverified)')).toBeInTheDocument();

    const retrieverStrip = screen.getByTestId('retriever-ab-strip');
    expect(retrieverStrip).toHaveTextContent('Baseline (BM25 + Dense)');
    expect(retrieverStrip).toHaveTextContent('HippoRAG PPR');
    expect(retrieverStrip).toHaveTextContent('A-MEM (Agentic Memory)');

    // Toggle LegalHold lock
    expect(screen.getByTestId('legal-hold-status')).toHaveTextContent('0 Active · Unlocked');
    await user.click(screen.getByTestId('legal-hold-toggle'));
    expect(screen.getByTestId('legal-hold-status')).toHaveTextContent('1 Active · WORM Locked');

    // Trigger Sleep Consolidation (explicit demo simulation)
    await user.click(screen.getByTestId('sleep-consolidation-btn'));
    const result = await screen.findByTestId('sleep-consolidation-result');
    expect(within(result).getByText('Simulated Demo')).toBeInTheDocument();
    expect(result).toHaveTextContent('19 consolidated');
    expect(result).toHaveTextContent('3 SOPs promoted');
  });

  it('AuditView shows explicit error banner when live sleep consolidation fails', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new Error('backend down'));
    render(<AuditView dataMode="live" />);

    await user.click(screen.getByTestId('sleep-consolidation-btn'));
    const err = await screen.findByTestId('sleep-consolidation-error');
    expect(err).toHaveTextContent('backend down');
    expect(screen.queryByTestId('sleep-consolidation-result')).not.toBeInTheDocument();
  });

  it('renders honest zh-CN client preview translations', async () => {
    await i18n.changeLanguage('zh-CN');
    render(<AssetsView />);
    expect(screen.getByText('前端预检（演示）')).toBeInTheDocument();
    expect(screen.getByText('主机与 eBPF 边')).toBeInTheDocument();
  });
});
