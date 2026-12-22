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
    expect(screen.getByTestId('assets-source-badge')).toHaveTextContent(/Syncing inventory…|Demo Snapshot/);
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

  it('AssetsView consumes live K8s, database, and Nginx payloads and displays Live Control Plane badge', async () => {
    const futureCert = new Date(Date.now() + 45 * 24 * 60 * 60 * 1000).toISOString();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/k8s/deployments')) {
        return new Response(
          JSON.stringify({
            deployments: [
              {
                id: 'dep-live-1',
                name: 'billing-worker',
                namespace: 'billing',
                image: 'ghcr.io/intermind/billing:9.2',
                replicas: 5,
                available_replicas: 5,
                revision: 9,
                status: 'healthy',
                rollout_history: [{ revision: 9 }],
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/databases')) {
        return new Response(
          JSON.stringify({
            instances: [
              {
                id: 'db-live-1',
                name: 'billing-pg-live',
                engine: 'postgres',
                pool_max_conns: 120,
                pool_active_conns: 36,
                status: 'online',
                metadata: { waiting: '1', replica_lag: '4 ms', pool_mode: 'transaction' },
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/nginx/upstreams')) {
        return new Response(
          JSON.stringify({
            upstreams: [
              {
                id: 'ngx-live-1',
                name: 'edge-billing-live',
                cluster: 'prod-us',
                status: 'healthy',
                version_tag: 'v3',
                last_test_passed: true,
                backends: [{ address: '10.0.0.1:8080', status: 'up' }],
                vhosts: [
                  {
                    server_name: 'billing.prod.intermind.io',
                    listen_port: 443,
                    upstream_name: 'edge-billing-live',
                    tls_enabled: true,
                    cert_expires_at: futureCert,
                  },
                ],
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    const user = userEvent.setup();
    render(<AssetsView />);

    expect(await screen.findByText('Live Control Plane')).toBeInTheDocument();

    await user.click(screen.getByTestId('assets-tab-k8s'));
    expect(screen.getByText('billing-worker')).toBeInTheDocument();
    expect(screen.getByText('ghcr.io/intermind/billing:9.2')).toBeInTheDocument();

    await user.click(screen.getByTestId('assets-tab-databases'));
    expect(screen.getByText('billing-pg-live')).toBeInTheDocument();
    expect(screen.getAllByText('36/120').length).toBeGreaterThanOrEqual(1);

    await user.click(screen.getByTestId('assets-tab-nginx'));
    expect(screen.getByText('edge-billing-live')).toBeInTheDocument();
    expect(screen.getByText('billing.prod.intermind.io')).toBeInTheDocument();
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

  it('AuditView displays live /healthz runtime backend telemetry and /metrics status', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/healthz')) {
        return new Response(
          JSON.stringify({
            status: 'ok',
            service: 'intermind-harness',
            version: '1.2.0',
            offlineVcrDemo: false,
            storageBackend: 'postgres',
            natsWorkerActive: true,
            llmProviderMode: 'openai_compatible',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/metrics')) {
        return new Response('# HELP intermind_up 1\n', {
          status: 200,
          headers: { 'content-type': 'text/plain' },
        });
      }
      return new Response('{}', { status: 404 });
    });

    render(<AuditView dataMode="live" />);

    expect(await screen.findByText('Live Harness')).toBeInTheDocument();
    expect(screen.getByTestId('telemetry-storage-backend')).toHaveTextContent('postgres');
    expect(screen.getByTestId('telemetry-nats-worker')).toHaveTextContent('Active');
    expect(screen.getByTestId('telemetry-llm-provider')).toHaveTextContent('openai_compatible');
    expect(screen.getByTestId('telemetry-metrics-status')).toHaveTextContent('Online');
  });

  it('AuditView shows explicit error banner when live sleep consolidation fails', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/memory/sleep/run')) {
        throw new Error('backend down');
      }
      return new Response('{}', { status: 503 });
    });
    render(<AuditView dataMode="live" />);

    await user.click(screen.getByTestId('sleep-consolidation-btn'));
    const err = await screen.findByTestId('sleep-consolidation-error');
    expect(err).toHaveTextContent('backend down');
    expect(screen.queryByTestId('sleep-consolidation-result')).not.toBeInTheDocument();
  });

  it('AssetsView renders federated cluster strip and interactively filters hosts, K8s, and DBs', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('offline'));
    render(<AssetsView />);

    const strip = screen.getByTestId('federated-clusters-strip');
    expect(strip).toBeInTheDocument();
    expect(screen.getByTestId('federation-source-badge')).toHaveTextContent('Offline Topology');
    expect(screen.getByTestId('cluster-filter-prod-us-east')).toBeInTheDocument();
    expect(screen.getByTestId('cluster-filter-prod-eu-west')).toBeInTheDocument();
    expect(screen.getByTestId('cluster-filter-prod-ap-sg')).toBeInTheDocument();

    // Unfiltered shows all 3 hosts
    expect(screen.getByText('edge-gw-01.prod')).toBeInTheDocument();
    expect(screen.getByText('checkout-node-04.prod')).toBeInTheDocument();
    expect(screen.getByText('pg-pool-node-02.prod')).toBeInTheDocument();

    // Filter to prod-ap-sg
    await user.click(screen.getByTestId('cluster-filter-prod-ap-sg'));
    expect(screen.getByTestId('cluster-filter-prod-ap-sg')).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByText('checkout-node-04.prod')).toBeInTheDocument();
    expect(screen.queryByText('edge-gw-01.prod')).not.toBeInTheDocument();
    expect(screen.queryByText('pg-pool-node-02.prod')).not.toBeInTheDocument();

    // K8s tab respects prod-ap-sg filter
    await user.click(screen.getByTestId('assets-tab-k8s'));
    expect(screen.getByText('checkout-api')).toBeInTheDocument();
    expect(screen.queryByText('orders-worker')).not.toBeInTheDocument();
    expect(screen.queryByText('payments-gateway')).not.toBeInTheDocument();

    // DB tab respects prod-ap-sg filter
    await user.click(screen.getByTestId('assets-tab-databases'));
    expect(screen.getByText('checkout-pg-primary')).toBeInTheDocument();
    expect(screen.queryByText('checkout-pg-replica-01')).not.toBeInTheDocument();
    expect(screen.queryByText('intermind-memory-db')).not.toBeInTheDocument();

    // Reset via All Clusters
    await user.click(screen.getByTestId('cluster-filter-all'));
    expect(screen.getByText('checkout-pg-primary')).toBeInTheDocument();
    expect(screen.getByText('checkout-pg-replica-01')).toBeInTheDocument();
    expect(screen.getByText('intermind-memory-db')).toBeInTheDocument();
  });

  it('renders honest zh-CN client preview translations', async () => {
    await i18n.changeLanguage('zh-CN');
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('offline'));
    render(<AssetsView />);
    expect(screen.getByText('前端预检（演示）')).toBeInTheDocument();
    expect(screen.getByText('主机与 eBPF 边')).toBeInTheDocument();
    expect(await screen.findByText('演示快照')).toBeInTheDocument();
  });
});
