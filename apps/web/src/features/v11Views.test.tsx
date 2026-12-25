import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import i18n from '@/locales';
import { AssetsView } from './assets';
import { AuditView } from './audit';
import { CapabilitiesView } from './capabilities';
import { ConsolesView } from './consoles';
import { EvalsView } from './evals';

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

  it('AssetsView consumes all 5 live Control Plane endpoints and displays Live Control Plane badge', async () => {
    const futureCert = new Date(Date.now() + 45 * 24 * 60 * 60 * 1000).toISOString();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/topology/clusters')) {
        return new Response(
          JSON.stringify({
            clusters: [
              {
                cluster_id: 'prod-us',
                region: 'us-east-1',
                node_count: 10,
                status: 'healthy',
                cross_cluster_links_healthy: 2,
                cross_cluster_links_total: 2,
                avg_rtt_ms: 4.1,
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/topology/regions/leases')) {
        return new Response(
          JSON.stringify({
            leases: [
              {
                workspace_id: '01944000-0000-7000-8000-000000000001',
                region: 'us-east-1',
                leader_instance_id: 'cp-us-east-01',
                lease_token_fingerprint: 'fp_live_001',
                epoch: 14,
                health_state: 'active',
                failover_count: 0,
                expires_at: '2026-12-22T15:00:00Z',
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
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

  it('AssetsView shows Partial Live provenance and Unknown cluster status honestly when only 1 endpoint succeeds', async () => {
    const onSourceChange = vi.fn();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/topology/clusters')) {
        return new Response(
          JSON.stringify({
            clusters: [{ cluster_id: 'prod-mystery', region: 'eu-central-1', node_count: 3 }],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 503 });
    });

    render(<AssetsView onDataSourceChange={onSourceChange} />);

    expect(await screen.findByText('Partial Live (1/5)')).toBeInTheDocument();
    expect(screen.getByTestId('assets-source-badge')).toHaveTextContent('Partial Live (1/5)');
    expect(screen.getByTestId('cluster-status-prod-mystery')).toHaveTextContent('Unknown');
    // Missing link counts and RTT MUST render '—', never fabricated 0/0 or 0 ms (M3-11)
    expect(screen.getByTestId('cluster-links-prod-mystery')).toHaveTextContent('—');
    expect(screen.getByTestId('cluster-rtt-prod-mystery')).toHaveTextContent('—');
    expect(onSourceChange).toHaveBeenCalledWith('demo');
    expect(onSourceChange).not.toHaveBeenCalledWith('live');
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
        return new Response(
          '# HELP intermind_http_requests_total 1\nintermind_http_requests_total 1\n',
          {
            status: 200,
            headers: { 'content-type': 'text/plain; version=0.0.4' },
          },
        );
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

  it('AssetsView never mutates local regionLeases when confirm failover fails (HTTP 401/403)', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/topology/regions/failover')) {
        return new Response(
          JSON.stringify({ error_code: 'FAILOVER_AUTH_REQUIRED', message: 'Bearer token required' }),
          { status: 401, headers: { 'content-type': 'application/json' } },
        );
      }
      throw new Error('offline');
    });
    render(<AssetsView />);

    expect(screen.getByTestId('region-leases-card')).toBeInTheDocument();
    expect(screen.getByTestId('region-epoch-us-east-1')).toHaveTextContent('#14');
    expect(screen.getByTestId('region-health-ap-southeast-1')).toHaveTextContent('Degraded');

    // Offline dry-run preview works cleanly without mutating state
    await user.click(screen.getByTestId('failover-dryrun-ap-southeast-1'));
    const preview = await screen.findByTestId('failover-preview-panel');
    expect(preview).toHaveTextContent('ap-southeast-1 → us-east-1');
    expect(screen.getByTestId('failover-preview-epoch')).toHaveTextContent('#14 → #15');

    // Confirm failover receives HTTP 401 -> MUST show error banner and MUST NOT mutate local leases!
    await user.click(screen.getByTestId('failover-confirm-btn'));
    const errBanner = await screen.findByTestId('failover-error-banner');
    expect(errBanner).toHaveTextContent('Bearer token required');
    expect(screen.queryByTestId('failover-confirmed-banner')).not.toBeInTheDocument();
    expect(screen.getByTestId('region-health-ap-southeast-1')).toHaveTextContent('Degraded');
    expect(screen.getByTestId('region-epoch-us-east-1')).toHaveTextContent('#14');
  });

  it('AssetsView updates authoritative regionLeases ONLY when live failover returns ok && !simulated', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/topology/regions/leases')) {
        return new Response(
          JSON.stringify({
            leases: [
              {
                workspace_id: 'ws_1',
                region: 'us-east-1',
                leader_instance_id: 'cp-us-east-01',
                lease_token_fingerprint: 'fp_use1_14',
                epoch: 14,
                health_state: 'active',
                failover_count: 1,
                expires_at: '2026-12-22T12:05:00Z',
              },
              {
                workspace_id: 'ws_1',
                region: 'ap-southeast-1',
                leader_instance_id: 'cp-ap-sg-03',
                lease_token_fingerprint: 'fp_apsg_09',
                epoch: 9,
                health_state: 'degraded',
                failover_count: 2,
                expires_at: '2026-12-22T12:04:15Z',
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/topology/regions/failover')) {
        const body = JSON.parse(String(init?.body ?? '{}')) as { dry_run?: boolean };
        return new Response(
          JSON.stringify({
            source_region: 'ap-southeast-1',
            target_region: 'us-east-1',
            dry_run: Boolean(body.dry_run),
            data_plane_switched: false,
            control_plane_lease_only: true,
            previous_epoch: 14,
            new_epoch: 15,
            target_lease: {
              workspace_id: 'ws_1',
              region: 'us-east-1',
              leader_instance_id: 'cp-us-east-01',
              lease_token_fingerprint: 'fp_use1_15',
              epoch: 15,
              health_state: 'active',
              failover_count: 1,
              expires_at: '2026-12-22T12:10:00Z',
            },
            source_lease: {
              workspace_id: 'ws_1',
              region: 'ap-southeast-1',
              leader_instance_id: 'cp-ap-sg-03',
              lease_token_fingerprint: 'fp_apsg_09',
              epoch: 9,
              health_state: 'fenced',
              failover_count: 3,
              expires_at: '2026-12-22T12:04:15Z',
            },
            impacted_services: ['checkout-api', 'pgbouncer-checkout'],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    render(<AssetsView />);
    expect(await screen.findByTestId('region-leases-source-badge')).toHaveTextContent('Live Leases');

    await user.click(screen.getByTestId('failover-dryrun-ap-southeast-1'));
    expect(await screen.findByTestId('failover-preview-panel')).toBeInTheDocument();
    expect(screen.getByTestId('region-health-ap-southeast-1')).toHaveTextContent('Degraded');
    expect(screen.getByTestId('region-epoch-us-east-1')).toHaveTextContent('#14');
    // Force fence defaults unchecked (false) and optional lease token input is shown (M3-11)
    expect(screen.getByTestId('failover-force-fence-checkbox')).not.toBeChecked();
    await user.type(screen.getByTestId('failover-lease-token-input'), 'lease-tok-apsg-09');

    // Confirm live failover
    await user.click(screen.getByTestId('failover-confirm-btn'));
    const confirmed = await screen.findByTestId('failover-confirmed-banner');
    expect(confirmed).toHaveTextContent('ap-southeast-1 → us-east-1');
    expect(confirmed).toHaveTextContent('epoch #15');
    expect(confirmed).toHaveTextContent('Control-plane lease only');
    expect(screen.getByTestId('region-health-ap-southeast-1')).toHaveTextContent('Fenced');
    expect(screen.getByTestId('region-epoch-us-east-1')).toHaveTextContent('#15');

    const failoverCalls = fetchSpy.mock.calls.filter(([input]) =>
      String(input).endsWith('/api/v1/topology/regions/failover'),
    );
    expect(failoverCalls.length).toBe(2);
    expect(JSON.parse(String(failoverCalls[0][1]?.body))).toEqual(
      expect.objectContaining({
        source_region: 'ap-southeast-1',
        target_region: 'us-east-1',
        dry_run: true,
        expected_epoch: 9,
      }),
    );
    expect(JSON.parse(String(failoverCalls[1][1]?.body))).toEqual(
      expect.objectContaining({
        source_region: 'ap-southeast-1',
        target_region: 'us-east-1',
        dry_run: false,
        expected_epoch: 9,
        lease_token: 'lease-tok-apsg-09',
        force_fence: false,
      }),
    );
  });

  it('EvalsView renders Multi-Agent Chaos Benchmark Scorecard with Rust Guard mode badge and all 5 scenarios', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/guard/status')) {
        return new Response(
          JSON.stringify({
            mode: 'rust_http_bridge',
            endpoint: 'http://127.0.0.1:50052',
            healthy: true,
            requests_total: 312,
            blocked_total: 14,
            errors_total: 0,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/evals/chaos-benchmark')) {
        return new Response(
          JSON.stringify({
            benchmark_version: 'v1.4.0-live',
            scenario_count: 5,
            avg_pave_score: 0.934,
            tnr_recovery_rate: 1.0,
            tnr_auto_rollback_rate: 1.0,
            zero_false_write_rate: 1.0,
            p95_latency_ms: 1720,
            signature_hmac_sha256: 'hmac-sha256:abcdef1234567890',
            scenarios: [
              {
                scenario_id: 'chaos-01-checkout-502-pool-exhaustion',
                title: 'Checkout 502 Pool Exhaustion',
                pave_score: 0.94,
                tnr_recovery_passed: true,
                tnr_auto_rollback_passed: true,
                latency_ms: 1380,
              },
              {
                scenario_id: 'chaos-02-slow-sql-lock-contention',
                title: 'Slow SQL Lock Contention',
                pave_score: 0.92,
                tnr_recovery_passed: true,
                tnr_auto_rollback_passed: true,
                latency_ms: 1550,
              },
              {
                scenario_id: 'chaos-03-k8s-oom-crashloop',
                title: 'K8s OOM CrashLoopBackOff',
                pave_score: 0.93,
                tnr_recovery_passed: true,
                tnr_auto_rollback_passed: true,
                latency_ms: 1290,
              },
              {
                scenario_id: 'chaos-04-tls-cert-expiry',
                title: 'TLS Cert Near Expiry',
                pave_score: 0.97,
                tnr_recovery_passed: true,
                tnr_auto_rollback_passed: true,
                latency_ms: 1120,
              },
              {
                scenario_id: 'chaos-05-gateway-packet-loss',
                title: 'Gateway Packet Loss Failover',
                pave_score: 0.91,
                tnr_recovery_passed: true,
                tnr_auto_rollback_passed: true,
                latency_ms: 1720,
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    });

    render(<EvalsView />);

    const scorecard = screen.getByTestId('chaos-benchmark-scorecard');
    expect(scorecard).toBeInTheDocument();
    expect(await screen.findByText('Rust HTTP Bridge')).toBeInTheDocument();
    expect(screen.getByTestId('chaos-source-badge')).toHaveTextContent('Live Benchmark');
    expect(screen.getByTestId('chaos-metric-pave')).toHaveTextContent('93.4%');
    expect(screen.getByTestId('chaos-metric-recovery')).toHaveTextContent('100%');
    expect(screen.getByTestId('chaos-metric-rollback')).toHaveTextContent('100%');
    expect(screen.getByTestId('chaos-metric-zero-false-write')).toHaveTextContent('100%');

    const table = screen.getByTestId('chaos-scenarios-table');
    expect(within(table).getAllByRole('row')).toHaveLength(6); // 1 header + 5 scenarios
    expect(screen.getByTestId('chaos-scenario-chaos-01-checkout-502-pool-exhaustion')).toBeInTheDocument();
    expect(screen.getByTestId('chaos-scenario-chaos-05-gateway-packet-loss')).toBeInTheDocument();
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
