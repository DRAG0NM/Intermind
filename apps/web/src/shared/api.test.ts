import { describe, expect, it, vi } from 'vitest';
import type { IncidentSummary } from './types';
import {
  fetchCapabilities,
  fetchDatabases,
  fetchEntityTimeline,
  fetchFederatedClusters,
  fetchHarnessCard,
  fetchHarnessHealth,
  fetchIncidents,
  fetchK8sDeployments,
  fetchMemoryTimeline,
  fetchMetricsStatus,
  fetchNginxUpstreams,
  postInvestigationTnr,
  postMemoryRollback,
  postSleepConsolidation,
} from './api';

const SAMPLE_INCIDENTS: IncidentSummary[] = [
  {
    id: 'INC-2041',
    severity: 'P1',
    title: 'Checkout 502 Spike',
    service: 'checkout-api',
    alertCount: 12,
    age: '2m',
    status: 'awaiting_hitl',
  },
];

describe('shared/api dual-mode client & strict write honesty', () => {
  it('returns explicit demo simulation data when demoMode is forced', async () => {
    const fetchSpy = vi.fn();
    const res = await fetchIncidents(SAMPLE_INCIDENTS, {
      demoMode: true,
      fetchFn: fetchSpy as unknown as typeof fetch,
    });
    expect(res.source).toBe('demo');
    expect(res.simulated).toBe(true);
    expect(res.data).toEqual(SAMPLE_INCIDENTS);
    expect(fetchSpy).not.toHaveBeenCalled();

    const simTnr = await postInvestigationTnr(
      'INC-2041',
      {
        action: 'k8s.rollout_rollback',
        target: 'checkout-api:rev41',
        mode: 'approve',
      },
      { demoMode: true },
    );
    expect(simTnr.ok).toBe(true);
    expect(simTnr.simulated).toBe(true);
    if (simTnr.ok) {
      expect(simTnr.data.status).toBe('simulated');
      expect(simTnr.data.message).toContain('Simulated Demo');
    }

    const simRb = await postMemoryRollback(
      {
        sinceRecordedAt: '2026-12-22T04:41:50Z',
        provenanceHashes: ['sha256:dead06'],
        dryRun: true,
      },
      ['fact-1', 'fact-2'],
      { demoMode: true },
    );
    expect(simRb.ok).toBe(true);
    expect(simRb.simulated).toBe(true);
    if (simRb.ok) {
      expect(simRb.data.affectedCount).toBe(2);
    }

    const simSleep = await postSleepConsolidation({ demoMode: true });
    expect(simSleep.ok).toBe(true);
    expect(simSleep.simulated).toBe(true);
    if (simSleep.ok) {
      expect(simSleep.data.status).toBe('simulated');
    }
  });

  it('falls back on GET reads but NEVER fakes success on failed POST writes', async () => {
    const failingFetch = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'));

    // GET reads fall back cleanly with source='demo'
    const incRes = await fetchIncidents(SAMPLE_INCIDENTS, {
      fetchFn: failingFetch as unknown as typeof fetch,
    });
    expect(incRes.source).toBe('demo');
    expect(incRes.data).toEqual(SAMPLE_INCIDENTS);
    expect(incRes.error).toContain('Failed to fetch');

    const memRes = await fetchEntityTimeline(
      'urn:k8s:prod:checkout/deployment/checkout-api',
      {},
      undefined,
      { fetchFn: failingFetch as unknown as typeof fetch },
    );
    expect(memRes.source).toBe('demo');
    expect(memRes.data.entityUrn).toBe('urn:k8s:prod:checkout/deployment/checkout-api');

    const cardRes = await fetchHarnessCard(
      {
        modelId: 'mock',
        promptVer: 'v1.0',
        guardPolicyVer: 'g1',
        memoryPolicyVer: 'm1',
        paveCausalScore: 0.91,
        citationAccuracy: 1,
        securityPassRate: 1,
        avgTokenCost: '$0.04',
        p95Latency: '4s',
      },
      { fetchFn: failingFetch as unknown as typeof fetch },
    );
    expect(cardRes.source).toBe('demo');
    expect(cardRes.data.paveCausalScore).toBe(0.91);

    const capRes = await fetchCapabilities(
      [{ capability: 'k8s.rollout_rollback', risk_level: 'high', requires_hitl: true }],
      { fetchFn: failingFetch as unknown as typeof fetch },
    );
    expect(capRes.source).toBe('demo');
    expect(capRes.data).toHaveLength(1);

    // POST writes MUST fail explicitly (NEVER fake approved/completed/affected facts)
    const tnrFail = await postInvestigationTnr(
      'INC-2041',
      {
        action: 'k8s.rollout_rollback',
        target: 'checkout-api:rev41',
        mode: 'approve',
      },
      { fetchFn: failingFetch as unknown as typeof fetch },
    );
    expect(tnrFail.ok).toBe(false);
    expect(tnrFail.data).toBeNull();
    expect(tnrFail.simulated).toBe(false);
    expect(tnrFail.error).toContain('Failed to fetch');

    const rbFail = await postMemoryRollback(
      {
        sinceRecordedAt: '2026-12-22T04:41:50Z',
        provenanceHashes: ['sha256:dead06'],
        dryRun: false,
      },
      ['fact-1', 'fact-2'],
      { fetchFn: failingFetch as unknown as typeof fetch },
    );
    expect(rbFail.ok).toBe(false);
    expect(rbFail.data).toBeNull();
    expect(rbFail.simulated).toBe(false);

    const sleepFail = await postSleepConsolidation({
      fetchFn: failingFetch as unknown as typeof fetch,
    });
    expect(sleepFail.ok).toBe(false);
    expect(sleepFail.data).toBeNull();
    expect(sleepFail.simulated).toBe(false);
  });

  it('never backfills empty live arrays with static mock data', async () => {
    const emptyIncFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ incidents: [] }),
    });
    const incRes = await fetchIncidents(SAMPLE_INCIDENTS, {
      fetchFn: emptyIncFetch as unknown as typeof fetch,
    });
    expect(incRes.source).toBe('live');
    expect(incRes.data).toEqual([]);

    const emptyCapFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ capabilities: [] }),
    });
    const capRes = await fetchCapabilities(
      [{ capability: 'k8s.rollout_rollback', risk_level: 'high', requires_hitl: true }],
      { fetchFn: emptyCapFetch as unknown as typeof fetch },
    );
    expect(capRes.source).toBe('live');
    expect(capRes.data).toEqual([]);
  });

  it('maps FastAPI DTO shapes for incidents, harnessCard, TNR, and sleep consolidation', async () => {
    const okIncFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        incidents: [
          {
            incident_id: 'INC-9001',
            severity: 'p1',
            title: 'Live backend alert',
            primary_urn: 'urn:k8s:prod:orders/deployment/orders-api',
            alert_codes: ['HTTP_5XX_SPIKE', 'PG_POOL_SATURATED'],
            status: 'investigating',
          },
        ],
      }),
    });

    const incRes = await fetchIncidents(SAMPLE_INCIDENTS, {
      harnessUrl: 'http://harness.test:8000',
      fetchFn: okIncFetch as unknown as typeof fetch,
    });
    expect(incRes.source).toBe('live');
    expect(incRes.data[0].id).toBe('INC-9001');
    expect(incRes.data[0].service).toBe('orders-api');
    expect(incRes.data[0].alertCount).toBe(2);

    const cardFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        harnessCard: {
          model_id: 'intermind-live-v1',
          prompt_ver: 'p-2026',
          guard_policy_ver: 'g-1.1',
          memory_policy_ver: 'm-1.1',
          pave_causal_score: 0.88,
          citation_accuracy: 0.95,
          security_redteam_passed: true,
          avg_token_savings_pct: 62.5,
          p95_latency_ms: 1420,
          card_sha256: 'abc123',
        },
        cases: [],
      }),
    });
    const cardRes = await fetchHarnessCard(
      {
        modelId: 'fallback',
        promptVer: 'v0',
        guardPolicyVer: 'g0',
        memoryPolicyVer: 'm0',
        paveCausalScore: 0,
        citationAccuracy: 0,
        securityPassRate: 0,
        avgTokenCost: '$0',
        p95Latency: '0ms',
      },
      { fetchFn: cardFetch as unknown as typeof fetch },
    );
    expect(cardRes.source).toBe('live');
    expect(cardRes.data.modelId).toBe('intermind-live-v1');
    expect(cardRes.data.paveCausalScore).toBe(0.88);
    expect(cardRes.data.p95Latency).toBe('1420 ms');

    const tnrFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        txn_id: 'tnr_live_1',
        state: 'dry_run_ok',
        dry_run: true,
        pre_snapshot_id: 'snap_live_9',
        invariant_results: [
          { metric: 'http_5xx_rate', op: '<', threshold: 0.01, observed: 0.002, passed: true },
        ],
      }),
    });
    const tnrRes = await postInvestigationTnr(
      'INC-2041',
      {
        action: 'k8s.rollout_rollback',
        target: 'checkout-api:rev41',
        mode: 'dry_run',
      },
      { fetchFn: tnrFetch as unknown as typeof fetch },
    );
    expect(tnrFetch).toHaveBeenCalledWith(
      expect.stringContaining('/api/v1/investigations/INC-2041/tnr'),
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          dryRun: true,
          capability: 'k8s.rollout_rollback',
          targetVersion: 'checkout-api:rev41',
        }),
      }),
    );
    expect(tnrRes.ok).toBe(true);
    if (tnrRes.ok) {
      expect(tnrRes.data.status).toBe('dry_run');
      expect(tnrRes.data.invariantsVerified).toBe(true);
      expect(tnrRes.data.snapshotId).toBe('snap_live_9');
    }

    const sleepFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        run_id: 'sleep_live_7',
        started_at: '2026-12-22T04:00:00Z',
        completed_at: '2026-12-22T04:00:01.250Z',
        episodes_processed: 42,
        facts_promoted: 7,
        facts_quarantined: 1,
        facts_blocked: 2,
        skills_promoted: 3,
        negative_lessons_recorded: 1,
      }),
    });
    const sleepRes = await postSleepConsolidation({ fetchFn: sleepFetch as unknown as typeof fetch });
    expect(sleepRes.ok).toBe(true);
    if (sleepRes.ok) {
      expect(sleepRes.data.runId).toBe('sleep_live_7');
      expect(sleepRes.data.factsScanned).toBe(42);
      expect(sleepRes.data.factsConsolidated).toBe(7);
      expect(sleepRes.data.sopsPromoted).toBe(3);
      expect(sleepRes.data.durationMs).toBe(1250);
    }
  });

  it('supports abortable fetchMemoryTimeline queries with entity and as_of params', async () => {
    const controller = new AbortController();
    const okFetch = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toContain('/api/v1/memory/timeline?');
      expect(String(input)).toContain('entity=urn%3Ak8s%3Aprod%3Acheckout%2Fdeployment%2Fcheckout-api');
      expect(String(input)).toContain('as_of=2026-12-21T02%3A00%3A00Z');
      expect(init?.signal).toBeDefined();
      return {
        ok: true,
        json: async () => ({
          workspaceId: 'ws_1',
          entityUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
          asOf: '2026-12-21T02:00:00Z',
          asOfSystemTime: null,
          facts: [
            {
              fact_key: 'db.max_pool_size',
              value: 250,
              valid_from: '2026-12-21T02:00:00Z',
              valid_to: '2026-12-22T04:38:59Z',
              provenance_hash: 'sha256:live250',
            },
          ],
          activeFacts: [
            {
              fact_key: 'db.max_pool_size',
              value: 250,
              valid_from: '2026-12-21T02:00:00Z',
              valid_to: '2026-12-22T04:38:59Z',
              provenance_hash: 'sha256:live250',
            },
          ],
        }),
      };
    });

    const liveRes = await fetchMemoryTimeline(
      'urn:k8s:prod:checkout/deployment/checkout-api',
      '2026-12-21T02:00:00Z',
      controller.signal,
      { fetchFn: okFetch as unknown as typeof fetch },
    );
    expect(liveRes.source).toBe('live');
    expect(liveRes.data.facts).toHaveLength(1);
    expect(liveRes.data.activeFacts[0].value).toBe(250);

    // Pre-aborted signal falls back without calling fetch
    const abortCtrl = new AbortController();
    abortCtrl.abort();
    const abortedFetch = vi.fn();
    const abortRes = await fetchMemoryTimeline(
      'urn:k8s:prod:checkout/deployment/checkout-api',
      '2026-12-21T02:00:00Z',
      abortCtrl.signal,
      { fetchFn: abortedFetch as unknown as typeof fetch },
    );
    expect(abortRes.source).toBe('demo');
    expect(abortedFetch).not.toHaveBeenCalled();
  });

  it('fetches multi-domain K8s, database, and Nginx inventory with honest fallback', async () => {
    const failingFetch = vi.fn().mockRejectedValue(new Error('cp unreachable'));
    const k8sFallback = await fetchK8sDeployments([], {
      fetchFn: failingFetch as unknown as typeof fetch,
    });
    const dbFallback = await fetchDatabases([], {
      fetchFn: failingFetch as unknown as typeof fetch,
    });
    const nginxFallback = await fetchNginxUpstreams([], {
      fetchFn: failingFetch as unknown as typeof fetch,
    });
    expect(k8sFallback.source).toBe('demo');
    expect(dbFallback.source).toBe('demo');
    expect(nginxFallback.source).toBe('demo');

    const okFetch = vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/k8s/deployments')) {
        return { ok: true, json: async () => ({ deployments: [{ name: 'api-live', namespace: 'prod', revision: 7 }] }) };
      }
      if (url.endsWith('/api/v1/databases')) {
        return { ok: true, json: async () => ({ instances: [{ name: 'pg-live', engine: 'postgres', pool_max_conns: 80, pool_active_conns: 20 }] }) };
      }
      if (url.endsWith('/api/v1/nginx/upstreams')) {
        return { ok: true, json: async () => ({ upstreams: [{ name: 'gw-live', status: 'healthy', vhosts: [] }] }) };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    });

    const k8sLive = await fetchK8sDeployments([], { fetchFn: okFetch as unknown as typeof fetch });
    const dbLive = await fetchDatabases([], { fetchFn: okFetch as unknown as typeof fetch });
    const nginxLive = await fetchNginxUpstreams([], { fetchFn: okFetch as unknown as typeof fetch });

    expect(k8sLive.source).toBe('live');
    expect(k8sLive.data[0].name).toBe('api-live');
    expect(dbLive.source).toBe('live');
    expect(dbLive.data[0].name).toBe('pg-live');
    expect(nginxLive.source).toBe('live');
    expect(nginxLive.data[0].name).toBe('gw-live');
  });

  it('parses /healthz runtime backend telemetry and probes /metrics status', async () => {
    const okFetch = vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/healthz')) {
        return {
          ok: true,
          json: async () => ({
            status: 'ok',
            service: 'intermind-harness',
            version: '1.2.0',
            offlineVcrDemo: false,
            storageBackend: 'postgres',
            natsWorkerActive: true,
            llmProviderMode: 'openai_compatible',
          }),
        };
      }
      if (url.endsWith('/metrics')) {
        return { ok: true, text: async () => '# HELP intermind_requests_total 1\n' };
      }
      return { ok: false, status: 404 };
    });

    const health = await fetchHarnessHealth({ fetchFn: okFetch as unknown as typeof fetch });
    expect(health.source).toBe('live');
    expect(health.data.storageBackend).toBe('postgres');
    expect(health.data.natsWorkerActive).toBe(true);
    expect(health.data.llmProviderMode).toBe('openai_compatible');

    const metricsStatus = await fetchMetricsStatus({ fetchFn: okFetch as unknown as typeof fetch });
    expect(metricsStatus).toBe('online');

    const failFetch = vi.fn().mockRejectedValue(new Error('offline'));
    const offlineHealth = await fetchHarnessHealth({ fetchFn: failFetch as unknown as typeof fetch });
    expect(offlineHealth.source).toBe('demo');
    expect(offlineHealth.data.storageBackend).toBe('unavailable');
    expect(await fetchMetricsStatus({ fetchFn: failFetch as unknown as typeof fetch })).toBe('offline');
  });

  it('fetches federated clusters from /api/v1/topology/clusters with honest offline fallback', async () => {
    const failingFetch = vi.fn().mockRejectedValue(new Error('topology unreachable'));
    const fallbackClusters = [
      {
        id: 'prod-us-east',
        region: 'us-east-1',
        status: 'healthy' as const,
        nodeCount: 12,
        crossClusterLinksHealthy: 2,
        crossClusterLinksTotal: 2,
        avgRttMs: 4.5,
      },
    ];
    const offlineRes = await fetchFederatedClusters(fallbackClusters, {
      fetchFn: failingFetch as unknown as typeof fetch,
    });
    expect(offlineRes.source).toBe('demo');
    expect(offlineRes.simulated).toBe(true);
    expect(offlineRes.data).toEqual(fallbackClusters);

    const okFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        clusters: [
          {
            id: 'prod-eu-west',
            region: 'eu-west-1',
            status: 'degraded',
            node_count: 16,
            cross_cluster_links_healthy: 1,
            cross_cluster_links_total: 2,
            avg_rtt_ms: 9.2,
            transport: 'yamux',
          },
        ],
      }),
    });
    const liveRes = await fetchFederatedClusters([], {
      controlPlaneUrl: 'http://cp.test:8080',
      fetchFn: okFetch as unknown as typeof fetch,
    });
    expect(okFetch).toHaveBeenCalledWith(
      'http://cp.test:8080/api/v1/topology/clusters',
      expect.objectContaining({ method: 'GET' }),
    );
    expect(liveRes.source).toBe('live');
    expect(liveRes.data).toEqual([
      {
        id: 'prod-eu-west',
        region: 'eu-west-1',
        status: 'degraded',
        nodeCount: 16,
        crossClusterLinksHealthy: 1,
        crossClusterLinksTotal: 2,
        avgRttMs: 9.2,
        transport: 'yamux',
      },
    ]);

    // Never backfill empty live array
    const emptyFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ clusters: [] }),
    });
    const emptyRes = await fetchFederatedClusters(fallbackClusters, {
      fetchFn: emptyFetch as unknown as typeof fetch,
    });
    expect(emptyRes.source).toBe('live');
    expect(emptyRes.data).toEqual([]);
  });
});
