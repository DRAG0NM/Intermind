import { afterEach, describe, expect, it, vi } from 'vitest';
import type { IncidentSummary } from './types';
import {
  clearAuthSession,
  getAuthHeaders,
  getAuthSession,
  isAuthenticated,
  setAuthSession,
  subscribeAuthSession,
} from './auth';
import {
  DEFAULT_TNR_WRITE_TIMEOUT_MS,
  approveTnrProposal,
  createTnrProposal,
  executeTnrAction,
  fetchCapabilities,
  fetchChaosBenchmark,
  fetchDatabases,
  fetchEntityTimeline,
  fetchFederatedClusters,
  fetchGuardStatus,
  fetchHarnessCard,
  fetchHarnessHealth,
  fetchIncidents,
  fetchK8sDeployments,
  fetchMemoryTimeline,
  fetchMetricsStatus,
  fetchNginxUpstreams,
  fetchRegionLeases,
  fetchTNRStatus,
  getControlPlaneBaseUrl,
  getHarnessBaseUrl,
  getHarnessStreamUrl,
  postInvestigationTnr,
  postMemoryRollback,
  postSleepConsolidation,
  reconcileTNRExecution,
  sanitizeBaseUrl,
  triggerRegionFailover,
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
  afterEach(() => {
    clearAuthSession();
  });

  it('injects Authorization Bearer headers from auth.ts across GET and POST requests and clears cleanly', async () => {
    const listener = vi.fn();
    const unsub = subscribeAuthSession(listener);

    expect(isAuthenticated()).toBe(false);
    expect(getAuthHeaders()).toEqual({});

    setAuthSession({
      token: 'hmac-token-operator-123',
      workspaceId: '01944000-0000-7000-8000-000000000099',
      actorRole: 'operator',
    });
    expect(isAuthenticated()).toBe(true);
    expect(getAuthSession().actorRole).toBe('operator');
    expect(getAuthHeaders()).toEqual({ Authorization: 'Bearer hmac-token-operator-123' });
    expect(listener).toHaveBeenCalledTimes(1);

    const fetchSpy = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ incidents: [] }),
    });
    await fetchIncidents(SAMPLE_INCIDENTS, { fetchFn: fetchSpy as unknown as typeof fetch });
    expect(fetchSpy).toHaveBeenCalledWith(
      expect.stringContaining('/api/v1/incidents'),
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: 'Bearer hmac-token-operator-123',
        }),
      }),
    );

    const postSpy = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        run_id: 'sleep_auth_1',
        episodes_processed: 1,
        facts_promoted: 1,
      }),
    });
    await postSleepConsolidation({ fetchFn: postSpy as unknown as typeof fetch });
    expect(postSpy).toHaveBeenCalledWith(
      expect.stringContaining('/api/v1/memory/sleep/run'),
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({
          Authorization: 'Bearer hmac-token-operator-123',
        }),
      }),
    );

    clearAuthSession();
    expect(isAuthenticated()).toBe(false);
    expect(getAuthHeaders()).toEqual({});
    unsub();
  });

  it('keeps Bearer token strictly in-memory by default and clears session on HTTP 401 (M3-09)', async () => {
    window.sessionStorage.clear();
    setAuthSession({ token: 'in-memory-secret-token', actorRole: 'operator' });
    expect(isAuthenticated()).toBe(true);
    expect(window.sessionStorage.getItem('intermind.auth.session.v1')).toBeNull();

    // Explicit opt-in persists to sessionStorage; subsequent default setAuthSession clears it
    setAuthSession(
      { token: 'persisted-opt-in-token', actorRole: 'admin' },
      { persistInSession: true },
    );
    expect(window.sessionStorage.getItem('intermind.auth.session.v1')).toContain(
      'persisted-opt-in-token',
    );

    setAuthSession({ token: 'back-to-memory-only', actorRole: 'operator' });
    expect(window.sessionStorage.getItem('intermind.auth.session.v1')).toBeNull();

    // HTTP 401 when session token was attached clears auth session automatically
    const unauthorizedFetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 401,
      json: async () => ({ message: 'token expired' }),
    });
    const res = await fetchIncidents(SAMPLE_INCIDENTS, {
      fetchFn: unauthorizedFetch as unknown as typeof fetch,
    });
    expect(res.source).toBe('demo');
    expect(isAuthenticated()).toBe(false);
    expect(getAuthHeaders()).toEqual({});
  });

  it('supports two-step TNR proposal -> approval -> execute flow and respects simulated/incidentMitigated flags', async () => {
    setAuthSession({ token: 'operator-tok', actorRole: 'operator' });

    const fetchSpy = vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/incidents/INC-2041/tnr/proposals')) {
        return {
          ok: true,
          json: async () => ({
            incidentId: 'INC-2041',
            proposalId: 'prop_01',
            txnId: 'tnr_01_inc2041',
            capability: 'k8s.rollout_rollback',
            targetVersion: 'checkout-api:rev41',
            status: 'pending_approval',
            simulated: false,
          }),
        };
      }
      if (url.endsWith('/api/v1/incidents/INC-2041/tnr/approvals')) {
        return {
          ok: true,
          json: async () => ({
            incidentId: 'INC-2041',
            txnId: 'tnr_01_inc2041',
            proposalId: 'prop_01',
            approvedBy: 'sre-alice',
            approvalToken: 'single-use-approval-tok-99',
            simulated: true,
          }),
        };
      }
      if (url.endsWith('/api/v1/investigations/INC-2041/tnr')) {
        return {
          ok: true,
          json: async () => ({
            txn_id: 'tnr_01_inc2041',
            state: 'succeeded',
            pre_snapshot_id: 'snap_01',
            simulated: true,
            incidentMitigated: false,
            approvedBy: 'sre-alice',
            invariant_results: [
              { metric: 'error_rate_5xx', op: '<', threshold: 0.02, observed: 0.002, passed: true },
            ],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({ message: 'not found' }) };
    });

    const propRes = await createTnrProposal(
      'INC-2041',
      {
        txnId: 'tnr_01_inc2041',
        capability: 'k8s.rollout_rollback',
        targetVersion: 'checkout-api:rev41',
      },
      undefined,
      { fetchFn: fetchSpy as unknown as typeof fetch },
    );
    expect(propRes.ok).toBe(true);
    if (propRes.ok) {
      expect(propRes.data.proposalId).toBe('prop_01');
    }

    const appRes = await approveTnrProposal(
      'INC-2041',
      {
        txnId: 'tnr_01_inc2041',
        proposalId: 'prop_01',
        capability: 'k8s.rollout_rollback',
        targetVersion: 'checkout-api:rev41',
      },
      undefined,
      { fetchFn: fetchSpy as unknown as typeof fetch },
    );
    expect(appRes.ok).toBe(true);
    expect(appRes.ok && appRes.data.approvalToken).toBe('single-use-approval-tok-99');

    const execRes = await executeTnrAction(
      'INC-2041',
      {
        action: 'k8s.rollout_rollback',
        target: 'checkout-api:rev41',
        mode: 'approve',
        txnId: 'tnr_01_inc2041',
        approvalToken: appRes.ok ? appRes.data.approvalToken : undefined,
      },
      undefined,
      { fetchFn: fetchSpy as unknown as typeof fetch },
    );
    expect(execRes.ok).toBe(true);
    expect(execRes.simulated).toBe(true);
    if (execRes.ok) {
      expect(execRes.data.simulated).toBe(true);
      expect(execRes.data.incidentMitigated).toBe(false);
      expect(execRes.data.status).toBe('simulated');
    }

    const execCall = fetchSpy.mock.calls.find(([url]) =>
      String(url).endsWith('/api/v1/investigations/INC-2041/tnr'),
    );
    expect(execCall).toBeDefined();
    expect(JSON.parse(String(execCall?.[1]?.body))).toEqual(
      expect.objectContaining({
        approvalToken: 'single-use-approval-tok-99',
        txnId: 'tnr_01_inc2041',
      }),
    );
  });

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
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'text/plain; version=0.0.4; charset=utf-8' }),
          text: async () =>
            '# HELP intermind_http_requests_total Total HTTP requests\nintermind_http_requests_total 42\n',
        };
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

    // SPA HTML fallback 200 MUST NEVER be treated as Prometheus metrics online (M3-10)
    const spaHtmlFallbackFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'text/html; charset=utf-8' }),
      text: async () => '<!doctype html><html><body>Intermind SPA</body></html>',
    });
    expect(
      await fetchMetricsStatus({ fetchFn: spaHtmlFallbackFetch as unknown as typeof fetch }),
    ).toBe('offline');

    // text/plain missing intermind_http_requests_total MUST also be treated as offline
    const unrelatedTextFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'text/plain' }),
      text: async () => 'hello world',
    });
    expect(
      await fetchMetricsStatus({ fetchFn: unrelatedTextFetch as unknown as typeof fetch }),
    ).toBe('offline');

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

    // Missing cluster status, links, and RTT MUST map to 'unknown'/null (never fabricated 0) (M3-11)
    const missingStatusFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        clusters: [
          {
            cluster_id: 'prod-minimal',
            region: 'us-west-2',
            node_count: 4,
          },
        ],
      }),
    });
    const minimalRes = await fetchFederatedClusters([], {
      fetchFn: missingStatusFetch as unknown as typeof fetch,
    });
    expect(minimalRes.source).toBe('live');
    expect(minimalRes.data[0].status).toBe('unknown');
    expect(minimalRes.data[0].crossClusterLinksHealthy).toBeNull();
    expect(minimalRes.data[0].crossClusterLinksTotal).toBeNull();
    expect(minimalRes.data[0].avgRttMs).toBeNull();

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

  it('aligns region leases & failover with Go control-plane snake_case contract and NEVER falls back on failed writes', async () => {
    const failingFetch = vi.fn().mockRejectedValue(new Error('cp offline'));
    const offlineLeases = await fetchRegionLeases(undefined, {
      fetchFn: failingFetch as unknown as typeof fetch,
    });
    expect(offlineLeases.source).toBe('demo');
    expect(offlineLeases.simulated).toBe(true);
    expect(offlineLeases.data).toHaveLength(3);
    expect(offlineLeases.data.map((l) => l.region)).toEqual([
      'us-east-1',
      'eu-west-1',
      'ap-southeast-1',
    ]);

    // Go GET /regions/leases returns lease_token_fingerprint (NEVER raw lease_token)
    const okLeasesFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        leases: [
          {
            workspace_id: 'ws_live_1',
            region: 'us-west-2',
            leader_instance_id: 'cp-us-west-09',
            lease_token_fingerprint: 'a1b2c3d4e5f6',
            epoch: 22,
            health_state: 'draining',
            failover_count: 3,
            expires_at: '2026-12-22T15:00:00Z',
          },
        ],
        count: 1,
      }),
    });
    const liveLeases = await fetchRegionLeases(undefined, {
      controlPlaneUrl: 'http://cp.test:8080',
      fetchFn: okLeasesFetch as unknown as typeof fetch,
    });
    expect(okLeasesFetch).toHaveBeenCalledWith(
      'http://cp.test:8080/api/v1/topology/regions/leases',
      expect.objectContaining({ method: 'GET' }),
    );
    expect(liveLeases.source).toBe('live');
    expect(liveLeases.data).toEqual([
      {
        workspaceId: 'ws_live_1',
        region: 'us-west-2',
        leaderInstanceId: 'cp-us-west-09',
        leaseTokenFingerprint: 'a1b2c3d4e5f6',
        epoch: 22,
        healthState: 'draining',
        failoverCount: 3,
        expiresAt: '2026-12-22T15:00:00Z',
      },
    ]);
    expect(liveLeases.data[0].leaseToken).toBeUndefined();

    // Explicit offline dry-run preview is allowed ONLY when dryRun: true AND demoMode: true
    const demoDryRun = await triggerRegionFailover(
      { sourceRegion: 'ap-southeast-1', targetRegion: 'us-east-1', dryRun: true },
      undefined,
      { demoMode: true },
    );
    expect(demoDryRun.ok).toBe(true);
    expect(demoDryRun.source).toBe('demo');
    expect(demoDryRun.simulated).toBe(true);
    if (demoDryRun.ok) {
      expect(demoDryRun.data.dryRun).toBe(true);
      expect(demoDryRun.data.newEpoch).toBe(15);
      expect(demoDryRun.data.impactedServices).toContain('checkout-api');
    }

    // Strict no-fallback on HTTP 401/403/400 for live failover writes (dryRun: false)
    for (const statusCode of [400, 401, 403, 500]) {
      const errFetch = vi.fn().mockResolvedValue({
        ok: false,
        status: statusCode,
        json: async () => ({ error_code: 'FAILOVER_DENIED', message: `denied ${statusCode}` }),
      });
      const failedWrite = await triggerRegionFailover(
        {
          sourceRegion: 'ap-southeast-1',
          targetRegion: 'us-east-1',
          targetInstanceId: 'cp-us-east-01',
          dryRun: false,
          expectedEpoch: 9,
          forceFence: true,
        },
        undefined,
        { fetchFn: errFetch as unknown as typeof fetch },
      );
      expect(failedWrite.ok).toBe(false);
      expect(failedWrite.source).toBe('live');
      expect(failedWrite.simulated).toBe(false);
      expect(failedWrite.status).toBe(statusCode);
      expect(failedWrite.data).toBeNull();
      expect(failedWrite.error).toContain(`denied ${statusCode}`);
    }

    // Live POST /api/v1/topology/regions/failover sends canonical snake_case & parses real Go response
    const liveFailoverFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        workspace_id: 'ws_live_1',
        source_region: 'ap-southeast-1',
        target_region: 'us-east-1',
        dry_run: false,
        data_plane_switched: false,
        control_plane_lease_only: true,
        previous_epoch: 21,
        new_epoch: 22,
        target_lease: {
          workspace_id: 'ws_live_1',
          region: 'us-east-1',
          leader_instance_id: 'cp-us-east-01',
          lease_token_fingerprint: 'ff00aa11bb22',
          epoch: 22,
          health_state: 'active',
          failover_count: 1,
          expires_at: '2026-12-22T15:05:00Z',
        },
        source_lease: {
          workspace_id: 'ws_live_1',
          region: 'ap-southeast-1',
          leader_instance_id: 'cp-ap-sg-03',
          lease_token_fingerprint: '112233445566',
          epoch: 21,
          health_state: 'fenced',
          failover_count: 3,
          expires_at: '2026-12-22T15:00:00Z',
        },
        impacted_clusters: ['prod-ap-sg'],
        impacted_services: ['urn:k8s:prod:checkout/deployment/checkout-api'],
        reroute_targets: [
          {
            urn: 'urn:k8s:prod:checkout/deployment/checkout-api',
            entity_kind: 'deployment',
            name: 'checkout-api',
            cluster_id: 'prod-ap-sg',
            source_region: 'ap-southeast-1',
            target_region: 'us-east-1',
            action: 'reroute_traffic',
          },
        ],
      }),
    });
    const liveWrite = await triggerRegionFailover(
      {
        sourceRegion: 'ap-southeast-1',
        targetRegion: 'us-east-1',
        targetInstanceId: 'cp-us-east-01',
        dryRun: false,
        expectedEpoch: 21,
        idempotencyKey: 'idem-failover-21',
        forceFence: true,
      },
      undefined,
      {
        controlPlaneUrl: 'http://cp.test:8080',
        fetchFn: liveFailoverFetch as unknown as typeof fetch,
      },
    );
    expect(liveFailoverFetch).toHaveBeenCalledWith(
      'http://cp.test:8080/api/v1/topology/regions/failover',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          source_region: 'ap-southeast-1',
          target_region: 'us-east-1',
          dry_run: false,
          target_instance_id: 'cp-us-east-01',
          expected_epoch: 21,
          idempotency_key: 'idem-failover-21',
          force_fence: true,
        }),
      }),
    );
    expect(liveWrite.ok).toBe(true);
    expect(liveWrite.source).toBe('live');
    expect(liveWrite.simulated).toBe(false);
    if (liveWrite.ok) {
      expect(liveWrite.data.newEpoch).toBe(22);
      expect(liveWrite.data.nextEpoch).toBe(22);
      expect(liveWrite.data.dataPlaneSwitched).toBe(false);
      expect(liveWrite.data.controlPlaneLeaseOnly).toBe(true);
      expect(liveWrite.data.fencedLeaseTokenFingerprint).toBe('112233445566');
      expect(liveWrite.data.targetLease?.epoch).toBe(22);
      expect(liveWrite.data.sourceLease?.healthState).toBe('fenced');
      expect(liveWrite.data.rerouteTargets).toHaveLength(1);
    }
  });

  it('fetches chaos benchmark scorecard and guard status with deterministic offline fallbacks', async () => {
    const failingFetch = vi.fn().mockRejectedValue(new Error('harness offline'));
    const offlineChaos = await fetchChaosBenchmark(undefined, {
      fetchFn: failingFetch as unknown as typeof fetch,
    });
    expect(offlineChaos.source).toBe('demo');
    expect(offlineChaos.data.scenarioCount).toBe(5);
    expect(offlineChaos.data.scenarios).toHaveLength(5);
    expect(offlineChaos.data.zeroFalseWriteRate).toBe(1);

    const offlineGuard = await fetchGuardStatus(undefined, {
      fetchFn: failingFetch as unknown as typeof fetch,
    });
    expect(offlineGuard.source).toBe('demo');
    expect(offlineGuard.data.mode).toBe('local_policy');
    expect(offlineGuard.data.healthy).toBe(true);

    const liveChaosFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        benchmark_version: 'v1.4.0-live',
        scenario_count: 5,
        avg_pave_score: 0.942,
        tnr_recovery_rate: 1.0,
        tnr_auto_rollback_rate: 0.8,
        zero_false_write_rate: 1.0,
        p95_latency_ms: 1510,
        signature_hmac_sha256: 'hmac-sha256:live1234',
        scenarios: [
          {
            scenario_id: 'chaos-01-checkout-502-pool-exhaustion',
            title: 'Checkout 502 Spike',
            pave_score: 0.95,
            tnr_recovery_passed: true,
            tnr_auto_rollback_passed: true,
            latency_ms: 1200,
          },
        ],
      }),
    });
    const liveChaos = await fetchChaosBenchmark(undefined, {
      harnessUrl: 'http://harness.test:8000',
      fetchFn: liveChaosFetch as unknown as typeof fetch,
    });
    expect(liveChaosFetch).toHaveBeenCalledWith(
      'http://harness.test:8000/api/v1/evals/chaos-benchmark',
      expect.objectContaining({ method: 'GET' }),
    );
    expect(liveChaos.source).toBe('live');
    expect(liveChaos.data.avgPaveScore).toBe(0.942);
    expect(liveChaos.data.tnrAutoRollbackRate).toBe(0.8);
    expect(liveChaos.data.scenarios[0].scenarioId).toBe('chaos-01-checkout-502-pool-exhaustion');

    const liveGuardFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        mode: 'rust_http_bridge',
        endpoint: 'http://127.0.0.1:50052',
        healthy: true,
        requests_total: 420,
        blocked_total: 12,
        errors_total: 0,
      }),
    });
    const liveGuard = await fetchGuardStatus(undefined, {
      harnessUrl: 'http://harness.test:8000',
      fetchFn: liveGuardFetch as unknown as typeof fetch,
    });
    expect(liveGuardFetch).toHaveBeenCalledWith(
      'http://harness.test:8000/api/v1/guard/status',
      expect.objectContaining({ method: 'GET' }),
    );
    expect(liveGuard.source).toBe('live');
    expect(liveGuard.data).toEqual({
      mode: 'rust_http_bridge',
      endpoint: 'http://127.0.0.1:50052',
      healthy: true,
      requestsTotal: 420,
      blockedTotal: 12,
      errorsTotal: 0,
    });
  });

  it('calls reconcileTNRExecution with URL-encoded idempotencyKey, Bearer header, and strict 403/409 failure handling', async () => {
    setAuthSession({ token: 'admin-reconcile-tok', actorRole: 'admin' });

    const specialKey = 'idem/inc 2041:rev41';
    const expectedUrl = `http://harness.test:8000/api/v1/remediation/tnr/${encodeURIComponent(specialKey)}/reconcile`;

    const applyFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        txn_id: 'tnr_01_inc2041',
        idempotency_key: specialKey,
        state: 'succeeded',
        reconciledBy: 'admin-alice',
        reconciledAt: '2026-12-25T12:00:00Z',
        reconciliationResolution: 'confirmed_applied',
        reconciliationNote: 'Verified rollout rev41 live in prod',
        simulated: false,
        incidentMitigated: true,
      }),
    });

    const appliedRes = await reconcileTNRExecution(
      specialKey,
      {
        resolution: 'confirmed_applied',
        note: 'Verified rollout rev41 live in prod',
        workspaceId: 'ws_1',
      },
      { harnessUrl: 'http://harness.test:8000', fetchFn: applyFetch as unknown as typeof fetch },
    );
    expect(applyFetch).toHaveBeenCalledWith(
      expectedUrl,
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({
          Authorization: 'Bearer admin-reconcile-tok',
        }),
        body: JSON.stringify({
          resolution: 'confirmed_applied',
          note: 'Verified rollout rev41 live in prod',
          workspaceId: 'ws_1',
        }),
      }),
    );
    expect(appliedRes.ok).toBe(true);
    if (appliedRes.ok) {
      expect(appliedRes.data.state).toBe('succeeded');
      expect(appliedRes.data.reconciledBy).toBe('admin-alice');
      expect(appliedRes.data.reconciliationResolution).toBe('confirmed_applied');
      expect(appliedRes.data.incidentMitigated).toBe(true);
    }

    const rollbackFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        txn_id: 'tnr_01_inc2041',
        state: 'rolled_back',
        reconciliationResolution: 'confirmed_not_applied',
        reconciliationNote: 'Confirmed rev42 still active',
        simulated: false,
      }),
    });
    const rollbackRes = await reconcileTNRExecution(
      specialKey,
      { resolution: 'confirmed_not_applied', note: 'Confirmed rev42 still active' },
      { harnessUrl: 'http://harness.test:8000', fetchFn: rollbackFetch as unknown as typeof fetch },
    );
    expect(rollbackRes.ok).toBe(true);
    if (rollbackRes.ok) {
      expect(rollbackRes.data.state).toBe('rolled_back');
      expect(rollbackRes.data.rollbackReady).toBe(true);
    }

    // Strict no-fallback on HTTP 403 / 409
    for (const status of [403, 409]) {
      const errFetch = vi.fn().mockResolvedValue({
        ok: false,
        status,
        json: async () => ({ detail: { message: `error_${status}` } }),
      });
      const failRes = await reconcileTNRExecution(
        specialKey,
        { resolution: 'confirmed_applied', note: 'attempt' },
        { harnessUrl: 'http://harness.test:8000', fetchFn: errFetch as unknown as typeof fetch },
      );
      expect(failRes.ok).toBe(false);
      expect(failRes.status).toBe(status);
      expect(failRes.simulated).toBe(false);
      expect(failRes.error).toContain(`error_${status}`);
    }
  });

  it('fetches TNR status and maps evaluation_provenance + reconciliation_required TNR state', async () => {
    const offlineFetch = vi.fn().mockRejectedValue(new Error('offline'));
    const fallbackStatus = await fetchTNRStatus({
      fetchFn: offlineFetch as unknown as typeof fetch,
    });
    expect(fallbackStatus.source).toBe('demo');
    expect(fallbackStatus.data.tnrExecutorMode).toBe('simulated_local');

    const liveStatusFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        version: '1.11.0',
        tnr_executor_mode: 'live_control_plane',
        control_plane_configured: true,
        prometheus_configured: true,
      }),
    });
    const liveStatus = await fetchTNRStatus({
      harnessUrl: 'http://harness.test:8000',
      fetchFn: liveStatusFetch as unknown as typeof fetch,
    });
    expect(liveStatus.source).toBe('live');
    expect(liveStatus.data).toEqual({
      version: '1.11.0',
      tnr_executor_mode: 'live_control_plane',
      tnrExecutorMode: 'live_control_plane',
      control_plane_configured: true,
      prometheus_configured: true,
    });

    const cardFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        harnessCard: {
          model_id: 'gemini-2.5-pro',
          prompt_ver: 'v2.0',
          guard_policy_ver: 'g-2.0',
          memory_policy_ver: 'm-2.0',
          pave_causal_score: 0.95,
          citation_accuracy: 0.99,
          security_redteam_passed: true,
          avg_token_savings_pct: 58.2,
          p95_latency_ms: 1900,
          platform_version: '1.11.0',
          evaluation_provenance: {
            deterministic_vcr_only: false,
            llm_tokens_used: 18420,
            independent_blind_cases: 12,
            tnr_execution_mode: 'live_control_plane',
          },
        },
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
    expect(cardRes.data.platform_version).toBe('1.11.0');
    expect(cardRes.data.evaluation_provenance).toEqual({
      deterministic_vcr_only: false,
      llm_tokens_used: 18420,
      independent_blind_cases: 12,
      tnr_execution_mode: 'live_control_plane',
    });

    const reconFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        txn_id: 'tnr_stuck_1',
        idempotency_key: 'idem_stuck_1',
        state: 'reconciliation_required',
        simulated: false,
      }),
    });
    const reconRes = await executeTnrAction(
      'INC-2041',
      {
        action: 'k8s.rollout_rollback',
        target: 'checkout-api:rev41',
        mode: 'approve',
        idempotencyKey: 'idem_stuck_1',
      },
      undefined,
      { fetchFn: reconFetch as unknown as typeof fetch },
    );
    expect(reconRes.ok).toBe(true);
    if (reconRes.ok) {
      expect(reconRes.data.status).toBe('reconciliation_required');
      expect(reconRes.data.idempotencyKey).toBe('idem_stuck_1');
      expect(reconRes.data.invariantsVerified).toBe(false);
    }
  });

  it('defaults all TNR write helpers to DEFAULT_TNR_WRITE_TIMEOUT_MS (20s) and honors explicit overrides (M4-05)', async () => {
    vi.useFakeTimers();
    try {
      expect(DEFAULT_TNR_WRITE_TIMEOUT_MS).toBe(20_000);

      const makeSlowFetch = (payload: Record<string, unknown>, delayMs: number) =>
        vi.fn((_url: RequestInfo | URL, init?: RequestInit) =>
          new Promise<Response>((resolve, reject) => {
            const signal = init?.signal;
            if (signal?.aborted) {
              reject(Object.assign(new Error('Aborted'), { name: 'AbortError' }));
              return;
            }
            const timer = setTimeout(() => {
              resolve({
                ok: true,
                status: 200,
                json: async () => payload,
              } as Response);
            }, delayMs);
            signal?.addEventListener(
              'abort',
              () => {
                clearTimeout(timer);
                reject(Object.assign(new Error('Aborted'), { name: 'AbortError' }));
              },
              { once: true },
            );
          }),
        );

      // Verify all 4 TNR write helpers survive well past the 1500ms default read timeout (e.g., 16s).
      const proposalFetch = makeSlowFetch(
        {
          incidentId: 'INC-T',
          proposalId: 'prop_t',
          txnId: 'tnr_t',
          capability: 'k8s.rollout_rollback',
          targetVersion: 'api:v1',
          status: 'pending_approval',
        },
        16_000,
      );
      const proposalPromise = createTnrProposal(
        'INC-T',
        { capability: 'k8s.rollout_rollback', targetVersion: 'api:v1' },
        undefined,
        { fetchFn: proposalFetch as unknown as typeof fetch },
      );
      await vi.advanceTimersByTimeAsync(16_000);
      expect((await proposalPromise).ok).toBe(true);

      const approveFetch = makeSlowFetch(
        {
          incidentId: 'INC-T',
          txnId: 'tnr_t',
          capability: 'k8s.rollout_rollback',
          targetVersion: 'api:v1',
          approvalToken: 'tok_slow',
        },
        16_000,
      );
      const approvePromise = approveTnrProposal(
        'INC-T',
        { txnId: 'tnr_t', capability: 'k8s.rollout_rollback', targetVersion: 'api:v1' },
        undefined,
        { fetchFn: approveFetch as unknown as typeof fetch },
      );
      await vi.advanceTimersByTimeAsync(16_000);
      expect((await approvePromise).ok).toBe(true);

      const execFetch = makeSlowFetch(
        { txn_id: 'tnr_t', state: 'succeeded', simulated: false },
        16_000,
      );
      const execPromise = executeTnrAction(
        'INC-T',
        { action: 'k8s.rollout_rollback', target: 'api:v1', mode: 'approve' },
        undefined,
        { fetchFn: execFetch as unknown as typeof fetch },
      );
      await vi.advanceTimersByTimeAsync(16_000);
      expect((await execPromise).ok).toBe(true);

      const reconcileFetch = makeSlowFetch(
        { txn_id: 'tnr_t', idempotency_key: 'idem_t', state: 'succeeded', simulated: false },
        16_000,
      );
      const reconcilePromise = reconcileTNRExecution(
        'idem_t',
        { resolution: 'confirmed_applied', note: 'slow backend check' },
        { fetchFn: reconcileFetch as unknown as typeof fetch },
      );
      await vi.advanceTimersByTimeAsync(16_000);
      expect((await reconcilePromise).ok).toBe(true);

      // Verify default timeout fires at 20_000ms.
      const hangFetch = makeSlowFetch({ txn_id: 'tnr_t', state: 'succeeded' }, 25_000);
      const hangPromise = executeTnrAction(
        'INC-T',
        { action: 'k8s.rollout_rollback', target: 'api:v1', mode: 'approve' },
        undefined,
        { fetchFn: hangFetch as unknown as typeof fetch },
      );
      await vi.advanceTimersByTimeAsync(20_000);
      const hangRes = await hangPromise;
      expect(hangRes.ok).toBe(false);
      expect(hangRes.error).toContain('Aborted');

      // Verify explicit caller timeoutMs override is honored.
      const overrideFetch = makeSlowFetch({ txn_id: 'tnr_t', state: 'succeeded' }, 2_000);
      const overridePromise = executeTnrAction(
        'INC-T',
        { action: 'k8s.rollout_rollback', target: 'api:v1', mode: 'approve' },
        undefined,
        { fetchFn: overrideFetch as unknown as typeof fetch, timeoutMs: 500 },
      );
      await vi.advanceTimersByTimeAsync(500);
      const overrideRes = await overridePromise;
      expect(overrideRes.ok).toBe(false);
      expect(overrideRes.error).toContain('Aborted');
    } finally {
      vi.useRealTimers();
    }
  });

  it('rejects embedded URL credentials across API/SSE base URL helpers and non-VCHAR bearer token overrides (v1.33.0)', async () => {
    const credentialedUrls = [
      'https://user:pass@api.example.com',
      'https://token@api.example.com',
      'http://user:@api.example.com:8000',
      'http://:pass@api.example.com:8080',
    ];
    for (const badUrl of credentialedUrls) {
      expect(sanitizeBaseUrl(badUrl, 'http://localhost:8000')).toBe('http://localhost:8000');
      expect(getHarnessBaseUrl(badUrl)).toBe('http://localhost:8000');
      expect(getControlPlaneBaseUrl(badUrl)).toBe('http://localhost:8080');
      expect(getHarnessStreamUrl('INC-2041', badUrl)).toBe(
        'http://localhost:8000/api/v1/investigations/INC-2041/stream',
      );
    }

    const fetchSpy = vi.fn();
    const badTokens = [
      'tok\u0080bad',
      'tok\u0085bad',
      'tok\u009fbad',
      'tok\u200bbad',
      'tok\u202ebad',
      'tok\u2066bad',
      'tok\ufeffbad',
      'tok\u00e9bad',
      'tok中bad',
    ];
    for (const badToken of badTokens) {
      const res = await postSleepConsolidation({
        authToken: badToken,
        fetchFn: fetchSpy as unknown as typeof fetch,
      });
      expect(res.ok).toBe(false);
      expect(res.error).toContain('Invalid bearer token');
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
