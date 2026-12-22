import { describe, expect, it, vi } from 'vitest';
import type { IncidentSummary } from './types';
import {
  fetchCapabilities,
  fetchEntityTimeline,
  fetchHarnessCard,
  fetchIncidents,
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
});
