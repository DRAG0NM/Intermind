import { describe, expect, it, vi } from 'vitest';
import type { IncidentSummary } from './types';
import {
  fetchCapabilities,
  fetchEntityTimeline,
  fetchHarnessCard,
  fetchIncidents,
  postInvestigationTnr,
  postMemoryRollback,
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

describe('shared/api dual-mode client', () => {
  it('falls back cleanly to Offline VCR data when demoMode is forced', async () => {
    const fetchSpy = vi.fn();
    const res = await fetchIncidents(SAMPLE_INCIDENTS, {
      demoMode: true,
      fetchFn: fetchSpy as unknown as typeof fetch,
    });
    expect(res.source).toBe('demo');
    expect(res.data).toEqual(SAMPLE_INCIDENTS);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('falls back gracefully when backend is unreachable (network error)', async () => {
    const failingFetch = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'));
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

    const rbRes = await postMemoryRollback(
      {
        sinceRecordedAt: '2026-12-22T04:41:50Z',
        provenanceHashes: ['sha256:dead06'],
        dryRun: true,
      },
      ['fact-1', 'fact-2'],
      { fetchFn: failingFetch as unknown as typeof fetch },
    );
    expect(rbRes.source).toBe('demo');
    expect(rbRes.data.affectedCount).toBe(2);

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
  });

  it('returns live source and maps backend incidents when fetch succeeds', async () => {
    const okFetch = vi.fn().mockResolvedValue({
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

    const res = await fetchIncidents(SAMPLE_INCIDENTS, {
      harnessUrl: 'http://harness.test:8000',
      fetchFn: okFetch as unknown as typeof fetch,
    });

    expect(res.source).toBe('live');
    expect(res.data).toHaveLength(1);
    expect(res.data[0].id).toBe('INC-9001');
    expect(res.data[0].severity).toBe('P1');
    expect(res.data[0].service).toBe('orders-api');
    expect(res.data[0].alertCount).toBe(2);
    expect(okFetch).toHaveBeenCalledWith(
      'http://harness.test:8000/api/v1/incidents',
      expect.objectContaining({ method: 'GET' }),
    );
  });

  it('returns TNR invariant verification and rollback-ready status in offline fallback', async () => {
    const failingFetch = vi.fn().mockRejectedValue(new Error('offline'));
    const dryRunRes = await postInvestigationTnr(
      'INC-2041',
      {
        action: 'k8s.rollout_rollback',
        target: 'checkout-api:rev41',
        mode: 'dry_run',
        snapshotId: 'snap_rev42',
      },
      { fetchFn: failingFetch as unknown as typeof fetch },
    );
    expect(dryRunRes.source).toBe('demo');
    expect(dryRunRes.data.status).toBe('dry_run');
    expect(dryRunRes.data.invariantsVerified).toBe(true);
    expect(dryRunRes.data.rollbackReady).toBe(true);
    expect(dryRunRes.data.invariants.length).toBeGreaterThanOrEqual(2);
    expect(dryRunRes.data.snapshotId).toBe('snap_rev42');

    const approveRes = await postInvestigationTnr(
      'INC-2041',
      {
        action: 'k8s.rollout_rollback',
        target: 'checkout-api:rev41',
        mode: 'approve',
      },
      { demoMode: true },
    );
    expect(approveRes.data.status).toBe('approved');
    expect(approveRes.data.rollbackReady).toBe(true);
  });
});
