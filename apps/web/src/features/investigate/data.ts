import type { IncidentSummary } from '@/shared';

export const ACTIVE_INCIDENTS: IncidentSummary[] = [
  {
    id: 'INC-2041',
    severity: 'P1',
    title: 'Checkout 502 Spike',
    service: 'checkout-api',
    alertCount: 12,
    age: '2m',
    status: 'awaiting_hitl',
  },
  {
    id: 'INC-2039',
    severity: 'P2',
    title: 'pg-repl-lag > 18s',
    service: 'orders-replica-02',
    alertCount: 4,
    age: '14m',
    status: 'investigating',
  },
  {
    id: 'INC-2035',
    severity: 'P2',
    title: 'redis-eviction spike',
    service: 'redis-session',
    alertCount: 3,
    age: '29m',
    status: 'mitigated',
  },
];

export interface EvidenceRecord {
  id: string;
  time: string;
  severity: 'critical' | 'warning' | 'info';
  entity: string;
  summary: string;
  source: string;
}

const BASE_EVIDENCE: EvidenceRecord[] = [
  {
    id: 'ev-91a2',
    time: '2026-12-22T04:40:12Z',
    severity: 'critical',
    entity: 'orders-primary',
    summary: 'active_connections=100/100 (pool exhausted); wait_queue_depth=47',
    source: 'pg_stat_activity',
  },
  {
    id: 'ev-91b7',
    time: '2026-12-22T04:40:18Z',
    severity: 'critical',
    entity: 'api-gateway',
    summary: 'HTTP 502 Bad Gateway rate spiked from 0.12% to 18.4% on POST /v2/checkout',
    source: 'envoy_access_log',
  },
  {
    id: 'ev-91b9',
    time: '2026-12-22T04:39:04Z',
    severity: 'warning',
    entity: 'checkout-api',
    summary: 'Rollout rev42 applied: env DB_MAX_POOL_SIZE changed 250 -> 100',
    source: 'k8s_audit_event',
  },
  {
    id: 'ev-91c4',
    time: '2026-12-22T04:40:25Z',
    severity: 'info',
    entity: 'redis-session',
    summary: 'Hit ratio stable at 99.4%; p95=1.2ms; evicted_keys=0 (H2 falsified)',
    source: 'redis_exporter',
  },
  {
    id: 'ev-91d0',
    time: '2026-12-22T04:40:31Z',
    severity: 'info',
    entity: 'ingress-edge',
    summary: 'TLS handshake error rate 0.00%; cert valid for 64 days (H3 falsified)',
    source: 'ingress_metrics',
  },
];

// Generate realistic virtualized list (120 rows) to demonstrate TanStack Virtual 60fps scrolling
export const EVIDENCE_RECORDS: EvidenceRecord[] = [
  ...BASE_EVIDENCE,
  ...Array.from({ length: 115 }, (_, idx): EvidenceRecord => {
    const seq = 9200 + idx;
    const sec = String((idx * 3) % 60).padStart(2, '0');
    const min = String(40 + Math.floor((idx * 3) / 60)).padStart(2, '0');
    const severity: EvidenceRecord['severity'] =
      idx % 7 === 0 ? 'critical' : idx % 3 === 0 ? 'warning' : 'info';
    const entities = ['checkout-api', 'orders-primary', 'api-gateway', 'payment-svc', 'redis-session'];
    const entity = entities[idx % entities.length];
    return {
      id: `ev-${seq.toString(16)}`,
      time: `2026-12-22T04:${min}:${sec}Z`,
      severity,
      entity,
      summary:
        severity === 'critical'
          ? `upstream_reset_before_response_started on ${entity} pod-${(idx % 6) + 1}`
          : severity === 'warning'
            ? `connection_acquire_wait_ms=${180 + (idx % 9) * 45}ms exceeding SLO budget`
            : `probe_ok latency_p95=${(12 + (idx % 15) * 1.4).toFixed(1)}ms status=200`,
      source: idx % 2 === 0 ? 'otel_collector' : 'k8s_apm',
    };
  }),
];

export const WORKFLOW_STEPS = [
  { id: 's1', name: 'prefetch.topology_window', status: 'done', duration: '0.4s' },
  { id: 's2', name: 'monty.code_mode (AST readonly)', status: 'done', duration: '1.4s' },
  { id: 's3', name: 'hypothesis.parallel_falsify', status: 'done', duration: '2.1s' },
  { id: 's4', name: 'citation.strict_hash_verify', status: 'done', duration: '0.4s' },
  { id: 's5', name: 'hitl.tnr_rollback_gate', status: 'waiting', duration: 'pending' },
] as const;

export const DEPLOYMENT_DIFF_LINES = [
  { type: 'ctx', text: 'apiVersion: apps/v1' },
  { type: 'ctx', text: 'kind: Deployment' },
  { type: 'ctx', text: 'metadata:' },
  { type: 'ctx', text: '  name: checkout-api' },
  { type: 'del', text: '-   deployment.kubernetes.io/revision: "41"' },
  { type: 'add', text: '+   deployment.kubernetes.io/revision: "42"' },
  { type: 'ctx', text: 'spec:' },
  { type: 'ctx', text: '  template:' },
  { type: 'ctx', text: '    spec:' },
  { type: 'ctx', text: '      containers:' },
  { type: 'ctx', text: '        - name: checkout-api' },
  { type: 'ctx', text: '          env:' },
  { type: 'ctx', text: '            - name: DB_MAX_POOL_SIZE' },
  { type: 'del', text: '-             value: "250"' },
  { type: 'add', text: '+             value: "100"' },
  { type: 'ctx', text: '            - name: DB_ACQUIRE_TIMEOUT_MS' },
  { type: 'del', text: '-             value: "2500"' },
  { type: 'add', text: '+             value: "800"' },
] as const;
