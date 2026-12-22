import { EventType, type AgUiEnvelope, type InvestigationState, type ToolTraceStep } from './types';

export const INC_2041_INITIAL_STATE: InvestigationState = {
  hypotheses: [
    {
      id: 'H1',
      title: 'checkout-api rev42 cut DB pool from 250 → 100 causing PG queue saturation',
      status: 'supported',
      confidence: 0.94,
      evidenceIds: ['ev-91a2', 'ev-91b7'],
      sopRefs: ['sop@v3#2.1'],
    },
    {
      id: 'H2',
      title: 'Redis cluster eviction storm causing session misses',
      status: 'falsified',
      confidence: 0.14,
      evidenceIds: ['ev-91c4'],
      sopRefs: ['sop@v3#4.2'],
    },
    {
      id: 'H3',
      title: 'Ingress TLS handshake timeout after cert rotation',
      status: 'falsified',
      confidence: 0.08,
      evidenceIds: ['ev-91d0'],
      sopRefs: [],
    },
  ],
  causalChain: [
    {
      fromUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
      toUrn: 'urn:pg:prod:orders/db/orders-primary',
      relation: 'pool_exhausted',
      evidenceId: 'ev-91a2',
      verified: true,
    },
    {
      fromUrn: 'urn:gateway:prod:edge/service/api-gateway',
      toUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
      relation: 'upstream_502',
      evidenceId: 'ev-91b7',
      verified: true,
    },
    {
      fromUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
      toUrn: 'urn:redis:prod:session/cluster/redis-session',
      relation: 'normal_latency',
      evidenceId: 'ev-91c4',
      verified: false,
    },
  ],
  verdict: {
    summary:
      'checkout-api rev42 reduced db.max_pool_size from 250 to 100 at 04:39Z, exhausting orders-primary connections and cascading HTTP 502s to api-gateway.',
    rootCauseUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
    confidence: 0.94,
    degradedMode: false,
    paveScore: 0.91,
  },
};

export const INC_2041_INITIAL_TOOL_TRACE: ToolTraceStep[] = [
  { id: 'tc_monty_1', name: 'monty.code_mode · pg_pool_diff', status: 'completed', durationMs: 1420 },
  { id: 'tc_k8s_2', name: 'k8s_apm · rollout_history', status: 'completed', durationMs: 2110 },
  { id: 'tc_cite_3', name: 'citation_verifier · strict_hash', status: 'completed', durationMs: 380 },
];

export const INC_2041_VCR_STREAM: AgUiEnvelope[] = [
  {
    seq: 1,
    event: {
      type: EventType.RUN_STARTED,
      threadId: 'thr_inc_2041',
      runId: 'run_vcr_2041',
    },
  },
  {
    seq: 2,
    event: {
      type: EventType.STATE_SNAPSHOT,
      snapshot: {
        hypotheses: [
          {
            id: 'H1',
            title: 'checkout-api rev42 cut DB pool from 250 → 100 causing PG queue saturation',
            status: 'proposed',
            confidence: 0.42,
            evidenceIds: ['ev-91a2'],
            sopRefs: ['sop@v3#2.1'],
          },
        ],
        causalChain: [],
        verdict: null,
      },
    },
  },
  {
    seq: 3,
    event: {
      type: EventType.TOOL_CALL_START,
      toolCallId: 'tc_monty_1',
      toolCallName: 'monty.code_mode · pg_pool_diff',
    },
  },
  {
    seq: 4,
    event: {
      type: EventType.STATE_DELTA,
      delta: [
        { op: 'replace', path: '/hypotheses/0/status', value: 'testing' },
        { op: 'replace', path: '/hypotheses/0/confidence', value: 0.78 },
        {
          op: 'add',
          path: '/causalChain/-',
          value: {
            fromUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
            toUrn: 'urn:pg:prod:orders/db/orders-primary',
            relation: 'pool_exhausted',
            evidenceId: 'ev-91a2',
            verified: true,
          },
        },
      ],
    },
  },
  {
    seq: 5,
    event: {
      type: EventType.TOOL_CALL_END,
      toolCallId: 'tc_monty_1',
    },
  },
  {
    seq: 6,
    event: {
      type: EventType.TOOL_CALL_START,
      toolCallId: 'tc_k8s_2',
      toolCallName: 'k8s_apm · rollout_history',
    },
  },
  {
    seq: 7,
    event: {
      type: EventType.STATE_DELTA,
      delta: [
        {
          op: 'add',
          path: '/hypotheses/-',
          value: {
            id: 'H2',
            title: 'Redis cluster eviction storm causing session misses',
            status: 'falsified',
            confidence: 0.14,
            evidenceIds: ['ev-91c4'],
            sopRefs: ['sop@v3#4.2'],
          },
        },
        {
          op: 'add',
          path: '/hypotheses/-',
          value: {
            id: 'H3',
            title: 'Ingress TLS handshake timeout after cert rotation',
            status: 'falsified',
            confidence: 0.08,
            evidenceIds: ['ev-91d0'],
            sopRefs: [],
          },
        },
        {
          op: 'add',
          path: '/causalChain/-',
          value: {
            fromUrn: 'urn:gateway:prod:edge/service/api-gateway',
            toUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
            relation: 'upstream_502',
            evidenceId: 'ev-91b7',
            verified: true,
          },
        },
      ],
    },
  },
  {
    seq: 8,
    event: {
      type: EventType.TOOL_CALL_END,
      toolCallId: 'tc_k8s_2',
    },
  },
  {
    seq: 9,
    event: {
      type: EventType.TOOL_CALL_START,
      toolCallId: 'tc_cite_3',
      toolCallName: 'citation_verifier · strict_hash',
    },
  },
  {
    seq: 10,
    event: {
      type: EventType.STATE_DELTA,
      delta: [
        { op: 'replace', path: '/hypotheses/0/status', value: 'supported' },
        { op: 'replace', path: '/hypotheses/0/confidence', value: 0.94 },
        {
          op: 'add',
          path: '/hypotheses/0/evidenceIds/-',
          value: 'ev-91b7',
        },
        {
          op: 'add',
          path: '/causalChain/-',
          value: {
            fromUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
            toUrn: 'urn:redis:prod:session/cluster/redis-session',
            relation: 'normal_latency',
            evidenceId: 'ev-91c4',
            verified: false,
          },
        },
        {
          op: 'replace',
          path: '/verdict',
          value: INC_2041_INITIAL_STATE.verdict,
        },
      ],
    },
  },
  {
    seq: 11,
    event: {
      type: EventType.TOOL_CALL_END,
      toolCallId: 'tc_cite_3',
    },
  },
  {
    seq: 12,
    event: {
      type: EventType.CUSTOM,
      name: 'intermind.tnr_interrupt',
      value: {
        txn_id: 'tnr_01_inc2041',
        action: 'k8s.rollout_rollback',
        target: 'checkout-api:rev41',
        idempotency_key: 'idem_inc2041_rollback_v41',
        snapshot_id: 'snap_deploy_rev42_0439z',
        observation_window_sec: 180,
      },
    },
  },
  {
    seq: 13,
    event: {
      type: EventType.RUN_FINISHED,
      threadId: 'thr_inc_2041',
      runId: 'run_vcr_2041',
    },
  },
];

export function playVcrReplay(
  onEnvelope: (env: AgUiEnvelope) => void,
  intervalMs = 260,
): () => void {
  let index = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let cancelled = false;

  const step = () => {
    if (cancelled || index >= INC_2041_VCR_STREAM.length) return;
    onEnvelope(INC_2041_VCR_STREAM[index]);
    index += 1;
    if (index < INC_2041_VCR_STREAM.length) {
      timer = setTimeout(step, intervalMs);
    }
  };

  step();

  return () => {
    cancelled = true;
    if (timer !== null) {
      clearTimeout(timer);
    }
  };
}
