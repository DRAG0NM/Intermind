export type NavRouteId =
  | 'inbox'
  | 'investigate'
  | 'workflows'
  | 'memory'
  | 'evals'
  | 'assets'
  | 'capabilities'
  | 'consoles'
  | 'audit';

export type ThemeMode = 'light' | 'dark';

export type SupportedLocale = 'zh-CN' | 'zh-TW' | 'en' | 'ja' | 'fr' | 'ru' | 'pseudo';

export interface IncidentSummary {
  id: string;
  severity: 'P0' | 'P1' | 'P2';
  title: string;
  service: string;
  alertCount: number;
  age: string;
  status: 'investigating' | 'awaiting_hitl' | 'mitigated';
}

export interface EvaluationProvenance {
  deterministic_vcr_only: boolean;
  llm_tokens_used: number;
  independent_blind_cases: number;
  tnr_execution_mode: string;
}

export interface HarnessCard {
  modelId: string;
  promptVer: string;
  guardPolicyVer: string;
  memoryPolicyVer: string;
  paveCausalScore: number;
  citationAccuracy: number;
  securityPassRate: number;
  avgTokenCost: string;
  p95Latency: string;
  cardSha256?: string;
  platform_version?: string;
  evaluation_provenance?: EvaluationProvenance;
}

export interface ReconcileTNRRequest {
  resolution: 'confirmed_applied' | 'confirmed_not_applied';
  note: string;
  workspaceId?: string;
}

export interface ReconcileTNRResponse {
  txnId?: string;
  idempotencyKey?: string;
  state: 'succeeded' | 'rolled_back' | string;
  reconciledBy?: string;
  reconciledAt?: string;
  reconciliationResolution?: 'confirmed_applied' | 'confirmed_not_applied' | string;
  reconciliationNote?: string;
  simulated?: boolean;
  incidentMitigated?: boolean;
  invariantsVerified?: boolean;
  rollbackReady?: boolean;
  snapshotId?: string;
  message?: string;
}

export interface TNRStatusResponse {
  version: string;
  tnr_executor_mode: string;
  tnrExecutorMode: string;
  control_plane_configured: boolean;
  prometheus_configured: boolean;
}
