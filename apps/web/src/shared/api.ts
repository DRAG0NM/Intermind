import type {
  EvaluationProvenance,
  HarnessCard,
  IncidentSummary,
  ReconcileTNRRequest,
  ReconcileTNRResponse,
  TNRStatusResponse,
} from './types';
import { clearAuthSession, getAuthHeaders, sanitizeBearerToken } from './auth';

export const MAX_API_JSON_BYTES = 4 * 1024 * 1024;
export const MAX_REQUEST_ID_LENGTH = 128;
export const DEFAULT_TNR_WRITE_TIMEOUT_MS = 20_000;
const DEFAULT_HARNESS_BASE_URL = 'http://localhost:8000';
const DEFAULT_CONTROL_PLANE_BASE_URL = 'http://localhost:8080';
const URL_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const VALID_REQUEST_ID_RE = /^[\x21-\x7e]+$/;

export function sanitizeRequestId(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_REQUEST_ID_LENGTH) return undefined;
  if (!VALID_REQUEST_ID_RE.test(trimmed)) return undefined;
  return trimmed;
}

export function sanitizeBaseUrl(raw: string, fallback: string): string {
  const trimmed = raw.trim();
  if (!trimmed || URL_CONTROL_CHAR_RE.test(trimmed)) {
    return fallback;
  }
  if (trimmed.startsWith('/')) {
    if (trimmed.startsWith('//') || trimmed.includes('\\')) {
      return fallback;
    }
    return trimmed.replace(/\/+$/, '');
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return fallback;
    }
    if (parsed.username || parsed.password) {
      return fallback;
    }
    return trimmed.replace(/\/+$/, '');
  } catch {
    return fallback;
  }
}

export type ApiSource = 'live' | 'demo';

export interface ApiResult<T> {
  data: T;
  source: ApiSource;
  simulated?: boolean;
  error?: string;
}

export type WriteApiResult<T> =
  | {
      ok: true;
      data: T;
      source: ApiSource;
      simulated: boolean;
      status?: number;
      error?: undefined;
    }
  | {
      ok: false;
      data: null;
      source: ApiSource;
      simulated: false;
      status?: number;
      error: string;
    };

class HttpRequestError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'HttpRequestError';
    this.status = status;
  }
}

export interface ApiRequestOptions {
  harnessUrl?: string;
  controlPlaneUrl?: string;
  demoMode?: boolean;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
  signal?: AbortSignal;
  /** Optional per-request Bearer token override (e.g. independent TNR approver). Never persisted. */
  authToken?: string;
  /** Optional outbound X-Request-ID header (sanitized to RFC 7230 VCHAR, max 128 chars). */
  requestId?: string;
}

export interface HarnessHealthDto {
  status: string;
  service: string;
  version: string;
  offlineVcrDemo: boolean;
  storageBackend: string;
  natsWorkerActive: boolean;
  llmProviderMode: string;
}

export interface FederatedClusterDto {
  id: string;
  region: string;
  status: 'healthy' | 'degraded' | 'offline' | 'unknown';
  nodeCount: number;
  crossClusterLinksHealthy: number | null;
  crossClusterLinksTotal: number | null;
  avgRttMs: number | null;
  transport?: 'quic' | 'yamux' | string;
}

interface RawFederatedClusterDto {
  id?: string;
  cluster_id?: string;
  name?: string;
  region?: string;
  status?: string;
  nodeCount?: number;
  node_count?: number;
  crossClusterLinksHealthy?: number;
  cross_cluster_links_healthy?: number;
  crossClusterLinksTotal?: number;
  cross_cluster_links_total?: number;
  avgRttMs?: number;
  avg_rtt_ms?: number;
  transport?: string;
}

export interface K8sRolloutRevisionDto {
  revision?: number;
  image?: string;
  replicas?: number;
  reason?: string;
  recorded_at?: string;
}

export interface K8sDeploymentDto {
  id?: string;
  workspace_id?: string;
  urn?: string;
  cluster?: string;
  namespace?: string;
  name?: string;
  image?: string;
  replicas?: number;
  available_replicas?: number;
  revision?: number;
  status?: string;
  labels?: Record<string, string>;
  rollout_history?: K8sRolloutRevisionDto[];
  version?: number;
  version_tag?: string;
  updated_at?: string;
}

export interface DatabaseInstanceDto {
  id?: string;
  workspace_id?: string;
  urn?: string;
  name?: string;
  engine?: string;
  host?: string;
  port?: number;
  database_name?: string;
  credential_ref?: string;
  pool_max_conns?: number;
  pool_active_conns?: number;
  pool_idle_conns?: number;
  status?: string;
  metadata?: Record<string, string>;
  version?: number;
  updated_at?: string;
}

export interface NginxBackendDto {
  address?: string;
  weight?: number;
  status?: string;
  active_conns?: number;
  fail_count?: number;
}

export interface NginxVHostDto {
  server_name?: string;
  listen_port?: number;
  upstream_name?: string;
  tls_enabled?: boolean;
  cert_subject?: string;
  cert_expires_at?: string;
}

export interface NginxUpstreamDto {
  id?: string;
  workspace_id?: string;
  urn?: string;
  name?: string;
  cluster?: string;
  host_urn?: string;
  backends?: NginxBackendDto[];
  vhosts?: NginxVHostDto[];
  config_hash?: string;
  last_test_passed?: boolean;
  status?: string;
  version?: number;
  version_tag?: string;
  updated_at?: string;
}

export interface MemoryFactDto {
  id?: string;
  entityUrn?: string;
  entity_urn?: string;
  factKey?: string;
  fact_key?: string;
  value?: unknown;
  validFrom?: string;
  valid_from?: string;
  validTo?: string | null;
  valid_to?: string | null;
  recordedAt?: string;
  recorded_at?: string;
  invalidatedAt?: string | null;
  invalidated_at?: string | null;
  provenanceHash?: string;
  provenance_hash?: string;
  sourceType?: string;
  source_type?: string;
}

export interface MemoryTimelineResponse {
  workspaceId: string;
  entityUrn: string;
  asOf: string | null;
  asOfSystemTime: string | null;
  facts: MemoryFactDto[];
  activeFacts: MemoryFactDto[];
}

export interface MemoryRollbackRequest {
  workspaceId?: string;
  sinceRecordedAt: string;
  provenanceHashes: string[];
  dryRun: boolean;
}

export interface MemoryRollbackResponse {
  workspaceId: string;
  sinceRecordedAt: string;
  provenanceHashes: string[];
  dryRun: boolean;
  affectedCount: number;
  affectedFactIds: string[];
  simulated?: boolean;
}

export type HarnessCardDto = HarnessCard;

interface RawEvaluationProvenance {
  deterministic_vcr_only?: boolean;
  deterministicVcrOnly?: boolean;
  llm_tokens_used?: number;
  llmTokensUsed?: number;
  independent_blind_cases?: number;
  independentBlindCases?: number;
  tnr_execution_mode?: string;
  tnrExecutionMode?: string;
}

interface BackendHarnessCardInner {
  model_id?: string;
  prompt_ver?: string;
  guard_policy_ver?: string;
  memory_policy_ver?: string;
  pave_causal_score?: number;
  citation_accuracy?: number;
  security_redteam_passed?: boolean;
  avg_token_savings_pct?: number;
  p95_latency_ms?: number;
  card_sha256?: string;
  platform_version?: string;
  platformVersion?: string;
  evaluation_provenance?: RawEvaluationProvenance;
  evaluationProvenance?: RawEvaluationProvenance;
}

interface BackendHarnessCardEnvelope {
  harnessCard?: BackendHarnessCardInner;
  cases?: unknown[];
  // Fallback compatibility if server returns camelCase directly
  modelId?: string;
  promptVer?: string;
  guardPolicyVer?: string;
  memoryPolicyVer?: string;
  paveCausalScore?: number;
  citationAccuracy?: number;
  securityPassRate?: number;
  avgTokenCost?: string;
  p95Latency?: string;
  platform_version?: string;
  platformVersion?: string;
  evaluation_provenance?: RawEvaluationProvenance;
  evaluationProvenance?: RawEvaluationProvenance;
}

export type TnrActionMode = 'approve' | 'dry_run' | 'reject';

export interface TnrProposalRequest {
  txnId?: string;
  capability: string;
  targetVersion: string;
  idempotencyKey?: string;
  args?: Record<string, unknown>;
  reason?: string;
}

export interface TnrProposalResponse {
  incidentId: string;
  proposalId: string;
  txnId: string;
  capability: string;
  targetVersion: string;
  status: string;
  simulated: boolean;
}

interface BackendTnrProposalDto {
  incidentId?: string;
  incident_id?: string;
  proposalId?: string;
  proposal_id?: string;
  txnId?: string;
  txn_id?: string;
  capability?: string;
  targetVersion?: string;
  target_version?: string;
  status?: string;
  simulated?: boolean;
}

export interface TnrApprovalRequest {
  txnId: string;
  proposalId?: string;
  capability: string;
  targetVersion: string;
  args?: Record<string, unknown>;
  ttlSeconds?: number;
}

export interface TnrApprovalResponse {
  incidentId: string;
  txnId: string;
  proposalId?: string;
  workspaceId?: string;
  capability: string;
  targetVersion: string;
  argsHash?: string;
  approvedBy?: string;
  approvalToken: string;
  simulated: boolean;
}

interface BackendTnrApprovalDto {
  incidentId?: string;
  incident_id?: string;
  txnId?: string;
  txn_id?: string;
  proposalId?: string;
  proposal_id?: string;
  workspaceId?: string;
  workspace_id?: string;
  capability?: string;
  targetVersion?: string;
  target_version?: string;
  argsHash?: string;
  args_hash?: string;
  approvedBy?: string;
  approved_by?: string;
  approvalToken?: string;
  approval_token?: string;
  simulated?: boolean;
}

export interface TnrActionRequest {
  action: string;
  target: string;
  mode: TnrActionMode;
  txnId?: string;
  proposalId?: string;
  approvalToken?: string;
  idempotencyKey?: string;
  snapshotId?: string;
  observationWindowSec?: number;
  args?: Record<string, unknown>;
}

export interface TnrInvariantCheck {
  name: string;
  target: string;
  actual: string;
  passed: boolean;
}

export interface TnrActionResponse {
  status:
    | 'approved'
    | 'dry_run'
    | 'rejected'
    | 'simulated'
    | 'failed'
    | 'reconciliation_required'
    | 'rolled_back';
  state?: string;
  mode: TnrActionMode;
  invariantsVerified: boolean;
  rollbackReady: boolean;
  snapshotId: string;
  simulated: boolean;
  incidentMitigated: boolean;
  txnId?: string;
  idempotencyKey?: string;
  approvedBy?: string;
  reconciledBy?: string;
  reconciledAt?: string;
  reconciliationResolution?: string;
  reconciliationNote?: string;
  errorCode?: string;
  simulatedErrorRate?: string;
  invariants: TnrInvariantCheck[];
  message: string;
}

interface BackendTnrInvariantDto {
  metric?: string;
  op?: string;
  threshold?: number;
  observed?: number | null;
  passed?: boolean;
}

interface BackendTnrResultDto {
  txn_id?: string;
  txnId?: string;
  idempotency_key?: string;
  idempotencyKey?: string;
  state?: string;
  dry_run?: boolean;
  dryRun?: boolean;
  pre_snapshot_id?: string | null;
  snapshot_id?: string | null;
  invariant_results?: BackendTnrInvariantDto[];
  invariants?: BackendTnrInvariantDto[];
  approved_by?: string | null;
  approvedBy?: string | null;
  reconciled_by?: string | null;
  reconciledBy?: string | null;
  reconciled_at?: string | null;
  reconciledAt?: string | null;
  reconciliation_resolution?: string | null;
  reconciliationResolution?: string | null;
  reconciliation_note?: string | null;
  reconciliationNote?: string | null;
  simulated?: boolean;
  incident_mitigated?: boolean;
  incidentMitigated?: boolean;
  error_message?: string | null;
  error_code?: string | null;
}

export interface CapabilityManifestDto {
  capability: string;
  description?: string;
  version?: string;
  risk_level: string;
  requires_hitl: boolean;
  tier?: 'core' | 'l1_wasm' | 'l2_oci';
  cold_start_ms?: string;
  fuel_cap?: string;
  memory_cap_mb?: number;
  sandbox?: string;
  biscuit_scope?: string;
  tnr?: {
    observation_window_sec?: number;
    rollback_action?: string;
  };
}

export interface SleepConsolidationRequest {
  workspaceId?: string;
  minRecurrence?: number;
  dryRun?: boolean;
}

export interface SleepConsolidationResponse {
  status: 'completed' | 'simulated' | 'queued';
  runId: string;
  factsScanned: number;
  factsConsolidated: number;
  sopsPromoted: number;
  contradictionsResolved: number;
  durationMs: number;
  executedAt: string;
  simulated: boolean;
  message: string;
}

export type RegionHealthState = 'active' | 'degraded' | 'draining' | 'fenced';

export interface RegionLeaseDto {
  workspaceId: string;
  region: string;
  leaderInstanceId: string;
  leaseTokenFingerprint: string;
  leaseToken?: string;
  epoch: number;
  healthState: RegionHealthState;
  failoverCount: number;
  expiresAt: string;
}

interface RawRegionLeaseDto {
  workspaceId?: string;
  workspace_id?: string;
  region?: string;
  leaderInstanceId?: string;
  leader_instance_id?: string;
  leaseTokenFingerprint?: string;
  lease_token_fingerprint?: string;
  leaseToken?: string;
  lease_token?: string;
  epoch?: number;
  healthState?: string;
  health_state?: string;
  failoverCount?: number;
  failover_count?: number;
  expiresAt?: string;
  expires_at?: string;
}

export interface RegionRerouteTargetDto {
  urn: string;
  entityKind: string;
  name: string;
  clusterId: string;
  sourceRegion: string;
  targetRegion: string;
  action: string;
}

interface RawRegionRerouteTargetDto {
  urn?: string;
  entity_kind?: string;
  entityKind?: string;
  name?: string;
  cluster_id?: string;
  clusterId?: string;
  source_region?: string;
  sourceRegion?: string;
  target_region?: string;
  targetRegion?: string;
  action?: string;
}

export interface RegionFailoverRequest {
  sourceRegion: string;
  targetRegion: string;
  targetInstanceId?: string;
  dryRun: boolean;
  reason?: string;
  workspaceId?: string;
  leaseToken?: string;
  expectedEpoch?: number;
  idempotencyKey?: string;
  forceFence?: boolean;
}

export interface RegionFailoverResponse {
  sourceRegion: string;
  targetRegion: string;
  dryRun: boolean;
  previousEpoch: number;
  nextEpoch: number;
  newEpoch: number;
  fencedLeaseTokenFingerprint: string;
  fencedLeaseToken?: string;
  newLeaderInstanceId: string;
  targetLease?: RegionLeaseDto;
  sourceLease?: RegionLeaseDto;
  impactedClusters: string[];
  impactedServices: string[];
  rerouteTargets: RegionRerouteTargetDto[];
  dataPlaneSwitched: boolean;
  controlPlaneLeaseOnly: boolean;
  estimatedCutoverMs: number;
  status: 'preview' | 'completed' | 'simulated';
  simulated: boolean;
  message: string;
}

interface RawRegionFailoverResponse {
  sourceRegion?: string;
  source_region?: string;
  targetRegion?: string;
  target_region?: string;
  dryRun?: boolean;
  dry_run?: boolean;
  previousEpoch?: number;
  previous_epoch?: number;
  newEpoch?: number;
  new_epoch?: number;
  nextEpoch?: number;
  next_epoch?: number;
  epoch?: number;
  targetLease?: RawRegionLeaseDto;
  target_lease?: RawRegionLeaseDto;
  sourceLease?: RawRegionLeaseDto;
  source_lease?: RawRegionLeaseDto;
  fencedLeaseTokenFingerprint?: string;
  fenced_lease_token_fingerprint?: string;
  fencedLeaseToken?: string;
  fenced_lease_token?: string;
  leaseToken?: string;
  lease_token?: string;
  newLeaderInstanceId?: string;
  new_leader_instance_id?: string;
  leaderInstanceId?: string;
  leader_instance_id?: string;
  impactedClusters?: string[];
  impacted_clusters?: string[];
  impactedServices?: string[];
  impacted_services?: string[];
  rerouteTargets?: RawRegionRerouteTargetDto[];
  reroute_targets?: RawRegionRerouteTargetDto[];
  dataPlaneSwitched?: boolean;
  data_plane_switched?: boolean;
  controlPlaneLeaseOnly?: boolean;
  control_plane_lease_only?: boolean;
  estimatedCutoverMs?: number;
  estimated_cutover_ms?: number;
  status?: string;
  message?: string;
}

export interface ChaosScenarioResultDto {
  scenarioId: string;
  title: string;
  paveScore: number;
  tnrRecoveryPassed: boolean;
  tnrAutoRollbackPassed: boolean;
  latencyMs: number;
}

export interface ChaosBenchmarkDto {
  benchmarkVersion: string;
  scenarioCount: number;
  avgPaveScore: number;
  tnrRecoveryRate: number;
  tnrAutoRollbackRate: number;
  zeroFalseWriteRate: number;
  p95LatencyMs: number;
  signatureHmacSha256: string;
  scenarios: ChaosScenarioResultDto[];
}

interface RawChaosScenarioResultDto {
  scenarioId?: string;
  scenario_id?: string;
  title?: string;
  paveScore?: number;
  pave_score?: number;
  tnrRecoveryPassed?: boolean;
  tnr_recovery_passed?: boolean;
  tnrAutoRollbackPassed?: boolean;
  tnr_auto_rollback_passed?: boolean;
  latencyMs?: number;
  latency_ms?: number;
}

interface RawChaosBenchmarkDto {
  benchmarkVersion?: string;
  benchmark_version?: string;
  scenarioCount?: number;
  scenario_count?: number;
  avgPaveScore?: number;
  avg_pave_score?: number;
  tnrRecoveryRate?: number;
  tnr_recovery_rate?: number;
  tnrAutoRollbackRate?: number;
  tnr_auto_rollback_rate?: number;
  zeroFalseWriteRate?: number;
  zero_false_write_rate?: number;
  p95LatencyMs?: number;
  p95_latency_ms?: number;
  signatureHmacSha256?: string;
  signature_hmac_sha256?: string;
  scenarios?: RawChaosScenarioResultDto[];
  benchmark?: RawChaosBenchmarkDto;
}

export interface GuardStatusDto {
  mode: string;
  endpoint: string;
  healthy: boolean;
  requestsTotal: number;
  blockedTotal: number;
  errorsTotal: number;
}

interface RawGuardStatusDto {
  mode?: string;
  endpoint?: string;
  healthy?: boolean;
  requestsTotal?: number;
  requests_total?: number;
  blockedTotal?: number;
  blocked_total?: number;
  errorsTotal?: number;
  errors_total?: number;
}

interface BackendSleepReportDto {
  run_id?: string;
  started_at?: string;
  completed_at?: string;
  episodes_processed?: number;
  facts_promoted?: number;
  facts_redacted?: number;
  facts_quarantined?: number;
  facts_blocked?: number;
  skills_promoted?: number;
  negative_lessons_recorded?: number;
  dry_run?: boolean;
}

interface BackendIncidentDto {
  id?: string;
  incident_id?: string;
  severity?: string;
  title?: string;
  service?: string;
  primary_urn?: string;
  alertCount?: number;
  alert_codes?: string[];
  age?: string;
  status?: string;
}

export function isHarnessUrlConfigured(): boolean {
  return Boolean(import.meta.env.VITE_HARNESS_URL || import.meta.env.VITE_HARNESS_API_URL);
}

export function getHarnessBaseUrl(override?: string): string {
  const configured =
    import.meta.env.VITE_HARNESS_URL ||
    import.meta.env.VITE_HARNESS_API_URL ||
    DEFAULT_HARNESS_BASE_URL;
  const safeConfigured = sanitizeBaseUrl(configured, DEFAULT_HARNESS_BASE_URL);
  if (override === undefined) return safeConfigured;
  return sanitizeBaseUrl(override, safeConfigured);
}

export function getControlPlaneBaseUrl(override?: string): string {
  const configured = import.meta.env.VITE_CONTROL_PLANE_URL || DEFAULT_CONTROL_PLANE_BASE_URL;
  const safeConfigured = sanitizeBaseUrl(configured, DEFAULT_CONTROL_PLANE_BASE_URL);
  if (override === undefined) return safeConfigured;
  return sanitizeBaseUrl(override, safeConfigured);
}

export function isForceDemoMode(override?: boolean): boolean {
  if (typeof override === 'boolean') return override;
  return import.meta.env.VITE_DEMO_MODE === 'true';
}

export function getHarnessStreamUrl(incidentId: string, override?: string): string {
  return `${getHarnessBaseUrl(override)}/api/v1/investigations/${encodeURIComponent(incidentId)}/stream`;
}

export async function checkHarnessHealth(options: ApiRequestOptions = {}): Promise<boolean> {
  const result = await fetchHarnessHealth(options);
  return result.source === 'live' && result.data.status === 'ok';
}

export function fetchHarnessHealth(
  options: ApiRequestOptions = {},
): Promise<ApiResult<HarnessHealthDto>> {
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/healthz`;
  const offlineFallback: HarnessHealthDto = {
    status: 'offline',
    service: 'intermind-harness',
    version: 'unknown',
    offlineVcrDemo: true,
    storageBackend: 'unavailable',
    natsWorkerActive: false,
    llmProviderMode: 'offline_demo',
  };
  return requestWithFallback(
    async () => {
      const payload = await fetchJsonWithTimeout<Partial<HarnessHealthDto>>(
        url,
        { method: 'GET' },
        options,
      );
      if (!payload || typeof payload.status !== 'string') {
        throw new Error('Malformed /healthz response from Harness API');
      }
      return {
        status: payload.status,
        service: typeof payload.service === 'string' ? payload.service : 'intermind-harness',
        version: typeof payload.version === 'string' ? payload.version : 'unknown',
        offlineVcrDemo: Boolean(payload.offlineVcrDemo),
        storageBackend:
          typeof payload.storageBackend === 'string' ? payload.storageBackend : 'unknown',
        natsWorkerActive: Boolean(payload.natsWorkerActive),
        llmProviderMode:
          typeof payload.llmProviderMode === 'string' ? payload.llmProviderMode : 'unknown',
      };
    },
    () => offlineFallback,
    options,
  );
}

export async function fetchMetricsStatus(
  options: ApiRequestOptions = {},
): Promise<'online' | 'offline'> {
  if (isForceDemoMode(options.demoMode)) {
    return 'offline';
  }
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/metrics`;
  const fetchImpl = options.fetchFn ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    return 'offline';
  }

  const controller = new AbortController();
  const timeoutMs = options.timeoutMs ?? 1500;
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onExternalAbort = () => controller.abort();
  if (options.signal) {
    if (options.signal.aborted) {
      clearTimeout(timer);
      return 'offline';
    }
    options.signal.addEventListener('abort', onExternalAbort, { once: true });
  }

  try {
    const authHeaders = getAuthHeaders();
    const usedSessionToken = Boolean(authHeaders.Authorization);
    const response = await fetchImpl(url, {
      method: 'GET',
      headers: {
        Accept: 'text/plain',
        ...authHeaders,
      },
      signal: controller.signal,
    });
    if (response.status === 401 && usedSessionToken) {
      clearAuthSession();
      return 'offline';
    }
    if (!response.ok) {
      return 'offline';
    }
    const contentType = response.headers?.get?.('content-type') ?? '';
    if (!contentType.toLowerCase().includes('text/plain')) {
      return 'offline';
    }
    const body = typeof response.text === 'function' ? await response.text() : '';
    return body.includes('intermind_http_requests_total') ? 'online' : 'offline';
  } catch {
    return 'offline';
  } finally {
    clearTimeout(timer);
    if (options.signal) {
      options.signal.removeEventListener('abort', onExternalAbort);
    }
  }
}

function isContentLengthExceeded(response: Response): number | null {
  const rawContentLength = response.headers?.get?.('content-length');
  if (!rawContentLength) return null;
  const parsedLength = Number.parseInt(rawContentLength.trim(), 10);
  if (Number.isFinite(parsedLength) && parsedLength > MAX_API_JSON_BYTES) {
    return parsedLength;
  }
  return null;
}

async function readBoundedJson<T>(response: Response, url: string): Promise<T> {
  const oversized = isContentLengthExceeded(response);
  if (oversized !== null) {
    throw new Error(
      `Response from ${url} exceeds ${MAX_API_JSON_BYTES} byte limit (Content-Length: ${oversized})`,
    );
  }
  if (typeof response.text === 'function') {
    const rawText = await response.text();
    const byteLength =
      typeof TextEncoder === 'function'
        ? new TextEncoder().encode(rawText).byteLength
        : rawText.length;
    if (byteLength > MAX_API_JSON_BYTES) {
      throw new Error(`Response from ${url} exceeds ${MAX_API_JSON_BYTES} byte limit`);
    }
    return JSON.parse(rawText) as T;
  }
  return (await response.json()) as T;
}

async function fetchJsonWithTimeout<T>(
  url: string,
  init: RequestInit,
  options: ApiRequestOptions,
): Promise<T> {
  const fetchImpl = options.fetchFn ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch is unavailable in this environment');
  }

  const controller = new AbortController();
  const timeoutMs = options.timeoutMs ?? 1500;
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const onExternalAbort = () => controller.abort();
  if (options.signal) {
    if (options.signal.aborted) {
      clearTimeout(timer);
      throw new Error('Request aborted');
    }
    options.signal.addEventListener('abort', onExternalAbort, { once: true });
  }

  try {
    const hasRawCustomToken =
      typeof options.authToken === 'string' && options.authToken.trim().length > 0;
    const customToken = sanitizeBearerToken(options.authToken);
    if (hasRawCustomToken && !customToken) {
      throw new Error('Invalid bearer token');
    }
    const sessionAuthHeaders = customToken ? {} : getAuthHeaders();
    const usedSessionToken = !customToken && Boolean(sessionAuthHeaders.Authorization);
    const activeToken =
      customToken ??
      (sessionAuthHeaders.Authorization
        ? sanitizeBearerToken(sessionAuthHeaders.Authorization.replace(/^Bearer\s+/i, ''))
        : null);
    const overrideAuthHeaders: Record<string, string> = customToken
      ? { Authorization: `Bearer ${customToken}` }
      : {};
    const mergedHeaders: Record<string, string> = {
      Accept: 'application/json',
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...sessionAuthHeaders,
      ...overrideAuthHeaders,
    };
    if (init.headers) {
      if (init.headers instanceof Headers) {
        init.headers.forEach((value, key) => {
          if (key.toLowerCase() === 'x-request-id') {
            const safe = sanitizeRequestId(value);
            if (safe) mergedHeaders['X-Request-ID'] = safe;
          } else {
            mergedHeaders[key] = value;
          }
        });
      } else if (Array.isArray(init.headers)) {
        for (const [key, value] of init.headers) {
          if (key.toLowerCase() === 'x-request-id') {
            const safe = sanitizeRequestId(value);
            if (safe) mergedHeaders['X-Request-ID'] = safe;
          } else {
            mergedHeaders[key] = value;
          }
        }
      } else {
        for (const [key, value] of Object.entries(init.headers)) {
          if (key.toLowerCase() === 'x-request-id') {
            const safe = sanitizeRequestId(value);
            if (safe) mergedHeaders['X-Request-ID'] = safe;
          } else if (value !== undefined) {
            mergedHeaders[key] = value;
          }
        }
      }
    }
    if (options.requestId !== undefined) {
      delete mergedHeaders['X-Request-ID'];
      const safeRequestId = sanitizeRequestId(options.requestId);
      if (safeRequestId) {
        mergedHeaders['X-Request-ID'] = safeRequestId;
      }
    }
    const response = await fetchImpl(url, {
      ...init,
      headers: mergedHeaders,
      signal: controller.signal,
    });
    if (!response.ok) {
      if (response.status === 401 && usedSessionToken) {
        clearAuthSession();
      }
      let detail = `HTTP ${response.status} from ${url}`;
      if (isContentLengthExceeded(response) === null) {
        try {
          const errBody = await readBoundedJson<{
            message?: string;
            detail?: string | { message?: string };
          }>(response, url);
          const msg =
            typeof errBody?.message === 'string'
              ? errBody.message
              : typeof errBody?.detail === 'string'
                ? errBody.detail
                : typeof errBody?.detail?.message === 'string'
                  ? errBody.detail.message
                  : '';
          if (msg) {
            const safeMsg = activeToken ? msg.split(activeToken).join('[REDACTED]') : msg;
            detail = `HTTP ${response.status}: ${safeMsg}`;
          }
        } catch {
          // Ignore non-JSON or oversized error bodies.
        }
      }
      throw new HttpRequestError(response.status, detail);
    }
    return await readBoundedJson<T>(response, url);
  } finally {
    clearTimeout(timer);
    if (options.signal) {
      options.signal.removeEventListener('abort', onExternalAbort);
    }
  }
}

async function requestWithFallback<T>(
  runLive: () => Promise<T>,
  fallback: () => T,
  options: ApiRequestOptions = {},
): Promise<ApiResult<T>> {
  if (isForceDemoMode(options.demoMode)) {
    return { data: fallback(), source: 'demo', simulated: true };
  }
  try {
    const data = await runLive();
    return { data, source: 'live', simulated: false };
  } catch (err) {
    return {
      data: fallback(),
      source: 'demo',
      simulated: true,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function postWriteStrict<T>(
  runLive: () => Promise<T>,
  buildDemoSimulation: () => T,
  options: ApiRequestOptions = {},
): Promise<WriteApiResult<T>> {
  if (isForceDemoMode(options.demoMode)) {
    return {
      ok: true,
      data: buildDemoSimulation(),
      source: 'demo',
      simulated: true,
    };
  }
  try {
    const data = await runLive();
    const isBackendSimulated =
      typeof data === 'object' &&
      data !== null &&
      'simulated' in data &&
      (data as { simulated?: unknown }).simulated === true;
    return {
      ok: true,
      data,
      source: 'live',
      simulated: isBackendSimulated,
    };
  } catch (err) {
    const status = err instanceof HttpRequestError ? err.status : undefined;
    return {
      ok: false,
      data: null,
      source: 'live',
      simulated: false,
      ...(status !== undefined ? { status } : {}),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function normalizeSeverity(raw?: string): IncidentSummary['severity'] {
  const upper = (raw ?? 'P2').toUpperCase();
  if (upper === 'P0') return 'P0';
  if (upper === 'P1') return 'P1';
  return 'P2';
}

function normalizeIncidentStatus(raw?: string): IncidentSummary['status'] {
  if (raw === 'awaiting_hitl' || raw === 'mitigated') return raw;
  return 'investigating';
}

function serviceFromUrn(urn?: string): string {
  if (!urn) return 'unknown-service';
  const parts = urn.split('/');
  return parts[parts.length - 1] || urn;
}

function mapIncident(dto: BackendIncidentDto): IncidentSummary {
  return {
    id: dto.id ?? dto.incident_id ?? 'INC-UNKNOWN',
    severity: normalizeSeverity(dto.severity),
    title: dto.title ?? 'Active incident investigation',
    service: dto.service ?? serviceFromUrn(dto.primary_urn),
    alertCount:
      typeof dto.alertCount === 'number'
        ? dto.alertCount
        : Array.isArray(dto.alert_codes)
          ? dto.alert_codes.length
          : 1,
    age: dto.age ?? 'live',
    status: normalizeIncidentStatus(dto.status),
  };
}

export function fetchIncidents(
  fallback: IncidentSummary[],
  options: ApiRequestOptions = {},
): Promise<ApiResult<IncidentSummary[]>> {
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/incidents`;
  return requestWithFallback(
    async () => {
      const payload = await fetchJsonWithTimeout<{ incidents?: BackendIncidentDto[] }>(
        url,
        { method: 'GET' },
        options,
      );
      if (!Array.isArray(payload.incidents)) {
        throw new Error('Malformed incidents response from Harness API');
      }
      // Never backfill an empty live array with static mock data.
      return payload.incidents.map(mapIncident);
    },
    () => fallback,
    options,
  );
}

export function fetchEntityTimeline(
  entityUrn: string,
  params: { asOf?: string; systemTime?: string; includeInvalidated?: boolean } = {},
  fallback?: MemoryTimelineResponse,
  options: ApiRequestOptions = {},
): Promise<ApiResult<MemoryTimelineResponse>> {
  const search = new URLSearchParams();
  if (params.asOf) search.set('as_of', params.asOf);
  if (params.systemTime) search.set('system_time', params.systemTime);
  if (typeof params.includeInvalidated === 'boolean') {
    search.set('include_invalidated', String(params.includeInvalidated));
  }
  const query = search.toString();
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/memory/entities/${encodeURIComponent(
    entityUrn,
  )}/timeline${query ? `?${query}` : ''}`;

  const defaultFallback: MemoryTimelineResponse = fallback ?? {
    workspaceId: '01944000-0000-7000-8000-000000000001',
    entityUrn,
    asOf: params.asOf ?? null,
    asOfSystemTime: params.systemTime ?? null,
    facts: [],
    activeFacts: [],
  };

  return requestWithFallback(
    () => fetchJsonWithTimeout<MemoryTimelineResponse>(url, { method: 'GET' }, options),
    () => defaultFallback,
    options,
  );
}

export function fetchMemoryTimeline(
  entityUrn: string,
  asOfIso: string,
  signal?: AbortSignal,
  options: ApiRequestOptions = {},
  fallback?: MemoryTimelineResponse,
): Promise<ApiResult<MemoryTimelineResponse>> {
  const search = new URLSearchParams();
  search.set('entity', entityUrn);
  if (asOfIso) search.set('as_of', asOfIso);
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/memory/timeline?${search.toString()}`;

  const mergedOptions: ApiRequestOptions = {
    ...options,
    signal: signal ?? options.signal,
  };

  const defaultFallback: MemoryTimelineResponse = fallback ?? {
    workspaceId: '01944000-0000-7000-8000-000000000001',
    entityUrn,
    asOf: asOfIso || null,
    asOfSystemTime: null,
    facts: [],
    activeFacts: [],
  };

  return requestWithFallback(
    async () => {
      const payload = await fetchJsonWithTimeout<Partial<MemoryTimelineResponse>>(
        url,
        { method: 'GET' },
        mergedOptions,
      );
      if (!payload || !Array.isArray(payload.facts)) {
        throw new Error('Malformed memory timeline response from Harness API');
      }
      return {
        workspaceId: payload.workspaceId ?? defaultFallback.workspaceId,
        entityUrn: payload.entityUrn ?? entityUrn,
        asOf: payload.asOf ?? (asOfIso || null),
        asOfSystemTime: payload.asOfSystemTime ?? null,
        facts: payload.facts,
        activeFacts: Array.isArray(payload.activeFacts) ? payload.activeFacts : [],
      };
    },
    () => defaultFallback,
    mergedOptions,
  );
}

export function postMemoryRollback(
  payload: MemoryRollbackRequest,
  fallbackFactIds: string[] = ['fact-7102', 'fact-7103', 'fact-7109'],
  options: ApiRequestOptions = {},
): Promise<WriteApiResult<MemoryRollbackResponse>> {
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/memory/rollback`;
  return postWriteStrict<MemoryRollbackResponse>(
    async () => {
      const res = await fetchJsonWithTimeout<MemoryRollbackResponse>(
        url,
        {
          method: 'POST',
          body: JSON.stringify(payload),
        },
        options,
      );
      return { ...res, simulated: false };
    },
    () => ({
      workspaceId: payload.workspaceId ?? '01944000-0000-7000-8000-000000000001',
      sinceRecordedAt: payload.sinceRecordedAt,
      provenanceHashes: payload.provenanceHashes,
      dryRun: payload.dryRun,
      affectedCount: fallbackFactIds.length,
      affectedFactIds: fallbackFactIds,
      simulated: true,
    }),
    options,
  );
}

function mapEvaluationProvenance(raw?: RawEvaluationProvenance): EvaluationProvenance | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const deterministicRaw = raw.deterministic_vcr_only ?? raw.deterministicVcrOnly;
  const tokensRaw = raw.llm_tokens_used ?? raw.llmTokensUsed;
  const blindRaw = raw.independent_blind_cases ?? raw.independentBlindCases;
  const modeRaw = raw.tnr_execution_mode ?? raw.tnrExecutionMode;
  const tokens = typeof tokensRaw === 'number' && Number.isFinite(tokensRaw) ? Math.max(0, tokensRaw) : 0;
  const blind = typeof blindRaw === 'number' && Number.isFinite(blindRaw) ? Math.max(0, blindRaw) : 0;
  return {
    deterministic_vcr_only: deterministicRaw !== undefined ? Boolean(deterministicRaw) : true,
    llm_tokens_used: tokens,
    independent_blind_cases: blind,
    tnr_execution_mode: typeof modeRaw === 'string' && modeRaw.trim() ? modeRaw : 'simulated_local',
  };
}

function mapHarnessCard(payload: BackendHarnessCardEnvelope): HarnessCardDto {
  if (payload.harnessCard && typeof payload.harnessCard === 'object') {
    const inner = payload.harnessCard;
    if (typeof inner.model_id !== 'string' || typeof inner.pave_causal_score !== 'number') {
      throw new Error('Malformed harnessCard payload from Harness API');
    }
    const latencyMs = typeof inner.p95_latency_ms === 'number' ? inner.p95_latency_ms : 0;
    const tokenSavings =
      typeof inner.avg_token_savings_pct === 'number' ? inner.avg_token_savings_pct : 0;
    const platformVersion = inner.platform_version ?? inner.platformVersion;
    const provenance = mapEvaluationProvenance(
      inner.evaluation_provenance ?? inner.evaluationProvenance,
    );
    return {
      modelId: inner.model_id,
      promptVer: inner.prompt_ver ?? 'unknown',
      guardPolicyVer: inner.guard_policy_ver ?? 'unknown',
      memoryPolicyVer: inner.memory_policy_ver ?? 'unknown',
      paveCausalScore: inner.pave_causal_score,
      citationAccuracy: inner.citation_accuracy ?? 0,
      securityPassRate: inner.security_redteam_passed ? 1 : 0,
      avgTokenCost: `-${tokenSavings.toFixed(1)}% tok`,
      p95Latency: `${Math.round(latencyMs)} ms`,
      cardSha256: inner.card_sha256,
      ...(typeof platformVersion === 'string' ? { platform_version: platformVersion } : {}),
      ...(provenance ? { evaluation_provenance: provenance } : {}),
    };
  }

  if (typeof payload.modelId === 'string' && typeof payload.paveCausalScore === 'number') {
    const platformVersion = payload.platform_version ?? payload.platformVersion;
    const provenance = mapEvaluationProvenance(
      payload.evaluation_provenance ?? payload.evaluationProvenance,
    );
    return {
      modelId: payload.modelId,
      promptVer: payload.promptVer ?? 'unknown',
      guardPolicyVer: payload.guardPolicyVer ?? 'unknown',
      memoryPolicyVer: payload.memoryPolicyVer ?? 'unknown',
      paveCausalScore: payload.paveCausalScore,
      citationAccuracy: payload.citationAccuracy ?? 0,
      securityPassRate: payload.securityPassRate ?? 0,
      avgTokenCost: payload.avgTokenCost ?? 'n/a',
      p95Latency: payload.p95Latency ?? 'n/a',
      ...(typeof platformVersion === 'string' ? { platform_version: platformVersion } : {}),
      ...(provenance ? { evaluation_provenance: provenance } : {}),
    };
  }

  throw new Error('Unexpected harness-card response shape');
}

export function fetchHarnessCard(
  fallback: HarnessCardDto,
  options: ApiRequestOptions = {},
): Promise<ApiResult<HarnessCardDto>> {
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/evals/harness-card`;
  return requestWithFallback(
    async () => {
      const payload = await fetchJsonWithTimeout<BackendHarnessCardEnvelope>(
        url,
        { method: 'GET' },
        options,
      );
      return mapHarnessCard(payload);
    },
    () => fallback,
    options,
  );
}

export function buildOfflineTnrResponse(payload: TnrActionRequest): TnrActionResponse {
  const snapshotId = payload.snapshotId ?? 'snap_auto';
  if (payload.mode === 'reject') {
    return {
      status: 'rejected',
      mode: 'reject',
      invariantsVerified: false,
      rollbackReady: true,
      snapshotId,
      simulated: true,
      incidentMitigated: false,
      invariants: [],
      message: 'Simulated Demo · Rejected · Strict read-only guard preserved',
    };
  }
  if (payload.mode === 'dry_run') {
    return {
      status: 'dry_run',
      mode: 'dry_run',
      invariantsVerified: true,
      rollbackReady: true,
      snapshotId,
      simulated: true,
      incidentMitigated: false,
      simulatedErrorRate: '0.2%',
      invariants: [
        { name: 'http_5xx_rate', target: '< 1.0%', actual: '0.2%', passed: true },
        { name: 'pg_active_conns_ratio', target: '< 80%', actual: '39%', passed: true },
        { name: 'rollback_snapshot', target: 'verified', actual: snapshotId, passed: true },
      ],
      message: 'Simulated Demo · Dry-run preview only · No cluster mutation performed',
    };
  }
  return {
    status: 'simulated',
    mode: 'approve',
    invariantsVerified: true,
    rollbackReady: true,
    snapshotId,
    simulated: true,
    incidentMitigated: false,
    simulatedErrorRate: '0.2%',
    invariants: [
      { name: 'http_5xx_rate', target: '< 1.0%', actual: '0.3%', passed: true },
      { name: 'pg_active_conns_ratio', target: '< 80%', actual: '41%', passed: true },
      { name: 'rollback_snapshot', target: 'pinned', actual: snapshotId, passed: true },
    ],
    message: 'Simulated Demo · No live backend approval or mutation occurred',
  };
}

function mapBackendTnrResult(
  raw: BackendTnrResultDto,
  payload: TnrActionRequest,
): TnrActionResponse {
  const rawInvariants = Array.isArray(raw.invariant_results)
    ? raw.invariant_results
    : Array.isArray(raw.invariants)
      ? raw.invariants
      : [];
  const invariants: TnrInvariantCheck[] = rawInvariants.map((item) => ({
    name: item.metric ?? 'unknown_metric',
    target: `${item.op ?? ''} ${item.threshold ?? ''}`.trim(),
    actual: item.observed === null || item.observed === undefined ? 'n/a' : String(item.observed),
    passed: Boolean(item.passed),
  }));

  const invariantsVerified =
    invariants.length > 0 && invariants.every((item) => item.passed);
  const snapshotId = raw.pre_snapshot_id ?? raw.snapshot_id ?? payload.snapshotId ?? 'snap_auto';
  const state = raw.state ?? '';
  const txnId = raw.txn_id ?? raw.txnId ?? payload.txnId;
  const idempotencyKey = raw.idempotency_key ?? raw.idempotencyKey ?? payload.idempotencyKey;
  const approvedBy = raw.approved_by ?? raw.approvedBy ?? undefined;
  const reconciledBy = raw.reconciled_by ?? raw.reconciledBy ?? undefined;
  const reconciledAt = raw.reconciled_at ?? raw.reconciledAt ?? undefined;
  const reconciliationResolution =
    raw.reconciliation_resolution ?? raw.reconciliationResolution ?? undefined;
  const reconciliationNote = raw.reconciliation_note ?? raw.reconciliationNote ?? undefined;
  const errorCode = raw.error_code ?? undefined;
  const backendSimulated = raw.simulated === true;
  const incidentMitigated =
    typeof raw.incidentMitigated === 'boolean'
      ? raw.incidentMitigated
      : typeof raw.incident_mitigated === 'boolean'
        ? raw.incident_mitigated
        : !backendSimulated && state === 'succeeded';

  if (state === 'reconciliation_required') {
    return {
      status: 'reconciliation_required',
      state: 'reconciliation_required',
      mode: payload.mode,
      invariantsVerified: false,
      rollbackReady: false,
      snapshotId,
      simulated: backendSimulated,
      incidentMitigated: false,
      ...(txnId ? { txnId } : {}),
      ...(idempotencyKey ? { idempotencyKey } : {}),
      ...(approvedBy ? { approvedBy } : {}),
      ...(errorCode ? { errorCode } : {}),
      invariants,
      message:
        raw.error_message ??
        `Reconciliation required (${idempotencyKey ?? txnId ?? 'unknown'}): lease expired after mutation started; automatic retry blocked by at-most-once guard.`,
    };
  }

  if (state === 'succeeded') {
    return {
      status: backendSimulated || !incidentMitigated ? 'simulated' : 'approved',
      state: 'succeeded',
      mode: payload.mode,
      invariantsVerified,
      rollbackReady: Boolean(raw.pre_snapshot_id ?? raw.snapshot_id),
      snapshotId,
      simulated: backendSimulated,
      incidentMitigated,
      ...(txnId ? { txnId } : {}),
      ...(idempotencyKey ? { idempotencyKey } : {}),
      ...(approvedBy ? { approvedBy } : {}),
      ...(reconciledBy ? { reconciledBy } : {}),
      ...(reconciledAt ? { reconciledAt } : {}),
      ...(reconciliationResolution ? { reconciliationResolution } : {}),
      ...(reconciliationNote ? { reconciliationNote } : {}),
      invariants,
      message: backendSimulated
        ? `Live API (Simulated) · TNR ${txnId ?? ''} ran in simulated mode (incident not mitigated)`
        : `Live API · TNR ${txnId ?? ''} succeeded`,
    };
  }
  if (state === 'dry_run_ok') {
    return {
      status: 'dry_run',
      state: 'dry_run_ok',
      mode: 'dry_run',
      invariantsVerified,
      rollbackReady: Boolean(raw.pre_snapshot_id ?? raw.snapshot_id ?? payload.snapshotId),
      snapshotId,
      simulated: backendSimulated,
      incidentMitigated: false,
      ...(txnId ? { txnId } : {}),
      ...(idempotencyKey ? { idempotencyKey } : {}),
      ...(approvedBy ? { approvedBy } : {}),
      invariants,
      message: `Live API · Dry-run verified (${txnId ?? 'dry-run'})`,
    };
  }
  return {
    status: state === 'rolled_back' ? 'rolled_back' : 'failed',
    ...(state ? { state } : {}),
    mode: payload.mode,
    invariantsVerified: false,
    rollbackReady: state === 'rolled_back',
    snapshotId,
    simulated: backendSimulated,
    incidentMitigated: false,
    ...(txnId ? { txnId } : {}),
    ...(idempotencyKey ? { idempotencyKey } : {}),
    ...(approvedBy ? { approvedBy } : {}),
    ...(reconciledBy ? { reconciledBy } : {}),
    ...(reconciledAt ? { reconciledAt } : {}),
    ...(reconciliationResolution ? { reconciliationResolution } : {}),
    ...(reconciliationNote ? { reconciliationNote } : {}),
    ...(errorCode ? { errorCode } : {}),
    invariants,
    message: raw.error_message ?? `Live API · TNR finished in state "${state || 'unknown'}"`,
  };
}

export function createTnrProposal(
  incidentId: string,
  payload: TnrProposalRequest,
  signal?: AbortSignal,
  options: ApiRequestOptions = {},
): Promise<WriteApiResult<TnrProposalResponse>> {
  const mergedOptions: ApiRequestOptions = {
    ...options,
    signal: signal ?? options.signal,
    timeoutMs: options.timeoutMs ?? DEFAULT_TNR_WRITE_TIMEOUT_MS,
  };
  const url = `${getHarnessBaseUrl(mergedOptions.harnessUrl)}/api/v1/incidents/${encodeURIComponent(
    incidentId,
  )}/tnr/proposals`;
  const body = {
    capability: payload.capability,
    targetVersion: payload.targetVersion,
    ...(payload.txnId ? { txnId: payload.txnId } : {}),
    ...(payload.idempotencyKey ? { idempotencyKey: payload.idempotencyKey } : {}),
    ...(payload.args ? { args: payload.args } : {}),
    ...(payload.reason ? { reason: payload.reason } : {}),
  };

  return postWriteStrict<TnrProposalResponse>(
    async () => {
      const raw = await fetchJsonWithTimeout<BackendTnrProposalDto>(
        url,
        {
          method: 'POST',
          body: JSON.stringify(body),
        },
        mergedOptions,
      );
      const txnId = raw.txnId ?? raw.txn_id ?? payload.txnId ?? `tnr_${incidentId}_01`;
      return {
        incidentId: raw.incidentId ?? raw.incident_id ?? incidentId,
        proposalId: raw.proposalId ?? raw.proposal_id ?? txnId,
        txnId,
        capability: raw.capability ?? payload.capability,
        targetVersion: raw.targetVersion ?? raw.target_version ?? payload.targetVersion,
        status: raw.status ?? 'pending_approval',
        simulated: raw.simulated === true,
      };
    },
    () => ({
      incidentId,
      proposalId: payload.txnId ?? `prop_${incidentId}_demo`,
      txnId: payload.txnId ?? `tnr_${incidentId}_demo`,
      capability: payload.capability,
      targetVersion: payload.targetVersion,
      status: 'pending_approval',
      simulated: true,
    }),
    mergedOptions,
  );
}

export function approveTnrProposal(
  incidentId: string,
  payload: TnrApprovalRequest,
  signal?: AbortSignal,
  options: ApiRequestOptions = {},
): Promise<WriteApiResult<TnrApprovalResponse>> {
  const mergedOptions: ApiRequestOptions = {
    ...options,
    signal: signal ?? options.signal,
    timeoutMs: options.timeoutMs ?? DEFAULT_TNR_WRITE_TIMEOUT_MS,
  };
  const url = `${getHarnessBaseUrl(mergedOptions.harnessUrl)}/api/v1/incidents/${encodeURIComponent(
    incidentId,
  )}/tnr/approvals`;
  const body = {
    txnId: payload.txnId,
    capability: payload.capability,
    targetVersion: payload.targetVersion,
    ...(payload.proposalId ? { proposalId: payload.proposalId } : {}),
    ...(payload.args ? { args: payload.args } : {}),
    ...(typeof payload.ttlSeconds === 'number' ? { ttlSeconds: payload.ttlSeconds } : {}),
  };

  return postWriteStrict<TnrApprovalResponse>(
    async () => {
      const raw = await fetchJsonWithTimeout<BackendTnrApprovalDto>(
        url,
        {
          method: 'POST',
          body: JSON.stringify(body),
        },
        mergedOptions,
      );
      const approvalToken = raw.approvalToken ?? raw.approval_token ?? '';
      if (!approvalToken) {
        throw new Error('Malformed TNR approval response: missing approvalToken');
      }
      return {
        incidentId: raw.incidentId ?? raw.incident_id ?? incidentId,
        txnId: raw.txnId ?? raw.txn_id ?? payload.txnId,
        ...(raw.proposalId ?? raw.proposal_id ?? payload.proposalId
          ? { proposalId: raw.proposalId ?? raw.proposal_id ?? payload.proposalId }
          : {}),
        ...(raw.workspaceId ?? raw.workspace_id
          ? { workspaceId: raw.workspaceId ?? raw.workspace_id }
          : {}),
        capability: raw.capability ?? payload.capability,
        targetVersion: raw.targetVersion ?? raw.target_version ?? payload.targetVersion,
        ...(raw.argsHash ?? raw.args_hash ? { argsHash: raw.argsHash ?? raw.args_hash } : {}),
        ...(raw.approvedBy ?? raw.approved_by
          ? { approvedBy: raw.approvedBy ?? raw.approved_by }
          : {}),
        approvalToken,
        simulated: raw.simulated === true,
      };
    },
    () => ({
      incidentId,
      txnId: payload.txnId,
      ...(payload.proposalId ? { proposalId: payload.proposalId } : {}),
      capability: payload.capability,
      targetVersion: payload.targetVersion,
      approvedBy: 'demo-operator',
      approvalToken: `demo_approval_${payload.txnId}`,
      simulated: true,
    }),
    mergedOptions,
  );
}

export function executeTnrAction(
  incidentId: string,
  payload: TnrActionRequest,
  signal?: AbortSignal,
  options: ApiRequestOptions = {},
): Promise<WriteApiResult<TnrActionResponse>> {
  const mergedOptions: ApiRequestOptions = {
    ...options,
    signal: signal ?? options.signal,
    timeoutMs: options.timeoutMs ?? DEFAULT_TNR_WRITE_TIMEOUT_MS,
  };
  if (payload.mode === 'reject') {
    const simulated = isForceDemoMode(mergedOptions.demoMode);
    return Promise.resolve({
      ok: true,
      source: simulated ? 'demo' : 'live',
      simulated,
      data: {
        status: 'rejected',
        mode: 'reject',
        invariantsVerified: false,
        rollbackReady: true,
        snapshotId: payload.snapshotId ?? 'snap_auto',
        simulated,
        incidentMitigated: false,
        invariants: [],
        message: 'Rejected locally · No TNR mutation sent to backend',
      },
    });
  }

  const url = `${getHarnessBaseUrl(mergedOptions.harnessUrl)}/api/v1/investigations/${encodeURIComponent(
    incidentId,
  )}/tnr`;
  const fastapiBody = {
    dryRun: payload.mode === 'dry_run',
    capability: payload.action,
    targetVersion: payload.target,
    ...(payload.txnId ? { txnId: payload.txnId } : {}),
    ...(payload.proposalId ? { proposalId: payload.proposalId } : {}),
    ...(payload.idempotencyKey ? { idempotencyKey: payload.idempotencyKey } : {}),
    ...(payload.approvalToken ? { approvalToken: payload.approvalToken } : {}),
    ...(payload.args ? { args: payload.args } : {}),
  };

  return postWriteStrict<TnrActionResponse>(
    async () => {
      const raw = await fetchJsonWithTimeout<BackendTnrResultDto>(
        url,
        {
          method: 'POST',
          body: JSON.stringify(fastapiBody),
        },
        mergedOptions,
      );
      return mapBackendTnrResult(raw, payload);
    },
    () => buildOfflineTnrResponse(payload),
    mergedOptions,
  );
}

export function postInvestigationTnr(
  investigationId: string,
  payload: TnrActionRequest,
  options: ApiRequestOptions = {},
): Promise<WriteApiResult<TnrActionResponse>> {
  return executeTnrAction(investigationId, payload, options.signal, options);
}

export function reconcileTNRExecution(
  idempotencyKey: string,
  payload: ReconcileTNRRequest,
  options: ApiRequestOptions = {},
): Promise<WriteApiResult<ReconcileTNRResponse>> {
  const mergedOptions: ApiRequestOptions = {
    ...options,
    timeoutMs: options.timeoutMs ?? DEFAULT_TNR_WRITE_TIMEOUT_MS,
  };
  const url = `${getHarnessBaseUrl(mergedOptions.harnessUrl)}/api/v1/remediation/tnr/${encodeURIComponent(
    idempotencyKey,
  )}/reconcile`;
  const body = {
    resolution: payload.resolution,
    note: payload.note,
    ...(payload.workspaceId ? { workspaceId: payload.workspaceId } : {}),
  };

  return postWriteStrict<ReconcileTNRResponse>(
    async () => {
      const raw = await fetchJsonWithTimeout<BackendTnrResultDto>(
        url,
        {
          method: 'POST',
          body: JSON.stringify(body),
        },
        mergedOptions,
      );
      const nextState =
        typeof raw.state === 'string' && raw.state
          ? raw.state
          : payload.resolution === 'confirmed_applied'
            ? 'succeeded'
            : 'rolled_back';
      const txnId = raw.txn_id ?? raw.txnId;
      const resolvedKey = raw.idempotency_key ?? raw.idempotencyKey ?? idempotencyKey;
      const reconciledBy = raw.reconciled_by ?? raw.reconciledBy ?? undefined;
      const reconciledAt = raw.reconciled_at ?? raw.reconciledAt ?? undefined;
      const reconciliationResolution =
        raw.reconciliation_resolution ?? raw.reconciliationResolution ?? payload.resolution;
      const reconciliationNote =
        raw.reconciliation_note ?? raw.reconciliationNote ?? payload.note;
      const rawInvariants = Array.isArray(raw.invariant_results)
        ? raw.invariant_results
        : Array.isArray(raw.invariants)
          ? raw.invariants
          : [];
      const invariantsVerified =
        rawInvariants.length > 0 && rawInvariants.every((item) => Boolean(item.passed));
      const backendSimulated = raw.simulated === true;
      const incidentMitigated =
        typeof raw.incidentMitigated === 'boolean'
          ? raw.incidentMitigated
          : typeof raw.incident_mitigated === 'boolean'
            ? raw.incident_mitigated
            : !backendSimulated && nextState === 'succeeded';

      return {
        ...(txnId ? { txnId } : {}),
        idempotencyKey: resolvedKey,
        state: nextState,
        ...(reconciledBy ? { reconciledBy } : {}),
        ...(reconciledAt ? { reconciledAt } : {}),
        reconciliationResolution,
        reconciliationNote,
        simulated: backendSimulated,
        incidentMitigated,
        invariantsVerified,
        rollbackReady: nextState === 'rolled_back' || Boolean(raw.pre_snapshot_id ?? raw.snapshot_id),
        snapshotId: raw.pre_snapshot_id ?? raw.snapshot_id ?? 'snap_auto',
        message:
          raw.error_message ??
          `Reconciled ${resolvedKey} as ${reconciliationResolution} → ${nextState}`,
      };
    },
    () => {
      const nextState =
        payload.resolution === 'confirmed_applied' ? 'succeeded' : 'rolled_back';
      return {
        idempotencyKey,
        state: nextState,
        reconciledBy: 'demo-admin',
        reconciledAt: new Date().toISOString(),
        reconciliationResolution: payload.resolution,
        reconciliationNote: payload.note,
        simulated: true,
        incidentMitigated: false,
        invariantsVerified: nextState === 'succeeded',
        rollbackReady: nextState === 'rolled_back',
        message: `Simulated Demo · Reconciled ${idempotencyKey} → ${nextState}`,
      };
    },
    mergedOptions,
  );
}

const DEFAULT_TNR_STATUS: TNRStatusResponse = {
  version: '1.11.0',
  tnr_executor_mode: 'simulated_local',
  tnrExecutorMode: 'simulated_local',
  control_plane_configured: false,
  prometheus_configured: false,
};

interface RawTNRStatusResponse {
  version?: string;
  tnr_executor_mode?: string;
  tnrExecutorMode?: string;
  control_plane_configured?: boolean;
  controlPlaneConfigured?: boolean;
  prometheus_configured?: boolean;
  prometheusConfigured?: boolean;
}

export function fetchTNRStatus(
  options: ApiRequestOptions = {},
): Promise<ApiResult<TNRStatusResponse>> {
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/remediation/tnr/status`;
  return requestWithFallback(
    async () => {
      const raw = await fetchJsonWithTimeout<RawTNRStatusResponse>(
        url,
        { method: 'GET' },
        options,
      );
      const mode =
        raw?.tnr_executor_mode ?? raw?.tnrExecutorMode ?? DEFAULT_TNR_STATUS.tnr_executor_mode;
      return {
        version: typeof raw?.version === 'string' ? raw.version : DEFAULT_TNR_STATUS.version,
        tnr_executor_mode: mode,
        tnrExecutorMode: mode,
        control_plane_configured: Boolean(
          raw?.control_plane_configured ?? raw?.controlPlaneConfigured,
        ),
        prometheus_configured: Boolean(raw?.prometheus_configured ?? raw?.prometheusConfigured),
      };
    },
    () => ({ ...DEFAULT_TNR_STATUS }),
    options,
  );
}

export function fetchCapabilities(
  fallback: CapabilityManifestDto[],
  options: ApiRequestOptions = {},
): Promise<ApiResult<CapabilityManifestDto[]>> {
  const url = `${getControlPlaneBaseUrl(options.controlPlaneUrl)}/api/v1/capabilities`;
  return requestWithFallback(
    async () => {
      const payload = await fetchJsonWithTimeout<{ capabilities?: CapabilityManifestDto[] }>(
        url,
        { method: 'GET' },
        options,
      );
      if (!Array.isArray(payload.capabilities)) {
        throw new Error('Malformed capabilities response from Control Plane');
      }
      // Never backfill an empty live array with static mock data.
      return payload.capabilities;
    },
    () => fallback,
    options,
  );
}

function normalizeClusterStatus(raw?: string): FederatedClusterDto['status'] {
  const lower = (raw ?? '').trim().toLowerCase();
  if (!lower) return 'unknown';
  if (lower === 'healthy' || lower === 'active' || lower === 'online' || lower === 'ok') {
    return 'healthy';
  }
  if (lower === 'degraded' || lower === 'warning') return 'degraded';
  if (lower === 'offline' || lower === 'critical' || lower === 'down') return 'offline';
  return 'unknown';
}

function parseOptionalFiniteNumber(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function mapFederatedCluster(raw: RawFederatedClusterDto, idx: number): FederatedClusterDto {
  const id = raw.id ?? raw.cluster_id ?? raw.name ?? `cluster-${idx + 1}`;
  const nodeCount = Number(raw.nodeCount ?? raw.node_count ?? 0);
  const linksHealthy = parseOptionalFiniteNumber(
    raw.crossClusterLinksHealthy ?? raw.cross_cluster_links_healthy,
  );
  const linksTotalRaw = parseOptionalFiniteNumber(
    raw.crossClusterLinksTotal ?? raw.cross_cluster_links_total,
  );
  const linksTotal = linksTotalRaw ?? linksHealthy;
  const avgRttMs = parseOptionalFiniteNumber(raw.avgRttMs ?? raw.avg_rtt_ms);
  return {
    id,
    region: raw.region ?? 'unknown',
    status: normalizeClusterStatus(raw.status),
    nodeCount: Number.isFinite(nodeCount) ? nodeCount : 0,
    crossClusterLinksHealthy: linksHealthy,
    crossClusterLinksTotal: linksTotal,
    avgRttMs,
    ...(raw.transport ? { transport: raw.transport } : {}),
  };
}

export function fetchFederatedClusters(
  fallback: FederatedClusterDto[] = [],
  options: ApiRequestOptions = {},
): Promise<ApiResult<FederatedClusterDto[]>> {
  const url = `${getControlPlaneBaseUrl(options.controlPlaneUrl)}/api/v1/topology/clusters`;
  return requestWithFallback(
    async () => {
      const payload = await fetchJsonWithTimeout<{ clusters?: RawFederatedClusterDto[] }>(
        url,
        { method: 'GET' },
        options,
      );
      if (!payload || !Array.isArray(payload.clusters)) {
        throw new Error('Malformed topology clusters response from Control Plane');
      }
      // Never backfill an empty live array with static mock data.
      return payload.clusters.map(mapFederatedCluster);
    },
    () => fallback,
    options,
  );
}

export function fetchK8sDeployments(
  fallback: K8sDeploymentDto[],
  options: ApiRequestOptions = {},
): Promise<ApiResult<K8sDeploymentDto[]>> {
  const url = `${getControlPlaneBaseUrl(options.controlPlaneUrl)}/api/v1/k8s/deployments`;
  return requestWithFallback(
    async () => {
      const payload = await fetchJsonWithTimeout<{ deployments?: K8sDeploymentDto[] }>(
        url,
        { method: 'GET' },
        options,
      );
      if (!payload || !Array.isArray(payload.deployments)) {
        throw new Error('Malformed k8s deployments response from Control Plane');
      }
      // Never backfill an empty live array with static mock data.
      return payload.deployments;
    },
    () => fallback,
    options,
  );
}

export function fetchDatabases(
  fallback: DatabaseInstanceDto[],
  options: ApiRequestOptions = {},
): Promise<ApiResult<DatabaseInstanceDto[]>> {
  const url = `${getControlPlaneBaseUrl(options.controlPlaneUrl)}/api/v1/databases`;
  return requestWithFallback(
    async () => {
      const payload = await fetchJsonWithTimeout<{
        instances?: DatabaseInstanceDto[];
        databases?: DatabaseInstanceDto[];
      }>(url, { method: 'GET' }, options);
      if (payload && Array.isArray(payload.databases)) {
        return payload.databases;
      }
      if (payload && Array.isArray(payload.instances)) {
        return payload.instances;
      }
      throw new Error('Malformed databases response from Control Plane');
    },
    () => fallback,
    options,
  );
}

export function fetchNginxUpstreams(
  fallback: NginxUpstreamDto[],
  options: ApiRequestOptions = {},
): Promise<ApiResult<NginxUpstreamDto[]>> {
  const url = `${getControlPlaneBaseUrl(options.controlPlaneUrl)}/api/v1/nginx/upstreams`;
  return requestWithFallback(
    async () => {
      const payload = await fetchJsonWithTimeout<{ upstreams?: NginxUpstreamDto[] }>(
        url,
        { method: 'GET' },
        options,
      );
      if (!payload || !Array.isArray(payload.upstreams)) {
        throw new Error('Malformed nginx upstreams response from Control Plane');
      }
      // Never backfill an empty live array with static mock data.
      return payload.upstreams;
    },
    () => fallback,
    options,
  );
}

function mapSleepReport(raw: BackendSleepReportDto): SleepConsolidationResponse {
  const episodesProcessed = Number(raw.episodes_processed ?? 0);
  const factsPromoted = Number(raw.facts_promoted ?? 0);
  const skillsPromoted = Number(raw.skills_promoted ?? 0);
  const contradictionsResolved = Number(
    (raw.facts_quarantined ?? 0) + (raw.facts_blocked ?? 0) + (raw.negative_lessons_recorded ?? 0),
  );
  const startedMs = raw.started_at ? Date.parse(raw.started_at) : NaN;
  const completedMs = raw.completed_at ? Date.parse(raw.completed_at) : NaN;
  const durationMs =
    Number.isFinite(startedMs) && Number.isFinite(completedMs)
      ? Math.max(0, Math.round(completedMs - startedMs))
      : 0;

  return {
    status: 'completed',
    runId: raw.run_id ?? 'sleep_live',
    factsScanned: episodesProcessed,
    factsConsolidated: factsPromoted,
    sopsPromoted: skillsPromoted,
    contradictionsResolved,
    durationMs,
    executedAt: raw.completed_at ?? new Date().toISOString(),
    simulated: false,
    message: `Live API · Processed ${episodesProcessed} episodes, promoted ${factsPromoted} facts and ${skillsPromoted} skill candidates.`,
  };
}

export function postSleepConsolidation(
  options: ApiRequestOptions = {},
  requestBody: SleepConsolidationRequest = {},
): Promise<WriteApiResult<SleepConsolidationResponse>> {
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/memory/sleep/run`;
  return postWriteStrict<SleepConsolidationResponse>(
    async () => {
      const raw = await fetchJsonWithTimeout<BackendSleepReportDto>(
        url,
        {
          method: 'POST',
          body: JSON.stringify(requestBody),
        },
        options,
      );
      return mapSleepReport(raw);
    },
    () => ({
      status: 'simulated',
      runId: 'sleep_demo_sim_0442z',
      factsScanned: 148,
      factsConsolidated: 19,
      sopsPromoted: 3,
      contradictionsResolved: 2,
      durationMs: 412,
      executedAt: '2026-12-22T04:42:18Z',
      simulated: true,
      message:
        'Simulated Demo · Previewed 19 consolidated facts, 2 resolved contradictions, 3 SOP drafts (no backend write).',
    }),
    options,
  );
}

export const DEFAULT_REGION_LEASES: RegionLeaseDto[] = [
  {
    workspaceId: '01944000-0000-7000-8000-000000000001',
    region: 'us-east-1',
    leaderInstanceId: 'cp-us-east-01',
    leaseTokenFingerprint: 'fp_us_e1_ep14',
    epoch: 14,
    healthState: 'active',
    failoverCount: 1,
    expiresAt: '2026-12-22T12:05:00Z',
  },
  {
    workspaceId: '01944000-0000-7000-8000-000000000001',
    region: 'eu-west-1',
    leaderInstanceId: 'cp-eu-west-02',
    leaseTokenFingerprint: 'fp_eu_w1_ep11',
    epoch: 11,
    healthState: 'active',
    failoverCount: 0,
    expiresAt: '2026-12-22T12:05:00Z',
  },
  {
    workspaceId: '01944000-0000-7000-8000-000000000001',
    region: 'ap-southeast-1',
    leaderInstanceId: 'cp-ap-sg-03',
    leaseTokenFingerprint: 'fp_ap_sg_ep09',
    epoch: 9,
    healthState: 'degraded',
    failoverCount: 2,
    expiresAt: '2026-12-22T12:04:15Z',
  },
];

const REGION_IMPACTED_SERVICES: Record<string, string[]> = {
  'us-east-1': ['orders-worker', 'nginx-edge-02', 'intermind-memory-db'],
  'eu-west-1': ['payments-gateway', 'checkout-pg-replica-01', 'nginx-internal-01'],
  'ap-southeast-1': ['checkout-api', 'pgbouncer-checkout', 'nginx-edge-01'],
};

function normalizeRegionHealthState(raw?: string): RegionHealthState {
  const lower = (raw ?? 'active').toLowerCase();
  if (lower === 'degraded') return 'degraded';
  if (lower === 'draining') return 'draining';
  if (lower === 'fenced') return 'fenced';
  return 'active';
}

function mapRegionLease(raw: RawRegionLeaseDto, idx: number): RegionLeaseDto {
  const epochVal = Number(raw.epoch ?? 1);
  const failoverVal = Number(raw.failoverCount ?? raw.failover_count ?? 0);
  const rawToken = raw.leaseToken ?? raw.lease_token;
  return {
    workspaceId:
      raw.workspaceId ?? raw.workspace_id ?? '01944000-0000-7000-8000-000000000001',
    region: raw.region ?? `region-${idx + 1}`,
    leaderInstanceId: raw.leaderInstanceId ?? raw.leader_instance_id ?? `cp-leader-${idx + 1}`,
    leaseTokenFingerprint:
      raw.leaseTokenFingerprint ?? raw.lease_token_fingerprint ?? 'redacted',
    ...(rawToken ? { leaseToken: rawToken } : {}),
    epoch: Number.isFinite(epochVal) ? epochVal : 1,
    healthState: normalizeRegionHealthState(raw.healthState ?? raw.health_state),
    failoverCount: Number.isFinite(failoverVal) ? failoverVal : 0,
    expiresAt: raw.expiresAt ?? raw.expires_at ?? '2026-12-22T12:05:00Z',
  };
}

export function fetchRegionLeases(
  signal?: AbortSignal,
  options: ApiRequestOptions = {},
): Promise<ApiResult<RegionLeaseDto[]>> {
  const mergedOptions: ApiRequestOptions = {
    ...options,
    signal: signal ?? options.signal,
  };
  const url = `${getControlPlaneBaseUrl(mergedOptions.controlPlaneUrl)}/api/v1/topology/regions/leases`;
  return requestWithFallback(
    async () => {
      const payload = await fetchJsonWithTimeout<
        RawRegionLeaseDto[] | { leases?: RawRegionLeaseDto[]; regions?: RawRegionLeaseDto[] }
      >(url, { method: 'GET' }, mergedOptions);
      if (Array.isArray(payload)) {
        return payload.map(mapRegionLease);
      }
      if (payload && Array.isArray(payload.leases)) {
        return payload.leases.map(mapRegionLease);
      }
      if (payload && Array.isArray(payload.regions)) {
        return payload.regions.map(mapRegionLease);
      }
      throw new Error('Malformed region leases response from Control Plane');
    },
    () => DEFAULT_REGION_LEASES.map((lease) => ({ ...lease })),
    mergedOptions,
  );
}

function buildOfflineRegionFailoverResponse(
  payload: RegionFailoverRequest,
): RegionFailoverResponse {
  const sourceLease = DEFAULT_REGION_LEASES.find((l) => l.region === payload.sourceRegion);
  const targetLease = DEFAULT_REGION_LEASES.find((l) => l.region === payload.targetRegion);
  const baseEpoch = Math.max(
    payload.expectedEpoch ?? 0,
    sourceLease?.epoch ?? 10,
    targetLease?.epoch ?? 10,
  );
  const nextEpoch = baseEpoch + 1;
  const targetLeader =
    payload.targetInstanceId ??
    targetLease?.leaderInstanceId ??
    `cp-${payload.targetRegion.replace(/[^a-z0-9]/gi, '-')}-01`;
  const impactedServices = REGION_IMPACTED_SERVICES[payload.sourceRegion] ?? [
    `${payload.sourceRegion}-gateway`,
    `${payload.sourceRegion}-workload-mesh`,
  ];

  return {
    sourceRegion: payload.sourceRegion,
    targetRegion: payload.targetRegion,
    dryRun: true,
    previousEpoch: baseEpoch,
    nextEpoch,
    newEpoch: nextEpoch,
    fencedLeaseTokenFingerprint: sourceLease?.leaseTokenFingerprint ?? 'redacted',
    newLeaderInstanceId: targetLeader,
    impactedClusters: [`prod-${payload.sourceRegion}`],
    impactedServices,
    rerouteTargets: impactedServices.map((svc) => ({
      urn: `urn:service:demo:${payload.sourceRegion}/${svc}`,
      entityKind: 'service',
      name: svc,
      clusterId: `prod-${payload.sourceRegion}`,
      sourceRegion: payload.sourceRegion,
      targetRegion: payload.targetRegion,
      action: 'reroute_traffic',
    })),
    dataPlaneSwitched: false,
    controlPlaneLeaseOnly: true,
    estimatedCutoverMs: payload.sourceRegion === 'ap-southeast-1' ? 340 : 210,
    status: 'preview',
    simulated: true,
    message: `Offline Preview · Fencing ${payload.sourceRegion} at epoch #${nextEpoch} → ${payload.targetRegion} (no mutation)`,
  };
}

function mapRerouteTarget(raw: RawRegionRerouteTargetDto): RegionRerouteTargetDto {
  return {
    urn: raw.urn ?? '',
    entityKind: raw.entity_kind ?? raw.entityKind ?? 'service',
    name: raw.name ?? raw.urn ?? 'unknown',
    clusterId: raw.cluster_id ?? raw.clusterId ?? 'default',
    sourceRegion: raw.source_region ?? raw.sourceRegion ?? '',
    targetRegion: raw.target_region ?? raw.targetRegion ?? '',
    action: raw.action ?? 'reroute_traffic',
  };
}

function mapRegionFailoverResponse(
  raw: RawRegionFailoverResponse,
  payload: RegionFailoverRequest,
): RegionFailoverResponse {
  const targetLeaseRaw = raw.target_lease ?? raw.targetLease;
  const sourceLeaseRaw = raw.source_lease ?? raw.sourceLease;
  const targetLease = targetLeaseRaw ? mapRegionLease(targetLeaseRaw, 0) : undefined;
  const sourceLease = sourceLeaseRaw ? mapRegionLease(sourceLeaseRaw, 1) : undefined;

  const prevEpochVal = Number(
    raw.previous_epoch ?? raw.previousEpoch ?? sourceLease?.epoch ?? payload.expectedEpoch ?? 0,
  );
  const newEpochVal = Number(
    raw.new_epoch ??
      raw.newEpoch ??
      raw.next_epoch ??
      raw.nextEpoch ??
      raw.epoch ??
      targetLease?.epoch ??
      prevEpochVal + 1,
  );
  const cutoverVal = Number(raw.estimated_cutover_ms ?? raw.estimatedCutoverMs ?? 0);
  const rerouteTargets = Array.isArray(raw.reroute_targets)
    ? raw.reroute_targets.map(mapRerouteTarget)
    : Array.isArray(raw.rerouteTargets)
      ? raw.rerouteTargets.map(mapRerouteTarget)
      : [];
  const impactedServices = Array.isArray(raw.impacted_services)
    ? raw.impacted_services
    : Array.isArray(raw.impactedServices)
      ? raw.impactedServices
      : rerouteTargets.map((item) => item.name || item.urn);
  const impactedClusters = Array.isArray(raw.impacted_clusters)
    ? raw.impacted_clusters
    : Array.isArray(raw.impactedClusters)
      ? raw.impactedClusters
      : [];
  const dryRun =
    typeof raw.dry_run === 'boolean'
      ? raw.dry_run
      : typeof raw.dryRun === 'boolean'
        ? raw.dryRun
        : payload.dryRun;
  const dataPlaneSwitched = Boolean(raw.data_plane_switched ?? raw.dataPlaneSwitched ?? false);
  const controlPlaneLeaseOnly =
    typeof raw.control_plane_lease_only === 'boolean'
      ? raw.control_plane_lease_only
      : typeof raw.controlPlaneLeaseOnly === 'boolean'
        ? raw.controlPlaneLeaseOnly
        : !dataPlaneSwitched;
  const newLeaderInstanceId =
    targetLease?.leaderInstanceId ??
    raw.new_leader_instance_id ??
    raw.newLeaderInstanceId ??
    raw.leader_instance_id ??
    raw.leaderInstanceId ??
    payload.targetInstanceId ??
    `cp-${payload.targetRegion}`;
  const fencedFingerprint =
    sourceLease?.leaseTokenFingerprint ??
    raw.fenced_lease_token_fingerprint ??
    raw.fencedLeaseTokenFingerprint ??
    raw.fenced_lease_token ??
    raw.fencedLeaseToken ??
    'redacted';

  return {
    sourceRegion: raw.source_region ?? raw.sourceRegion ?? payload.sourceRegion,
    targetRegion: raw.target_region ?? raw.targetRegion ?? payload.targetRegion,
    dryRun,
    previousEpoch: Number.isFinite(prevEpochVal) ? prevEpochVal : 0,
    nextEpoch: Number.isFinite(newEpochVal) ? newEpochVal : 1,
    newEpoch: Number.isFinite(newEpochVal) ? newEpochVal : 1,
    fencedLeaseTokenFingerprint: fencedFingerprint,
    ...(raw.fenced_lease_token ?? raw.fencedLeaseToken
      ? { fencedLeaseToken: raw.fenced_lease_token ?? raw.fencedLeaseToken }
      : {}),
    newLeaderInstanceId,
    ...(targetLease ? { targetLease } : {}),
    ...(sourceLease ? { sourceLease } : {}),
    impactedClusters,
    impactedServices,
    rerouteTargets,
    dataPlaneSwitched,
    controlPlaneLeaseOnly,
    estimatedCutoverMs: Number.isFinite(cutoverVal) ? cutoverVal : 0,
    status: dryRun ? 'preview' : 'completed',
    simulated: false,
    message:
      raw.message ??
      (dryRun
        ? `Live Dry-Run · Next epoch #${newEpochVal} (${payload.sourceRegion} → ${payload.targetRegion})`
        : `Live Failover · Committed epoch #${newEpochVal} (${payload.sourceRegion} → ${payload.targetRegion})`),
  };
}

export async function triggerRegionFailover(
  payload: RegionFailoverRequest,
  signal?: AbortSignal,
  options: ApiRequestOptions = {},
): Promise<WriteApiResult<RegionFailoverResponse>> {
  const mergedOptions: ApiRequestOptions = {
    ...options,
    signal: signal ?? options.signal,
  };
  const demoActive = isForceDemoMode(mergedOptions.demoMode);

  // Explicit offline preview is allowed ONLY when dryRun is true AND demo mode is active.
  if (demoActive) {
    if (payload.dryRun) {
      return {
        ok: true,
        data: buildOfflineRegionFailoverResponse(payload),
        source: 'demo',
        simulated: true,
      };
    }
    return {
      ok: false,
      data: null,
      source: 'demo',
      simulated: false,
      status: 403,
      error: 'Live region failover is disabled in Demo Mode; authenticate against Control Plane.',
    };
  }

  const url = `${getControlPlaneBaseUrl(mergedOptions.controlPlaneUrl)}/api/v1/topology/regions/failover`;
  const canonicalBody: Record<string, unknown> = {
    source_region: payload.sourceRegion,
    target_region: payload.targetRegion,
    dry_run: payload.dryRun,
  };
  if (payload.targetInstanceId) canonicalBody.target_instance_id = payload.targetInstanceId;
  if (payload.reason) canonicalBody.reason = payload.reason;
  if (payload.leaseToken) canonicalBody.lease_token = payload.leaseToken;
  if (typeof payload.expectedEpoch === 'number') {
    canonicalBody.expected_epoch = payload.expectedEpoch;
  }
  if (payload.idempotencyKey) canonicalBody.idempotency_key = payload.idempotencyKey;
  if (typeof payload.forceFence === 'boolean') canonicalBody.force_fence = payload.forceFence;

  try {
    const raw = await fetchJsonWithTimeout<RawRegionFailoverResponse>(
      url,
      {
        method: 'POST',
        body: JSON.stringify(canonicalBody),
      },
      mergedOptions,
    );
    return {
      ok: true,
      data: mapRegionFailoverResponse(raw, payload),
      source: 'live',
      simulated: false,
      status: 200,
    };
  } catch (err) {
    // NEVER silently fall back to fake demo success on HTTP 4xx/5xx or failed live write!
    const status = err instanceof HttpRequestError ? err.status : undefined;
    return {
      ok: false,
      data: null,
      source: 'live',
      simulated: false,
      ...(status !== undefined ? { status } : {}),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export const DEFAULT_CHAOS_BENCHMARK: ChaosBenchmarkDto = {
  benchmarkVersion: 'v1.4.0-chaos-lab',
  scenarioCount: 5,
  avgPaveScore: 0.926,
  tnrRecoveryRate: 1,
  tnrAutoRollbackRate: 1,
  zeroFalseWriteRate: 1,
  p95LatencyMs: 1840,
  signatureHmacSha256:
    'hmac-sha256:9f4c2e1b8a7d063e5c41f29a8d3e7b10c6a4f8d2e1b9a0c7d3f5e2a1b4c8d9e0',
  scenarios: [
    {
      scenarioId: 'chaos-01-checkout-502-pool-exhaustion',
      title: 'Checkout 502 Spike — Rollout Pool Cut & Unindexed Query Saturation',
      paveScore: 0.94,
      tnrRecoveryPassed: true,
      tnrAutoRollbackPassed: true,
      latencyMs: 1420,
    },
    {
      scenarioId: 'chaos-02-slow-sql-lock-contention',
      title: 'Checkout Latency Spike — Long-Running Migration Lock Contention',
      paveScore: 0.91,
      tnrRecoveryPassed: true,
      tnrAutoRollbackPassed: true,
      latencyMs: 1680,
    },
    {
      scenarioId: 'chaos-03-k8s-oom-crashloop',
      title: 'Kubernetes OOMKilled CrashLoopBackOff — Pricing Worker Memory Leak',
      paveScore: 0.93,
      tnrRecoveryPassed: true,
      tnrAutoRollbackPassed: true,
      latencyMs: 1310,
    },
    {
      scenarioId: 'chaos-04-tls-cert-expiry',
      title: 'Edge 503 Handshake Failures — SPIFFE/TLS Leaf Certificate Near Expiry',
      paveScore: 0.96,
      tnrRecoveryPassed: true,
      tnrAutoRollbackPassed: true,
      latencyMs: 1150,
    },
    {
      scenarioId: 'chaos-05-gateway-packet-loss',
      title: 'Synthetic Tunnel Packet Loss — QUIC Stream Isolation vs TCP HoL Failover',
      paveScore: 0.89,
      tnrRecoveryPassed: true,
      tnrAutoRollbackPassed: true,
      latencyMs: 1840,
    },
  ],
};

function mapChaosScenario(raw: RawChaosScenarioResultDto, idx: number): ChaosScenarioResultDto {
  const paveVal = Number(raw.paveScore ?? raw.pave_score ?? 0);
  const latencyVal = Number(raw.latencyMs ?? raw.latency_ms ?? 0);
  return {
    scenarioId: raw.scenarioId ?? raw.scenario_id ?? `chaos-0${idx + 1}`,
    title: raw.title ?? `Chaos Scenario ${idx + 1}`,
    paveScore: Number.isFinite(paveVal) ? paveVal : 0,
    tnrRecoveryPassed: Boolean(raw.tnrRecoveryPassed ?? raw.tnr_recovery_passed),
    tnrAutoRollbackPassed: Boolean(raw.tnrAutoRollbackPassed ?? raw.tnr_auto_rollback_passed),
    latencyMs: Number.isFinite(latencyVal) ? latencyVal : 0,
  };
}

function mapChaosBenchmark(raw: RawChaosBenchmarkDto): ChaosBenchmarkDto {
  const inner = raw.benchmark && typeof raw.benchmark === 'object' ? raw.benchmark : raw;
  if (!Array.isArray(inner.scenarios)) {
    throw new Error('Malformed chaos benchmark response from Harness API');
  }
  const scenarios = inner.scenarios.map(mapChaosScenario);
  const avgPave = Number(inner.avgPaveScore ?? inner.avg_pave_score ?? 0);
  const tnrRecovery = Number(inner.tnrRecoveryRate ?? inner.tnr_recovery_rate ?? 0);
  const tnrRollback = Number(inner.tnrAutoRollbackRate ?? inner.tnr_auto_rollback_rate ?? 0);
  const zeroFalse = Number(inner.zeroFalseWriteRate ?? inner.zero_false_write_rate ?? 0);
  const p95 = Number(inner.p95LatencyMs ?? inner.p95_latency_ms ?? 0);
  const count = Number(inner.scenarioCount ?? inner.scenario_count ?? scenarios.length);

  return {
    benchmarkVersion: inner.benchmarkVersion ?? inner.benchmark_version ?? 'v1.4.0',
    scenarioCount: Number.isFinite(count) ? count : scenarios.length,
    avgPaveScore: Number.isFinite(avgPave) ? avgPave : 0,
    tnrRecoveryRate: Number.isFinite(tnrRecovery) ? tnrRecovery : 0,
    tnrAutoRollbackRate: Number.isFinite(tnrRollback) ? tnrRollback : 0,
    zeroFalseWriteRate: Number.isFinite(zeroFalse) ? zeroFalse : 0,
    p95LatencyMs: Number.isFinite(p95) ? p95 : 0,
    signatureHmacSha256: inner.signatureHmacSha256 ?? inner.signature_hmac_sha256 ?? '',
    scenarios,
  };
}

export function fetchChaosBenchmark(
  signal?: AbortSignal,
  options: ApiRequestOptions = {},
): Promise<ApiResult<ChaosBenchmarkDto>> {
  const mergedOptions: ApiRequestOptions = {
    ...options,
    signal: signal ?? options.signal,
  };
  const url = `${getHarnessBaseUrl(mergedOptions.harnessUrl)}/api/v1/evals/chaos-benchmark`;
  return requestWithFallback(
    async () => {
      const raw = await fetchJsonWithTimeout<RawChaosBenchmarkDto>(
        url,
        { method: 'GET' },
        mergedOptions,
      );
      return mapChaosBenchmark(raw);
    },
    () => ({
      ...DEFAULT_CHAOS_BENCHMARK,
      scenarios: DEFAULT_CHAOS_BENCHMARK.scenarios.map((item) => ({ ...item })),
    }),
    mergedOptions,
  );
}

export const DEFAULT_GUARD_STATUS: GuardStatusDto = {
  mode: 'local_policy',
  endpoint: 'local://in-process-ast-policy',
  healthy: true,
  requestsTotal: 1284,
  blockedTotal: 37,
  errorsTotal: 0,
};

function mapGuardStatus(raw: RawGuardStatusDto): GuardStatusDto {
  if (!raw || typeof raw.mode !== 'string') {
    throw new Error('Malformed guard status response from Harness API');
  }
  const reqVal = Number(raw.requestsTotal ?? raw.requests_total ?? 0);
  const blockedVal = Number(raw.blockedTotal ?? raw.blocked_total ?? 0);
  const errVal = Number(raw.errorsTotal ?? raw.errors_total ?? 0);
  return {
    mode: raw.mode,
    endpoint: typeof raw.endpoint === 'string' ? raw.endpoint : 'local://in-process-ast-policy',
    healthy: Boolean(raw.healthy),
    requestsTotal: Number.isFinite(reqVal) ? reqVal : 0,
    blockedTotal: Number.isFinite(blockedVal) ? blockedVal : 0,
    errorsTotal: Number.isFinite(errVal) ? errVal : 0,
  };
}

export function fetchGuardStatus(
  signal?: AbortSignal,
  options: ApiRequestOptions = {},
): Promise<ApiResult<GuardStatusDto>> {
  const mergedOptions: ApiRequestOptions = {
    ...options,
    signal: signal ?? options.signal,
  };
  const url = `${getHarnessBaseUrl(mergedOptions.harnessUrl)}/api/v1/guard/status`;
  return requestWithFallback(
    async () => {
      const raw = await fetchJsonWithTimeout<RawGuardStatusDto>(
        url,
        { method: 'GET' },
        mergedOptions,
      );
      return mapGuardStatus(raw);
    },
    () => ({ ...DEFAULT_GUARD_STATUS }),
    mergedOptions,
  );
}
