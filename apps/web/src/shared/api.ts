import type { IncidentSummary } from './types';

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
      error?: undefined;
    }
  | {
      ok: false;
      data: null;
      source: ApiSource;
      simulated: false;
      error: string;
    };

export interface ApiRequestOptions {
  harnessUrl?: string;
  controlPlaneUrl?: string;
  demoMode?: boolean;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
  signal?: AbortSignal;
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
  status: 'healthy' | 'degraded' | 'offline';
  nodeCount: number;
  crossClusterLinksHealthy: number;
  crossClusterLinksTotal: number;
  avgRttMs: number;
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

export interface HarnessCardDto {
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
}

export type TnrActionMode = 'approve' | 'dry_run' | 'reject';

export interface TnrActionRequest {
  action: string;
  target: string;
  mode: TnrActionMode;
  txnId?: string;
  idempotencyKey?: string;
  snapshotId?: string;
  observationWindowSec?: number;
}

export interface TnrInvariantCheck {
  name: string;
  target: string;
  actual: string;
  passed: boolean;
}

export interface TnrActionResponse {
  status: 'approved' | 'dry_run' | 'rejected' | 'simulated' | 'failed';
  mode: TnrActionMode;
  invariantsVerified: boolean;
  rollbackReady: boolean;
  snapshotId: string;
  simulated: boolean;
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
  state?: string;
  dry_run?: boolean;
  pre_snapshot_id?: string | null;
  snapshot_id?: string | null;
  invariant_results?: BackendTnrInvariantDto[];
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

interface EnvLike {
  VITE_HARNESS_URL?: string;
  VITE_HARNESS_API_URL?: string;
  VITE_CONTROL_PLANE_URL?: string;
  VITE_DEMO_MODE?: string;
}

function readEnv(): EnvLike {
  const meta = import.meta as unknown as { env?: EnvLike };
  return meta?.env ?? {};
}

export function isHarnessUrlConfigured(): boolean {
  const env = readEnv();
  return Boolean(env.VITE_HARNESS_URL || env.VITE_HARNESS_API_URL);
}

export function getHarnessBaseUrl(override?: string): string {
  const env = readEnv();
  return (override || env.VITE_HARNESS_URL || env.VITE_HARNESS_API_URL || 'http://localhost:8000').replace(
    /\/+$/,
    '',
  );
}

export function getControlPlaneBaseUrl(override?: string): string {
  const env = readEnv();
  return (override || env.VITE_CONTROL_PLANE_URL || 'http://localhost:8080').replace(/\/+$/, '');
}

export function isForceDemoMode(override?: boolean): boolean {
  if (typeof override === 'boolean') return override;
  const env = readEnv();
  return env.VITE_DEMO_MODE === 'true';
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
    const response = await fetchImpl(url, {
      method: 'GET',
      headers: { Accept: 'text/plain' },
      signal: controller.signal,
    });
    return response.ok ? 'online' : 'offline';
  } catch {
    return 'offline';
  } finally {
    clearTimeout(timer);
    if (options.signal) {
      options.signal.removeEventListener('abort', onExternalAbort);
    }
  }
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
    const response = await fetchImpl(url, {
      ...init,
      headers: {
        Accept: 'application/json',
        ...(init.body ? { 'Content-Type': 'application/json' } : {}),
        ...(init.headers ?? {}),
      },
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status} from ${url}`);
    }
    return (await response.json()) as T;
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
    return {
      ok: true,
      data,
      source: 'live',
      simulated: false,
    };
  } catch (err) {
    return {
      ok: false,
      data: null,
      source: 'demo',
      simulated: false,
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

function mapHarnessCard(payload: BackendHarnessCardEnvelope): HarnessCardDto {
  if (payload.harnessCard && typeof payload.harnessCard === 'object') {
    const inner = payload.harnessCard;
    if (typeof inner.model_id !== 'string' || typeof inner.pave_causal_score !== 'number') {
      throw new Error('Malformed harnessCard payload from Harness API');
    }
    const latencyMs = typeof inner.p95_latency_ms === 'number' ? inner.p95_latency_ms : 0;
    const tokenSavings =
      typeof inner.avg_token_savings_pct === 'number' ? inner.avg_token_savings_pct : 0;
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
    };
  }

  if (typeof payload.modelId === 'string' && typeof payload.paveCausalScore === 'number') {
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
  const invariants: TnrInvariantCheck[] = Array.isArray(raw.invariant_results)
    ? raw.invariant_results.map((item) => ({
        name: item.metric ?? 'unknown_metric',
        target: `${item.op ?? ''} ${item.threshold ?? ''}`.trim(),
        actual: item.observed === null || item.observed === undefined ? 'n/a' : String(item.observed),
        passed: Boolean(item.passed),
      }))
    : [];

  const invariantsVerified =
    invariants.length > 0 && invariants.every((item) => item.passed);
  const snapshotId = raw.pre_snapshot_id ?? raw.snapshot_id ?? payload.snapshotId ?? 'snap_auto';
  const state = raw.state ?? '';

  if (state === 'succeeded') {
    return {
      status: 'approved',
      mode: payload.mode,
      invariantsVerified,
      rollbackReady: Boolean(raw.pre_snapshot_id ?? raw.snapshot_id),
      snapshotId,
      simulated: false,
      invariants,
      message: `Live API · TNR ${raw.txn_id ?? ''} succeeded`,
    };
  }
  if (state === 'dry_run_ok') {
    return {
      status: 'dry_run',
      mode: 'dry_run',
      invariantsVerified,
      rollbackReady: Boolean(raw.pre_snapshot_id ?? raw.snapshot_id ?? payload.snapshotId),
      snapshotId,
      simulated: false,
      invariants,
      message: `Live API · Dry-run verified (${raw.txn_id ?? 'dry-run'})`,
    };
  }
  return {
    status: 'failed',
    mode: payload.mode,
    invariantsVerified: false,
    rollbackReady: state === 'rolled_back',
    snapshotId,
    simulated: false,
    invariants,
    message: raw.error_message ?? `Live API · TNR finished in state "${state || 'unknown'}"`,
  };
}

export function postInvestigationTnr(
  investigationId: string,
  payload: TnrActionRequest,
  options: ApiRequestOptions = {},
): Promise<WriteApiResult<TnrActionResponse>> {
  if (payload.mode === 'reject') {
    const simulated = isForceDemoMode(options.demoMode);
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
        invariants: [],
        message: 'Rejected locally · No TNR mutation sent to backend',
      },
    });
  }

  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/investigations/${encodeURIComponent(
    investigationId,
  )}/tnr`;
  const fastapiBody = {
    dryRun: payload.mode === 'dry_run',
    capability: payload.action,
    targetVersion: payload.target,
    ...(payload.idempotencyKey ? { idempotencyKey: payload.idempotencyKey } : {}),
  };

  return postWriteStrict<TnrActionResponse>(
    async () => {
      const raw = await fetchJsonWithTimeout<BackendTnrResultDto>(
        url,
        {
          method: 'POST',
          body: JSON.stringify(fastapiBody),
        },
        options,
      );
      return mapBackendTnrResult(raw, payload);
    },
    () => buildOfflineTnrResponse(payload),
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
  const lower = (raw ?? 'healthy').toLowerCase();
  if (lower === 'degraded' || lower === 'warning') return 'degraded';
  if (lower === 'offline' || lower === 'critical' || lower === 'down') return 'offline';
  return 'healthy';
}

function mapFederatedCluster(raw: RawFederatedClusterDto, idx: number): FederatedClusterDto {
  const id = raw.id ?? raw.cluster_id ?? raw.name ?? `cluster-${idx + 1}`;
  const nodeCount = Number(raw.nodeCount ?? raw.node_count ?? 0);
  const linksHealthy = Number(raw.crossClusterLinksHealthy ?? raw.cross_cluster_links_healthy ?? 0);
  const linksTotal = Number(raw.crossClusterLinksTotal ?? raw.cross_cluster_links_total ?? linksHealthy);
  const avgRttMs = Number(raw.avgRttMs ?? raw.avg_rtt_ms ?? 0);
  return {
    id,
    region: raw.region ?? 'unknown',
    status: normalizeClusterStatus(raw.status),
    nodeCount: Number.isFinite(nodeCount) ? nodeCount : 0,
    crossClusterLinksHealthy: Number.isFinite(linksHealthy) ? linksHealthy : 0,
    crossClusterLinksTotal: Number.isFinite(linksTotal) ? linksTotal : 0,
    avgRttMs: Number.isFinite(avgRttMs) ? avgRttMs : 0,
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
