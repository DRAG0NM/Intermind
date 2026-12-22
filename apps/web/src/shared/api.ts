import type { IncidentSummary } from './types';

export type ApiSource = 'live' | 'demo';

export interface ApiResult<T> {
  data: T;
  source: ApiSource;
  error?: string;
}

export interface ApiRequestOptions {
  harnessUrl?: string;
  controlPlaneUrl?: string;
  demoMode?: boolean;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
  signal?: AbortSignal;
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
  status: 'approved' | 'dry_run' | 'rejected';
  mode: TnrActionMode;
  invariantsVerified: boolean;
  rollbackReady: boolean;
  snapshotId: string;
  simulatedErrorRate?: string;
  invariants: TnrInvariantCheck[];
  message: string;
}

export interface CapabilityManifestDto {
  capability: string;
  description?: string;
  version?: string;
  risk_level: string;
  requires_hitl: boolean;
  tnr?: {
    observation_window_sec?: number;
    rollback_action?: string;
  };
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
  VITE_CONTROL_PLANE_URL?: string;
  VITE_DEMO_MODE?: string;
}

function readEnv(): EnvLike {
  const meta = import.meta as unknown as { env?: EnvLike };
  return meta?.env ?? {};
}

export function getHarnessBaseUrl(override?: string): string {
  const env = readEnv();
  return (override || env.VITE_HARNESS_URL || 'http://localhost:8000').replace(/\/+$/, '');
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
    return { data: fallback(), source: 'demo' };
  }
  try {
    const data = await runLive();
    return { data, source: 'live' };
  } catch (err) {
    return {
      data: fallback(),
      source: 'demo',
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
      if (!Array.isArray(payload.incidents) || payload.incidents.length === 0) {
        return fallback;
      }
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

export function postMemoryRollback(
  payload: MemoryRollbackRequest,
  fallbackFactIds: string[] = ['fact-7102', 'fact-7103', 'fact-7109'],
  options: ApiRequestOptions = {},
): Promise<ApiResult<MemoryRollbackResponse>> {
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/memory/rollback`;
  return requestWithFallback(
    () =>
      fetchJsonWithTimeout<MemoryRollbackResponse>(
        url,
        {
          method: 'POST',
          body: JSON.stringify(payload),
        },
        options,
      ),
    () => ({
      workspaceId: payload.workspaceId ?? '01944000-0000-7000-8000-000000000001',
      sinceRecordedAt: payload.sinceRecordedAt,
      provenanceHashes: payload.provenanceHashes,
      dryRun: payload.dryRun,
      affectedCount: fallbackFactIds.length,
      affectedFactIds: fallbackFactIds,
    }),
    options,
  );
}

export function fetchHarnessCard(
  fallback: HarnessCardDto,
  options: ApiRequestOptions = {},
): Promise<ApiResult<HarnessCardDto>> {
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/evals/harness-card`;
  return requestWithFallback(
    () => fetchJsonWithTimeout<HarnessCardDto>(url, { method: 'GET' }, options),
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
      invariantsVerified: true,
      rollbackReady: true,
      snapshotId,
      invariants: [],
      message: 'Rejected · Strict read-only guard preserved',
    };
  }
  if (payload.mode === 'dry_run') {
    return {
      status: 'dry_run',
      mode: 'dry_run',
      invariantsVerified: true,
      rollbackReady: true,
      snapshotId,
      simulatedErrorRate: '0.2%',
      invariants: [
        { name: 'http_5xx_rate', target: '< 1.0%', actual: '0.2%', passed: true },
        { name: 'pg_active_conns_ratio', target: '< 80%', actual: '39%', passed: true },
        { name: 'rollback_snapshot', target: 'verified', actual: snapshotId, passed: true },
      ],
      message: 'Dry-run passed · Projected 5xx 0.2% · Rollback-ready',
    };
  }
  return {
    status: 'approved',
    mode: 'approve',
    invariantsVerified: true,
    rollbackReady: true,
    snapshotId,
    simulatedErrorRate: '0.2%',
    invariants: [
      { name: 'http_5xx_rate', target: '< 1.0%', actual: '0.3%', passed: true },
      { name: 'pg_active_conns_ratio', target: '< 80%', actual: '41%', passed: true },
      { name: 'rollback_snapshot', target: 'pinned', actual: snapshotId, passed: true },
    ],
    message: 'Approved · TNR invariants verified · Rollback-ready',
  };
}

export function postInvestigationTnr(
  investigationId: string,
  payload: TnrActionRequest,
  options: ApiRequestOptions = {},
): Promise<ApiResult<TnrActionResponse>> {
  const url = `${getHarnessBaseUrl(options.harnessUrl)}/api/v1/investigations/${encodeURIComponent(
    investigationId,
  )}/tnr`;
  return requestWithFallback(
    () =>
      fetchJsonWithTimeout<TnrActionResponse>(
        url,
        {
          method: 'POST',
          body: JSON.stringify(payload),
        },
        options,
      ),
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
      if (!Array.isArray(payload.capabilities) || payload.capabilities.length === 0) {
        return fallback;
      }
      return payload.capabilities;
    },
    () => fallback,
    options,
  );
}
