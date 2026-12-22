import { useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
  Database,
  Gauge,
  KeyRound,
  Lock,
  MoonStar,
  Server,
  Shield,
  ShieldCheck,
  Unlock,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Button, Card } from '@/design-system';
import {
  fetchHarnessHealth,
  fetchMetricsStatus,
  postSleepConsolidation,
  type ApiSource,
  type HarnessHealthDto,
  type SleepConsolidationResponse,
} from '@/shared';

interface CircuitLevel {
  id: number;
  labelKey: string;
  threshold: string;
  tone: 'healthy' | 'accent' | 'warning' | 'critical';
  active: boolean;
}

interface RetrieverMetric {
  id: string;
  name: string;
  recall5: string;
  mrr: string;
  multiHopF1: string;
  latencyMs: string;
  winner?: boolean;
}

const DAILY_SPEND_USD = 18.4;
const DAILY_CAP_USD = 50.0;
const SPEND_PCT = Math.round((DAILY_SPEND_USD / DAILY_CAP_USD) * 1000) / 10;

const CIRCUIT_LEVELS: ReadonlyArray<CircuitLevel> = [
  { id: 1, labelKey: 'audit.levelNormal', threshold: '$0–$25', tone: 'healthy', active: true },
  { id: 2, labelKey: 'audit.levelThrottle', threshold: '$25–$40', tone: 'accent', active: false },
  { id: 3, labelKey: 'audit.levelDegraded', threshold: '$40–$50', tone: 'warning', active: false },
  { id: 4, labelKey: 'audit.levelHardTrip', threshold: '$50+', tone: 'critical', active: false },
];

const BISCUIT_CAVEATS: ReadonlyArray<string> = [
  'workspace("ws_prod_01")',
  'read_only(true)',
  'max_limit(500)',
  'capability("pg.stat_activity")',
  'ttl("15m")',
];

const RETRIEVER_ROWS: ReadonlyArray<RetrieverMetric> = [
  {
    id: 'baseline',
    name: 'Baseline (BM25 + Dense)',
    recall5: '71.4%',
    mrr: '0.62',
    multiHopF1: '0.58',
    latencyMs: '18 ms',
  },
  {
    id: 'hipporag',
    name: 'HippoRAG PPR',
    recall5: '86.9%',
    mrr: '0.79',
    multiHopF1: '0.81',
    latencyMs: '44 ms',
    winner: true,
  },
  {
    id: 'amem',
    name: 'A-MEM (Agentic Memory)',
    recall5: '83.2%',
    mrr: '0.75',
    multiHopF1: '0.77',
    latencyMs: '61 ms',
  },
];

export interface AuditViewProps {
  dataMode?: ApiSource;
}

export function AuditView({ dataMode = 'demo' }: AuditViewProps = {}) {
  const { t } = useTranslation();
  const [legalHoldLocked, setLegalHoldLocked] = useState(false);
  const [sleepLoading, setSleepLoading] = useState(false);
  const [sleepResult, setSleepResult] = useState<SleepConsolidationResponse | null>(null);
  const [sleepSource, setSleepSource] = useState<ApiSource>('demo');
  const [sleepError, setSleepError] = useState<string | null>(null);
  const [health, setHealth] = useState<HarnessHealthDto>({
    status: 'offline',
    service: 'intermind-harness',
    version: 'unknown',
    offlineVcrDemo: true,
    storageBackend: 'unavailable',
    natsWorkerActive: false,
    llmProviderMode: 'offline_demo',
  });
  const [healthSource, setHealthSource] = useState<ApiSource>('demo');
  const [metricsStatus, setMetricsStatus] = useState<'online' | 'offline'>('offline');

  useEffect(() => {
    const controller = new AbortController();
    void Promise.all([
      fetchHarnessHealth({ signal: controller.signal }),
      fetchMetricsStatus({ signal: controller.signal }),
    ]).then(([healthRes, metricsRes]) => {
      if (controller.signal.aborted) return;
      setHealth(healthRes.data);
      setHealthSource(healthRes.source);
      setMetricsStatus(metricsRes);
    });
    return () => controller.abort();
  }, []);

  const handleRunSleep = async () => {
    setSleepLoading(true);
    setSleepError(null);
    try {
      const result = await postSleepConsolidation({ demoMode: dataMode === 'demo' });
      if (!result.ok) {
        setSleepError(result.error);
        return;
      }
      setSleepResult(result.data);
      setSleepSource(result.source);
    } finally {
      setSleepLoading(false);
    }
  };

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4 bg-[var(--bg-canvas)]">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 max-w-6xl">
        <div>
          <div className="flex items-center gap-2">
            <Shield className="w-5 h-5 text-[var(--accent-primary)]" />
            <h1 className="text-lg font-semibold m-0">{t('shells.auditTitle')}</h1>
          </div>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5 m-0">
            {t('shells.auditDesc')}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone="healthy" mono>
            <ShieldCheck className="w-3 h-3" />
            Biscuit Ed25519
          </Badge>
          <Badge tone="accent" mono>
            {t('shells.phaseBadge')}
          </Badge>
        </div>
      </div>

      {/* Runtime Telemetry Strip */}
      <Card className="p-4 space-y-3 max-w-6xl" data-testid="runtime-telemetry-strip">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-[var(--accent-primary)]" />
            <h2 className="text-xs font-semibold m-0">{t('audit.telemetryTitle')}</h2>
          </div>
          <Badge
            tone={healthSource === 'live' ? 'healthy' : 'neutral'}
            mono
            data-testid="runtime-telemetry-source"
          >
            {healthSource === 'live'
              ? t('audit.telemetrySourceLive')
              : t('audit.telemetrySourceDemo')}
          </Badge>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
          <div
            className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-2.5 space-y-1"
            data-testid="telemetry-storage-backend"
          >
            <div className="flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
              <Database className="w-3.5 h-3.5" />
              <span>{t('audit.telemetryStorage')}</span>
            </div>
            <div className="font-mono text-xs font-semibold text-[var(--text-primary)]">
              {health.storageBackend}
            </div>
          </div>

          <div
            className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-2.5 space-y-1"
            data-testid="telemetry-nats-worker"
          >
            <div className="flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
              <Activity className="w-3.5 h-3.5" />
              <span>{t('audit.telemetryNats')}</span>
            </div>
            <Badge tone={health.natsWorkerActive ? 'healthy' : 'neutral'} mono>
              {health.natsWorkerActive
                ? t('audit.telemetryActive')
                : t('audit.telemetryInactive')}
            </Badge>
          </div>

          <div
            className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-2.5 space-y-1"
            data-testid="telemetry-llm-provider"
          >
            <div className="flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
              <Cpu className="w-3.5 h-3.5" />
              <span>{t('audit.telemetryLlm')}</span>
            </div>
            <div className="font-mono text-xs font-semibold text-[var(--text-primary)] truncate">
              {health.llmProviderMode}
            </div>
          </div>

          <div
            className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-2.5 space-y-1"
            data-testid="telemetry-metrics-status"
          >
            <div className="flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
              <Gauge className="w-3.5 h-3.5" />
              <span>{t('audit.telemetryMetrics')}</span>
            </div>
            <Badge tone={metricsStatus === 'online' ? 'healthy' : 'neutral'} mono>
              {metricsStatus === 'online'
                ? t('audit.telemetryOnline')
                : t('audit.telemetryOffline')}
            </Badge>
          </div>
        </div>
      </Card>

      {/* Top Row: 4-Level Cost Circuit Breaker + LegalHold */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 max-w-6xl">
        <Card className="p-4 space-y-3" data-testid="circuit-breaker-card">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-[var(--accent-primary)]" />
              <h2 className="text-xs font-semibold m-0">{t('audit.breakerTitle')}</h2>
            </div>
            <Badge tone="healthy" mono>
              {t('audit.breakerDailySpend', {
                spent: `$${DAILY_SPEND_USD.toFixed(2)}`,
                cap: `$${DAILY_CAP_USD.toFixed(2)}`,
              })}
            </Badge>
          </div>

          <div className="space-y-1.5">
            <div className="h-2.5 w-full rounded-full bg-[var(--bg-elevated)] overflow-hidden">
              <div
                className="h-full rounded-full bg-[var(--status-healthy)] transition-all"
                style={{ width: `${SPEND_PCT}%` }}
              />
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
              {CIRCUIT_LEVELS.map((level) => (
                <div
                  key={level.id}
                  className={`rounded border p-2 text-[11px] space-y-0.5 ${
                    level.active
                      ? 'border-[var(--status-healthy)]/50 bg-[var(--status-healthy-soft)]'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)] opacity-80'
                  }`}
                >
                  <div className="font-semibold text-[var(--text-primary)]">{t(level.labelKey)}</div>
                  <div className="font-mono text-[10px] text-[var(--text-secondary)]">
                    {level.threshold}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </Card>

        <Card className="p-4 space-y-3" data-testid="legal-hold-card">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {legalHoldLocked ? (
                <Lock className="w-4 h-4 text-[var(--status-warning)]" />
              ) : (
                <Unlock className="w-4 h-4 text-[var(--text-secondary)]" />
              )}
              <h2 className="text-xs font-semibold m-0">{t('audit.legalHoldTitle')}</h2>
            </div>
            <Badge tone={legalHoldLocked ? 'warning' : 'neutral'} mono data-testid="legal-hold-status">
              {legalHoldLocked ? t('audit.legalHoldActive') : t('audit.legalHoldInactive')}
            </Badge>
          </div>
          <p className="text-xs text-[var(--text-secondary)] m-0 leading-relaxed">
            {t('audit.legalHoldDesc')}
          </p>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone="neutral" mono>
                {t('audit.legalHoldBundle', { id: 'evb_inc2041_w4' })}
              </Badge>
              <Badge tone="neutral" mono>
                {t('audit.legalHoldRetention', { days: 365 })}
              </Badge>
            </div>
            <Button
              variant={legalHoldLocked ? 'secondary' : 'primary'}
              size="sm"
              data-testid="legal-hold-toggle"
              onClick={() => setLegalHoldLocked((prev) => !prev)}
            >
              {legalHoldLocked ? (
                <>
                  <Unlock className="w-3.5 h-3.5" />
                  {t('audit.legalHoldReleaseBtn')}
                </>
              ) : (
                <>
                  <Lock className="w-3.5 h-3.5" />
                  {t('audit.legalHoldLockBtn')}
                </>
              )}
            </Button>
          </div>
        </Card>
      </div>

      {/* Biscuit Attenuation Scope Preview */}
      <Card className="p-4 space-y-3 max-w-6xl">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[var(--accent-primary)]" />
            <h2 className="text-xs font-semibold m-0">{t('audit.biscuitTitle')}</h2>
          </div>
          <Badge tone="warning" mono>
            {t('audit.biscuitVerified')}
          </Badge>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 space-y-1">
            <div className="text-[11px] font-medium text-[var(--text-secondary)]">
              {t('audit.biscuitRoot')}
            </div>
            <div className="font-mono text-[11px] text-[var(--text-primary)] break-all">
              ed25519:pub:9f4c2a8b1d7e05c3aa14f90b22e8c716…4d2e
            </div>
          </div>
          <div className="rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 space-y-1.5">
            <div className="text-[11px] font-medium text-[var(--text-secondary)]">
              {t('audit.biscuitAttenuated')}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {BISCUIT_CAVEATS.map((caveat) => (
                <Badge key={caveat} tone="accent" mono>
                  {caveat}
                </Badge>
              ))}
            </div>
          </div>
        </div>
      </Card>

      {/* Retriever A/B Comparison Strip */}
      <Card className="p-4 space-y-3 max-w-6xl" data-testid="retriever-ab-strip">
        <h2 className="text-xs font-semibold m-0">{t('audit.retrieverTitle')}</h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {RETRIEVER_ROWS.map((row) => (
            <div
              key={row.id}
              className={`rounded-md border p-3 space-y-2 ${
                row.winner
                  ? 'border-[var(--accent-primary)]/50 bg-[var(--accent-primary-soft)]/50'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-canvas)]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[var(--text-primary)]">{row.name}</span>
                {row.winner && <Badge tone="healthy">{t('audit.retrieverWinner')}</Badge>}
              </div>
              <div className="grid grid-cols-2 gap-y-1.5 text-[11px]">
                <span className="text-[var(--text-secondary)]">{t('audit.colRecall')}</span>
                <span className="font-mono font-semibold text-right tabular-nums">{row.recall5}</span>
                <span className="text-[var(--text-secondary)]">{t('audit.colMrr')}</span>
                <span className="font-mono font-semibold text-right tabular-nums">{row.mrr}</span>
                <span className="text-[var(--text-secondary)]">{t('audit.colMultiHop')}</span>
                <span className="font-mono font-semibold text-right tabular-nums">{row.multiHopF1}</span>
                <span className="text-[var(--text-secondary)]">{t('audit.colLatency')}</span>
                <span className="font-mono font-semibold text-right tabular-nums">{row.latencyMs}</span>
              </div>
            </div>
          ))}
        </div>
      </Card>

      {/* Sleep-Time Consolidation Trigger */}
      <Card className="p-4 space-y-3 max-w-6xl" data-testid="sleep-consolidation-card">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <MoonStar className="w-4 h-4 text-[var(--accent-primary)]" />
            <div>
              <h2 className="text-xs font-semibold m-0">{t('audit.sleepTitle')}</h2>
              <p className="text-[11px] text-[var(--text-secondary)] m-0 mt-0.5">
                {t('audit.sleepDesc')}
              </p>
            </div>
          </div>
          <Button
            variant="primary"
            size="sm"
            disabled={sleepLoading}
            data-testid="sleep-consolidation-btn"
            onClick={() => void handleRunSleep()}
          >
            <MoonStar className="w-3.5 h-3.5" />
            {sleepLoading ? t('audit.sleepRunning') : t('audit.sleepRunBtn')}
          </Button>
        </div>

        {sleepError && (
          <div
            role="alert"
            data-testid="sleep-consolidation-error"
            className="rounded-md border border-[var(--status-critical)]/40 bg-[var(--status-critical-soft)] p-3 text-xs font-medium text-[var(--status-critical)]"
          >
            {t('audit.sleepError', { error: sleepError })}
          </div>
        )}

        {sleepResult && (
          <div
            data-testid="sleep-consolidation-result"
            className="rounded-md border border-[var(--status-healthy)]/40 bg-[var(--status-healthy-soft)] p-3 space-y-2"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-xs font-semibold text-[var(--text-primary)]">
                {sleepResult.runId}
              </span>
              <Badge tone={sleepSource === 'live' && !sleepResult.simulated ? 'healthy' : 'warning'} mono>
                {sleepSource === 'live' && !sleepResult.simulated
                  ? t('audit.sleepSourceLive')
                  : t('audit.sleepSourceDemo')}
              </Badge>
            </div>
            <p className="text-xs text-[var(--text-primary)] m-0">{sleepResult.message}</p>
            <div className="flex flex-wrap gap-1.5">
              <Badge tone="neutral" mono>
                {t('audit.sleepScanned', { count: sleepResult.factsScanned })}
              </Badge>
              <Badge tone="healthy" mono>
                {t('audit.sleepConsolidated', { count: sleepResult.factsConsolidated })}
              </Badge>
              <Badge tone="accent" mono>
                {t('audit.sleepSops', { count: sleepResult.sopsPromoted })}
              </Badge>
              <Badge tone="warning" mono>
                {t('audit.sleepConflicts', { count: sleepResult.contradictionsResolved })}
              </Badge>
              <Badge tone="neutral" mono>
                {t('audit.sleepDuration', { ms: sleepResult.durationMs })}
              </Badge>
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
