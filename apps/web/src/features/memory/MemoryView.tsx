import { useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  FileText,
  History,
  ShieldAlert,
  ShieldBan,
  Undo2,
  XCircle,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Button, Card } from '@/design-system';
import {
  fetchEntityTimeline,
  fetchMemoryTimeline,
  postMemoryRollback,
  type ApiSource,
  type MemoryFactDto,
} from '@/shared';
import {
  ASI06_ROLLBACK_CANDIDATES,
  BI_TEMPORAL_POINTS,
  INITIAL_MEMTX_QUEUE,
  SOP_DOCS,
  type BiTemporalPoint,
  type MemtxCandidate,
} from './data';

type MemoryTab = 'timeline' | 'quarantine' | 'sop';

export interface MemoryViewProps {
  dataMode?: ApiSource;
  onDataSourceChange?: (source: ApiSource) => void;
}

const DEFAULT_ENTITY_URN = 'urn:k8s:prod:checkout/deployment/checkout-api';

function extractPoolSize(value: unknown, fallback: number): number {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string') {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  if (typeof value === 'object' && value !== null) {
    const rec = value as Record<string, unknown>;
    const candidate = rec.max_pool_size ?? rec.pool_size ?? rec.poolSize;
    if (candidate !== undefined) {
      const parsed = Number(candidate);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return fallback;
}

function mapFactToBiTemporalPoint(
  fact: MemoryFactDto,
  idx: number,
  fallbackPool: number,
  isLast: boolean,
): BiTemporalPoint {
  const validFrom = fact.validFrom ?? fact.valid_from ?? '2026-12-22T04:39:00Z';
  const validTo = fact.validTo ?? fact.valid_to ?? null;
  return {
    sliderIndex: idx,
    validTime: validFrom,
    label: validFrom.length >= 16 ? `${validFrom.slice(11, 16)}Z` : validFrom,
    poolSize: extractPoolSize(fact.value, fallbackPool),
    revision: `rev${40 + idx}`,
    status: validTo === null || isLast ? 'active' : 'superseded',
    validFrom,
    validTo,
    provenanceHash: fact.provenanceHash ?? fact.provenance_hash ?? 'sha256:live',
    sourceType: fact.sourceType ?? fact.source_type ?? 'cp_topology_event',
  };
}

function pickPoolFact(facts: MemoryFactDto[]): MemoryFactDto | undefined {
  return (
    facts.find((f) => (f.factKey ?? f.fact_key ?? '').includes('pool')) ??
    facts[0]
  );
}

export function MemoryView({ dataMode = 'demo', onDataSourceChange }: MemoryViewProps = {}) {
  const { t } = useTranslation();
  const [activeTab, setActiveTab] = useState<MemoryTab>('timeline');
  const [timelinePoints, setTimelinePoints] = useState<BiTemporalPoint[]>(BI_TEMPORAL_POINTS);
  const [sliderIdx, setSliderIdx] = useState(1); // default to 02:00Z pool=250 SUPERSEDED
  const [timelineSource, setTimelineSource] = useState<ApiSource>(dataMode);
  const [timelineQuerying, setTimelineQuerying] = useState(false);
  const [liveHistorical, setLiveHistorical] = useState<BiTemporalPoint | null>(null);
  const [liveCurrent, setLiveCurrent] = useState<BiTemporalPoint | null>(null);
  const [queue, setQueue] = useState<MemtxCandidate[]>(INITIAL_MEMTX_QUEUE);
  const [showRollback, setShowRollback] = useState(false);
  const [rollbackT0, setRollbackT0] = useState('2026-12-22T04:41:50Z');
  const [rollbackDone, setRollbackDone] = useState(false);
  const [rollbackSimulated, setRollbackSimulated] = useState(false);
  const [rollbackError, setRollbackError] = useState<string | null>(null);
  const [rollbackAffectedCount, setRollbackAffectedCount] = useState(
    ASI06_ROLLBACK_CANDIDATES.length,
  );
  const [rollbackSubmitting, setRollbackSubmitting] = useState(false);
  const [selectedSopId, setSelectedSopId] = useState(SOP_DOCS[0].id);
  const sliderAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      sliderAbortRef.current?.abort();
      sliderAbortRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (dataMode === 'live') {
      setTimelineSource('live');
    }
  }, [dataMode]);

  useEffect(() => {
    const controller = new AbortController();
    void fetchEntityTimeline(DEFAULT_ENTITY_URN, { includeInvalidated: true }, undefined, {
      signal: controller.signal,
    }).then((result) => {
      if (controller.signal.aborted) return;
      setTimelineSource(result.source);
      onDataSourceChange?.(result.source);
      if (result.source === 'live' && result.data.facts.length > 0) {
        const poolFacts = result.data.facts.filter((fact) =>
          (fact.factKey ?? fact.fact_key ?? '').includes('pool'),
        );
        const sourceFacts = poolFacts.length > 0 ? poolFacts : result.data.facts;
        const mapped: BiTemporalPoint[] = sourceFacts.map((fact, idx, arr) =>
          mapFactToBiTemporalPoint(
            fact,
            idx,
            BI_TEMPORAL_POINTS[Math.min(idx, BI_TEMPORAL_POINTS.length - 1)].poolSize,
            idx === arr.length - 1,
          ),
        );
        if (mapped.length >= 2) {
          setTimelinePoints(mapped);
          setSliderIdx(Math.max(0, mapped.length - 2));
        }
      }
    });
    return () => controller.abort();
  }, [onDataSourceChange]);

  const handleSliderSelect = (nextIdx: number) => {
    const clampedIdx = Math.max(0, Math.min(nextIdx, timelinePoints.length - 1));
    setSliderIdx(clampedIdx);

    const isConnected = dataMode === 'live' || timelineSource === 'live';
    if (!isConnected) {
      return;
    }

    sliderAbortRef.current?.abort();
    const controller = new AbortController();
    sliderAbortRef.current = controller;

    const targetPoint = timelinePoints[clampedIdx];
    setTimelineQuerying(true);

    void fetchMemoryTimeline(
      DEFAULT_ENTITY_URN,
      targetPoint.validFrom,
      controller.signal,
    ).then((result) => {
      if (controller.signal.aborted || sliderAbortRef.current !== controller) {
        return;
      }
      sliderAbortRef.current = null;
      setTimelineQuerying(false);

      if (result.source === 'live') {
        setTimelineSource('live');
        onDataSourceChange?.('live');

        const activeFact = pickPoolFact(result.data.activeFacts);
        const fallbackHistoricalFact = pickPoolFact(result.data.facts);
        const chosenHistorical = activeFact ?? fallbackHistoricalFact;
        if (chosenHistorical) {
          const validTo = chosenHistorical.validTo ?? chosenHistorical.valid_to ?? null;
          setLiveHistorical(
            mapFactToBiTemporalPoint(
              chosenHistorical,
              clampedIdx,
              targetPoint.poolSize,
              validTo === null,
            ),
          );
        } else {
          setLiveHistorical(null);
        }

        const openFacts = result.data.facts.filter(
          (f) => (f.validTo ?? f.valid_to ?? null) === null,
        );
        const chosenCurrent = pickPoolFact(openFacts);
        if (chosenCurrent) {
          setLiveCurrent(
            mapFactToBiTemporalPoint(
              chosenCurrent,
              timelinePoints.length - 1,
              timelinePoints[timelinePoints.length - 1].poolSize,
              true,
            ),
          );
        } else {
          setLiveCurrent(null);
        }
      } else {
        setLiveHistorical(null);
        setLiveCurrent(null);
        setTimelineSource('demo');
      }
    });
  };

  const fallbackHistorical = timelinePoints[Math.min(sliderIdx, timelinePoints.length - 1)];
  const fallbackCurrent = timelinePoints[timelinePoints.length - 1];
  const historical = liveHistorical ?? fallbackHistorical;
  const current = liveCurrent ?? fallbackCurrent;
  const selectedSop = SOP_DOCS.find((s) => s.id === selectedSopId) ?? SOP_DOCS[0];

  const handleConfirmRollback = async () => {
    setRollbackSubmitting(true);
    setRollbackError(null);
    try {
      const result = await postMemoryRollback(
        {
          sinceRecordedAt: rollbackT0,
          provenanceHashes: ASI06_ROLLBACK_CANDIDATES.map((c) => c.hash),
          dryRun: false,
        },
        ASI06_ROLLBACK_CANDIDATES.map((c) => c.id),
        { demoMode: dataMode === 'demo' },
      );
      if (!result.ok) {
        setRollbackError(result.error);
        onDataSourceChange?.(result.source);
        return;
      }
      setRollbackAffectedCount(result.data.affectedCount);
      setRollbackSimulated(result.simulated);
      setRollbackDone(true);
      onDataSourceChange?.(result.source);
    } finally {
      setRollbackSubmitting(false);
    }
  };

  const updateCandidateStatus = (id: string, status: MemtxCandidate['status']) => {
    setQueue((prev) => prev.map((item) => (item.id === id ? { ...item, status } : item)));
  };

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4 bg-[var(--bg-canvas)]">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[var(--text-primary)] m-0">
            {t('memory.title')}
          </h1>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5 m-0">
            {t('memory.subtitle')}
          </p>
        </div>

        <Button
          variant="danger"
          size="md"
          onClick={() => {
            setActiveTab('quarantine');
            setShowRollback(true);
            setRollbackDone(false);
          }}
        >
          <Undo2 className="w-3.5 h-3.5" />
          {t('memory.rollbackBtn')}
        </Button>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-1 border-b border-[var(--border-subtle)] overflow-x-auto">
        {(
          [
            { id: 'timeline', label: t('memory.tabTimeline'), icon: History },
            { id: 'quarantine', label: t('memory.tabQuarantine'), icon: ShieldAlert },
            { id: 'sop', label: t('memory.tabSop'), icon: FileText },
          ] as const
        ).map(({ id, label, icon: Icon }) => {
          const active = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => setActiveTab(id)}
              className={`inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                active
                  ? 'border-[var(--accent-primary)] text-[var(--text-primary)]'
                  : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {label}
            </button>
          );
        })}
      </div>

      {/* Tab 1: Bi-Temporal Time-Travel Slider */}
      {activeTab === 'timeline' && (
        <div className="space-y-4">
          <Card className="p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Clock className="w-4 h-4 text-[var(--accent-primary)]" />
                <span className="text-xs font-semibold text-[var(--text-primary)]">
                  {t('memory.asOfLabel')}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {timelineQuerying && (
                  <Badge tone="accent" mono data-testid="memory-timeline-querying">
                    {t('memory.querying')}
                  </Badge>
                )}
                <Badge
                  tone={timelineSource === 'live' ? 'healthy' : 'warning'}
                  mono
                  data-testid="memory-timeline-source"
                >
                  {timelineSource === 'live' ? t('memory.sourceLive') : t('memory.sourceDemo')}
                </Badge>
                <Badge tone="neutral" mono>
                  {t('memory.entityLabel')}: checkout-api
                </Badge>
                <Badge tone="accent" mono>
                  {t('memory.systemTimeLabel', { time: '2026-12-22T04:44Z' })}
                </Badge>
              </div>
            </div>

            <div className="space-y-2">
              <input
                type="range"
                min={0}
                max={timelinePoints.length - 1}
                step={1}
                value={sliderIdx}
                onChange={(e) => handleSliderSelect(Number(e.target.value))}
                aria-label={t('memory.asOfLabel')}
                data-testid="memory-as-of-slider"
                className="w-full accent-[var(--accent-primary)] cursor-pointer"
              />
              <div className="flex items-center justify-between text-[11px] font-mono text-[var(--text-secondary)]">
                {timelinePoints.map((pt) => (
                  <button
                    key={pt.validTime}
                    type="button"
                    onClick={() => handleSliderSelect(pt.sliderIndex)}
                    className={`cursor-pointer transition-colors ${
                      sliderIdx === pt.sliderIndex
                        ? 'text-[var(--text-primary)] font-semibold'
                        : 'hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {pt.label}
                  </button>
                ))}
              </div>
            </div>
          </Card>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Historical snapshot */}
            <Card className="p-4 space-y-3 border-[var(--status-warning)]/50">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[var(--text-primary)]">
                  {t('memory.historicalTitle')}
                </span>
                <Badge tone={historical.status === 'active' ? 'healthy' : 'warning'} mono>
                  {historical.status === 'active'
                    ? t('memory.statusActive')
                    : t('memory.statusSuperseded')}
                </Badge>
              </div>

              <div className="rounded-md bg-[var(--bg-elevated)] p-3 flex items-baseline justify-between">
                <span className="text-xs text-[var(--text-secondary)]">
                  {t('memory.factPoolSize')}
                </span>
                <span className="font-mono text-2xl font-bold text-[var(--text-primary)] tabular-nums">
                  pool={historical.poolSize}
                </span>
              </div>

              <div className="space-y-1 text-[11px] font-mono text-[var(--text-secondary)]">
                <div>valid_from: {historical.validFrom}</div>
                <div>valid_to: {historical.validTo ?? 'NULL'}</div>
                <div>
                  {t('memory.provenanceLabel')}: {historical.provenanceHash}
                </div>
              </div>
            </Card>

            {/* Current active truth */}
            <Card className="p-4 space-y-3 border-[var(--status-healthy)]/60">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[var(--text-primary)]">
                  {t('memory.currentTitle')}
                </span>
                <Badge tone="healthy" mono>
                  {t('memory.statusActive')}
                </Badge>
              </div>

              <div className="rounded-md bg-[var(--status-healthy-soft)] p-3 flex items-baseline justify-between">
                <span className="text-xs text-[var(--text-primary)]">
                  {t('memory.factPoolSize')}
                </span>
                <span className="font-mono text-2xl font-bold text-[var(--status-healthy)] tabular-nums">
                  pool={current.poolSize}
                </span>
              </div>

              <div className="space-y-1 text-[11px] font-mono text-[var(--text-secondary)]">
                <div>valid_from: {current.validFrom}</div>
                <div>valid_to: NULL</div>
                <div>
                  {t('memory.provenanceLabel')}: {current.provenanceHash}
                </div>
              </div>
            </Card>
          </div>

          {/* L3 Semantic Lineage & MemTX Security Posture Strip */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <Card className="lg:col-span-7 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[var(--text-primary)]">
                  L3 Semantic Lineage Graph · CQRS Projection
                </span>
                <Badge tone="neutral" mono>
                  cp.topology → harness.bi_temporal_facts
                </Badge>
              </div>
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                <span className="px-2.5 py-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)]">
                  checkout-api (rev42)
                </span>
                <span className="text-[var(--text-secondary)]">→</span>
                <span className="px-2.5 py-1.5 rounded-md border border-[var(--status-critical)]/50 bg-[var(--status-critical-soft)] text-[var(--status-critical)]">
                  orders-primary (100/100)
                </span>
                <span className="text-[var(--text-secondary)]">→</span>
                <span className="px-2.5 py-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)]">
                  L2: INC-2041 Episode
                </span>
                <span className="text-[var(--text-secondary)]">→</span>
                <span className="px-2.5 py-1.5 rounded-md border border-[var(--status-healthy)]/50 bg-[var(--status-healthy-soft)] text-[var(--status-healthy)]">
                  L4: pg_pool_diff.py
                </span>
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] leading-relaxed">
                Non-destructive append-only storage: historical query{' '}
                <code className="font-mono text-[var(--text-primary)]">AS OF 02:00Z</code> resolves{' '}
                <code className="font-mono text-[var(--text-primary)]">pool=250</code> while live topology resolves{' '}
                <code className="font-mono text-[var(--text-primary)]">pool=100</code>, eliminating post-rollout context drift.
              </div>
            </Card>

            <Card className="lg:col-span-5 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[var(--text-primary)]">
                  MemTX Write Gate · OWASP ASI06
                </span>
                <Badge tone="healthy" mono>
                  0 Poisoned Committed
                </Badge>
              </div>
              <div className="grid grid-cols-3 gap-2 font-mono">
                <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2">
                  <div className="text-[10px] text-[var(--text-secondary)]">VERIFIED</div>
                  <div className="text-base font-bold text-[var(--status-healthy)] mt-0.5">18</div>
                </div>
                <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2">
                  <div className="text-[10px] text-[var(--text-secondary)]">QUARANTINED</div>
                  <div className="text-base font-bold text-[var(--status-warning)] mt-0.5">
                    {queue.filter((c) => c.status === 'quarantined').length}
                  </div>
                </div>
                <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2">
                  <div className="text-[10px] text-[var(--text-secondary)]">BLOCKED</div>
                  <div className="text-base font-bold text-[var(--status-critical)] mt-0.5">
                    {queue.filter((c) => c.status === 'blocked').length}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setActiveTab('quarantine')}
                className="text-[11px] font-medium text-[var(--accent-primary)] hover:underline cursor-pointer"
              >
                Inspect Quarantine Queue &amp; ASI06 Rollback →
              </button>
            </Card>
          </div>
        </div>
      )}

      {/* Tab 2: MemTX Quarantine Queue + ASI06 Rollback */}
      {activeTab === 'quarantine' && (
        <div className="space-y-4">
          {showRollback && (
            <Card className="p-4 space-y-3 border-[var(--status-critical)]/60 bg-[var(--status-critical-soft)]/30">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Undo2 className="w-4 h-4 text-[var(--status-critical)]" />
                  <span className="text-xs font-semibold text-[var(--text-primary)]">
                    {t('memory.rollbackTitle')}
                  </span>
                </div>
                <Badge tone="critical" mono>
                  {t('memory.rollbackPreviewCount', {
                    count: ASI06_ROLLBACK_CANDIDATES.length,
                  })}
                </Badge>
              </div>

              <p className="text-xs text-[var(--text-secondary)] m-0">
                {t('memory.rollbackDesc')}
              </p>

              <div className="flex flex-wrap items-center gap-2">
                <label className="text-[11px] font-medium text-[var(--text-secondary)]">
                  {t('memory.rollbackT0Label')}
                </label>
                <input
                  type="text"
                  value={rollbackT0}
                  onChange={(e) => setRollbackT0(e.target.value)}
                  className="h-7 rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 font-mono text-xs text-[var(--text-primary)]"
                />
              </div>

              <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] divide-y divide-[var(--border-subtle)]">
                {ASI06_ROLLBACK_CANDIDATES.map((node) => (
                  <div
                    key={node.id}
                    className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 text-xs font-mono"
                  >
                    <span className="text-[var(--status-critical)]">- {node.id}</span>
                    <span className="text-[var(--text-primary)]">
                      {node.entity}.{node.key}
                    </span>
                    <span className="text-[var(--text-secondary)]">{node.hash}</span>
                  </div>
                ))}
              </div>

              {rollbackError && (
                <div
                  role="alert"
                  data-testid="memory-rollback-error"
                  className="text-xs font-medium text-[var(--status-critical)]"
                >
                  {t('memory.rollbackError', { error: rollbackError })}
                </div>
              )}

              {rollbackDone && (
                <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-[var(--status-healthy)]">
                  <span>{t('memory.rollbackDone', { count: rollbackAffectedCount })}</span>
                  {rollbackSimulated && (
                    <Badge tone="warning" mono>
                      {t('investigate.hitlOfflineSim')}
                    </Badge>
                  )}
                </div>
              )}

              <div className="flex items-center gap-2">
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => void handleConfirmRollback()}
                  disabled={rollbackDone || rollbackSubmitting}
                >
                  {t('memory.rollbackConfirm')}
                </Button>
                <Button variant="secondary" size="sm" onClick={() => setShowRollback(false)}>
                  {t('memory.cancel')}
                </Button>
              </div>
            </Card>
          )}

          <div className="text-xs font-semibold text-[var(--text-secondary)]">
            {t('memory.quarantineTitle')}
          </div>

          <div className="space-y-2.5">
            {queue.map((item) => {
              const isBlocked = item.status === 'blocked';
              const tone =
                item.status === 'verified'
                  ? 'healthy'
                  : item.status === 'blocked'
                    ? 'critical'
                    : item.status === 'rejected'
                      ? 'neutral'
                      : 'warning';
              const label =
                item.status === 'verified'
                  ? t('memory.statusVerified')
                  : item.status === 'blocked'
                    ? t('memory.statusBlocked')
                    : item.status === 'rejected'
                      ? t('memory.statusRejected')
                      : t('memory.statusQuarantined');

              return (
                <Card
                  key={item.id}
                  className={`p-3.5 space-y-2 ${
                    isBlocked ? 'border-[var(--status-critical)]/60' : ''
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      {isBlocked && (
                        <ShieldBan className="w-4 h-4 text-[var(--status-critical)] shrink-0" />
                      )}
                      <span className="font-mono text-xs font-semibold">{item.id}</span>
                      <Badge tone={tone} mono>
                        {label}
                      </Badge>
                      <Badge tone="neutral" mono>
                        {item.sourceType}
                      </Badge>
                    </div>
                    <span className="font-mono text-[10px] text-[var(--text-secondary)]">
                      {item.provenanceHash}
                    </span>
                  </div>

                  <p className="text-xs text-[var(--text-primary)] m-0 leading-relaxed">
                    {item.summary}
                  </p>
                  <p className="text-[11px] text-[var(--text-secondary)] m-0">{item.memtxNote}</p>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <div className="flex items-center gap-1">
                      {item.evidenceRefs.map((ref) => (
                        <Badge key={ref} tone="accent" mono>
                          {ref}
                        </Badge>
                      ))}
                    </div>

                    {item.status === 'quarantined' && (
                      <div className="flex items-center gap-1.5">
                        <Button
                          variant="primary"
                          size="xs"
                          onClick={() => updateCandidateStatus(item.id, 'verified')}
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          {t('memory.verifyPin')}
                        </Button>
                        <Button
                          variant="secondary"
                          size="xs"
                          onClick={() => updateCandidateStatus(item.id, 'rejected')}
                        >
                          <XCircle className="w-3 h-3" />
                          {t('memory.reject')}
                        </Button>
                      </div>
                    )}
                  </div>
                </Card>
              );
            })}
          </div>
        </div>
      )}

      {/* Tab 3: SiteMind SOP */}
      {activeTab === 'sop' && (
        <div className="grid grid-cols-1 md:grid-cols-[260px_1fr] gap-4">
          <Card className="p-2 space-y-1">
            {SOP_DOCS.map((doc) => (
              <button
                key={doc.id}
                type="button"
                onClick={() => setSelectedSopId(doc.id)}
                className={`w-full text-left rounded-md px-2.5 py-2 transition-colors cursor-pointer ${
                  selectedSop.id === doc.id
                    ? 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)]'
                    : 'hover:bg-[var(--bg-elevated)] text-[var(--text-secondary)]'
                }`}
              >
                <div className="font-mono text-[11px] font-medium truncate">{doc.path}</div>
                <div className="flex items-center justify-between mt-1 text-[10px]">
                  <Badge tone="warning" mono>
                    {doc.version}
                  </Badge>
                  <span>{t('memory.sopHits', { count: doc.hits })}</span>
                </div>
              </button>
            ))}
          </Card>

          <Card className="p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-xs font-semibold text-[var(--text-primary)]">
                {selectedSop.path}
              </span>
              <div className="flex items-center gap-1.5">
                {selectedSop.incidents.map((inc) => (
                  <Badge key={inc} tone="accent" mono>
                    {inc}
                  </Badge>
                ))}
              </div>
            </div>
            <pre className="m-0 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap text-[var(--text-primary)]">
              {selectedSop.body}
            </pre>
          </Card>
        </div>
      )}
    </div>
  );
}
