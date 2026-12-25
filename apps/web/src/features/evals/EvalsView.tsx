import { useEffect, useMemo, useState } from 'react';
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from '@tanstack/react-table';
import { Activity, ArrowRightLeft, Award, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Button, Card } from '@/design-system';
import {
  DEFAULT_CHAOS_BENCHMARK,
  DEFAULT_GUARD_STATUS,
  fetchChaosBenchmark,
  fetchGuardStatus,
  fetchHarnessCard,
  fetchTNRStatus,
  formatNumber,
  formatPercent,
  type ApiSource,
  type ChaosBenchmarkDto,
  type GuardStatusDto,
  type HarnessCardDto,
  type TNRStatusResponse,
} from '@/shared';
import { EVAL_CASES, HARNESS_CARD, VCR_DIFF_SUMMARY, type EvalCaseRow } from './data';
import { VcrDiffPanel } from './VcrDiffPanel';

const columnHelper = createColumnHelper<EvalCaseRow>();

export interface EvalsViewProps {
  onDataSourceChange?: (source: ApiSource) => void;
}

export function EvalsView({ onDataSourceChange }: EvalsViewProps = {}) {
  const { t, i18n } = useTranslation();
  const [harnessCard, setHarnessCard] = useState<HarnessCardDto>(HARNESS_CARD);
  const [chaosBenchmark, setChaosBenchmark] = useState<ChaosBenchmarkDto>(() => ({
    ...DEFAULT_CHAOS_BENCHMARK,
    scenarios: DEFAULT_CHAOS_BENCHMARK.scenarios.map((s) => ({ ...s })),
  }));
  const [chaosSource, setChaosSource] = useState<ApiSource>('demo');
  const [guardStatus, setGuardStatus] = useState<GuardStatusDto>(() => ({
    ...DEFAULT_GUARD_STATUS,
  }));
  const [tnrStatus, setTnrStatus] = useState<TNRStatusResponse | null>(null);
  const [selectedCaseId, setSelectedCaseId] = useState<string>('RCA-01');
  const [diffOpen, setDiffOpen] = useState<boolean>(false);

  useEffect(() => {
    const controller = new AbortController();
    void Promise.all([
      fetchHarnessCard(HARNESS_CARD, { signal: controller.signal }),
      fetchChaosBenchmark(controller.signal),
      fetchGuardStatus(controller.signal),
      fetchTNRStatus({ signal: controller.signal }),
    ]).then(([cardRes, chaosRes, guardRes, tnrRes]) => {
      if (controller.signal.aborted) return;
      setHarnessCard(cardRes.data);
      setChaosBenchmark(chaosRes.data);
      setChaosSource(chaosRes.source);
      setGuardStatus(guardRes.data);
      setTnrStatus(tnrRes.data);
      // Report live only when primary evaluation sources succeeded (never for auxiliary guard status alone).
      const primaryLive = cardRes.source === 'live' && chaosRes.source === 'live';
      onDataSourceChange?.(primaryLive ? 'live' : 'demo');
    });
    return () => controller.abort();
  }, [onDataSourceChange]);

  const provenance = harnessCard.evaluation_provenance;
  const isDeterministicVcr = provenance ? provenance.deterministic_vcr_only : true;
  const llmTokensUsed = provenance?.llm_tokens_used ?? 0;
  const independentBlindCases = provenance?.independent_blind_cases ?? 0;
  const activeTnrMode =
    provenance?.tnr_execution_mode ?? tnrStatus?.tnrExecutorMode ?? 'simulated_local';
  const tnrModeLabel =
    activeTnrMode === 'live_control_plane'
      ? t('evals.provenanceTnrLive')
      : activeTnrMode === 'simulated_local'
        ? t('evals.provenanceTnrSimulated')
        : t('evals.provenanceTnrCustom', { mode: activeTnrMode });

  const isRustGuardBridge = /rust|http|bridge|remote/i.test(guardStatus.mode);

  const selectedCase = EVAL_CASES.find((c) => c.id === selectedCaseId) ?? EVAL_CASES[0];
  const selectedDiff = VCR_DIFF_SUMMARY[selectedCase.id] ?? VCR_DIFF_SUMMARY['RCA-01'];

  const columns = useMemo(
    () => [
      columnHelper.accessor('id', {
        header: () => 'ID',
        cell: (info) => <span className="font-mono text-xs font-semibold">{info.getValue()}</span>,
      }),
      columnHelper.accessor('name', {
        header: () => t('evals.colCase'),
        cell: (info) => <span className="text-xs text-[var(--text-primary)]">{info.getValue()}</span>,
      }),
      columnHelper.accessor('category', {
        header: () => t('evals.colCategory'),
        cell: (info) => <Badge tone="neutral">{info.getValue()}</Badge>,
      }),
      columnHelper.accessor('baseline', {
        header: () => t('evals.colBaseline'),
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)] tabular-nums">
            {formatPercent(info.getValue(), i18n.language, 0)}
          </span>
        ),
      }),
      columnHelper.accessor('current', {
        header: () => t('evals.colCurrent'),
        cell: (info) => (
          <span className="font-mono text-xs font-semibold text-[var(--text-primary)] tabular-nums">
            {formatPercent(info.getValue(), i18n.language, 0)}
          </span>
        ),
      }),
      columnHelper.display({
        id: 'delta',
        header: () => t('evals.colDelta'),
        cell: ({ row }) => {
          const diff = row.original.current - row.original.baseline;
          const sign = diff > 0 ? '+' : '';
          const color =
            diff > 0
              ? 'var(--status-healthy)'
              : diff < 0
                ? 'var(--status-warning)'
                : 'var(--text-secondary)';
          return (
            <span className="font-mono text-xs font-medium tabular-nums" style={{ color }}>
              {sign}
              {Math.round(diff * 100)}%
            </span>
          );
        },
      }),
      columnHelper.accessor('tokens', {
        header: () => t('evals.colTokens'),
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)] tabular-nums">
            {formatNumber(info.getValue(), i18n.language)}
          </span>
        ),
      }),
      columnHelper.accessor('status', {
        header: () => t('evals.colStatus'),
        cell: (info) => {
          const val = info.getValue();
          const tone = val === 'improved' ? 'healthy' : val === 'warn' ? 'warning' : 'neutral';
          const label =
            val === 'improved'
              ? t('evals.statusImproved')
              : val === 'warn'
                ? t('evals.statusWarn')
                : t('evals.statusPass');
          return <Badge tone={tone}>{label}</Badge>;
        },
      }),
    ],
    [t, i18n.language],
  );

  const table = useReactTable({
    data: EVAL_CASES,
    columns,
    getCoreRowModel: getCoreRowModel(),
  });

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4 bg-[var(--bg-canvas)]">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[var(--text-primary)] m-0">
            {t('evals.title')}
          </h1>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5 m-0">{t('evals.subtitle')}</p>
        </div>

        <Button
          variant={diffOpen ? 'primary' : 'secondary'}
          size="md"
          onClick={() => setDiffOpen((prev) => !prev)}
        >
          <ArrowRightLeft className="w-3.5 h-3.5" />
          {diffOpen ? t('evals.vcrDiffClose') : t('evals.vcrDiffBtn')}
        </Button>
      </div>

      {/* HarnessCard Fingerprint */}
      <Card className="p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Award className="w-4 h-4 text-[var(--accent-primary)]" />
            <span className="text-xs font-semibold text-[var(--text-primary)]">
              {t('evals.fingerprintTitle')}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone="neutral" mono>
              {harnessCard.modelId}
            </Badge>
            <Badge tone="accent" mono>
              {harnessCard.promptVer}
            </Badge>
            <Badge tone="healthy" mono>
              <ShieldCheck className="w-3 h-3" />
              {harnessCard.guardPolicyVer}
            </Badge>
            <Badge tone="warning" mono>
              {harnessCard.memoryPolicyVer}
            </Badge>
            {harnessCard.platform_version && (
              <Badge tone="neutral" mono data-testid="harness-platform-version">
                v{harnessCard.platform_version}
              </Badge>
            )}
          </div>
        </div>

        {/* Evaluation Provenance Banner */}
        <div
          data-testid="harness-provenance-banner"
          className={`flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-[11px] ${
            isDeterministicVcr
              ? 'border-[var(--status-warning)]/40 bg-[var(--status-warning-soft,var(--accent-primary-soft))]/30'
              : 'border-[var(--status-healthy)]/40 bg-[var(--status-healthy-soft)]/40'
          }`}
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-[var(--text-secondary)] uppercase tracking-wide text-[10px]">
              {t('evals.provenanceLabel')}
            </span>
            <Badge
              tone={isDeterministicVcr ? 'warning' : 'healthy'}
              data-testid="provenance-mode-badge"
            >
              {isDeterministicVcr
                ? t('evals.provenanceModeVcr')
                : t('evals.provenanceModeLive')}
            </Badge>
            <span
              data-testid="provenance-tokens"
              className="font-mono text-[var(--text-primary)] tabular-nums"
            >
              {llmTokensUsed === 0
                ? t('evals.provenanceTokensZero')
                : t('evals.provenanceTokensCount', {
                    count: formatNumber(llmTokensUsed, i18n.language),
                  })}
            </span>
            <span className="text-[var(--text-secondary)]" aria-hidden="true">
              ·
            </span>
            <span
              data-testid="provenance-blind-cases"
              className="font-mono text-[var(--text-primary)] tabular-nums"
            >
              {t('evals.provenanceBlindCases', { count: independentBlindCases })}
            </span>
          </div>
          <Badge
            tone={activeTnrMode === 'live_control_plane' ? 'healthy' : 'warning'}
            mono
            data-testid="provenance-tnr-mode-badge"
          >
            {tnrModeLabel}
          </Badge>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
          {[
            {
              label: t('evals.metricPave'),
              value: formatPercent(harnessCard.paveCausalScore, i18n.language, 0),
              color: 'var(--status-healthy)',
            },
            {
              label: t('evals.metricCitation'),
              value: formatPercent(harnessCard.citationAccuracy, i18n.language, 1),
              color: 'var(--status-healthy)',
            },
            {
              label: t('evals.metricSecurity'),
              value: formatPercent(harnessCard.securityPassRate, i18n.language, 0),
              color: 'var(--status-healthy)',
            },
            {
              label: t('evals.metricCost'),
              value: harnessCard.avgTokenCost,
              color: 'var(--text-primary)',
            },
            {
              label: t('evals.metricLatency'),
              value: harnessCard.p95Latency,
              color: 'var(--text-primary)',
            },
          ].map((metric) => (
            <div
              key={metric.label}
              className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-2.5"
            >
              <div className="text-[11px] text-[var(--text-secondary)] truncate">{metric.label}</div>
              <div
                className="font-mono text-xl font-bold tabular-nums mt-0.5"
                style={{ color: metric.color }}
              >
                {metric.value}
              </div>
            </div>
          ))}
        </div>
      </Card>

      {/* Multi-Agent Chaos Benchmark Scorecard */}
      <Card className="p-4 space-y-3" data-testid="chaos-benchmark-scorecard">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Activity className="w-4 h-4 text-[var(--accent-primary)]" />
            <span className="text-xs font-semibold text-[var(--text-primary)]">
              {t('evals.chaosTitle')}
            </span>
            <Badge tone="neutral" mono>
              {chaosBenchmark.benchmarkVersion}
            </Badge>
            <span className="text-[11px] font-mono text-[var(--text-secondary)] tabular-nums">
              {t('evals.chaosScenarioCount', { count: chaosBenchmark.scenarioCount })}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge
              tone={
                !guardStatus.healthy
                  ? 'critical'
                  : isRustGuardBridge
                    ? 'healthy'
                    : 'accent'
              }
              mono
              data-testid="guard-mode-badge"
              title={`${guardStatus.endpoint} · ${guardStatus.requestsTotal} req / ${guardStatus.blockedTotal} blocked`}
            >
              <ShieldCheck className="w-3 h-3" />
              {isRustGuardBridge
                ? t('evals.guardModeRustBridge')
                : t('evals.guardModeLocalPolicy')}
            </Badge>
            <Badge
              tone={chaosSource === 'live' ? 'healthy' : 'warning'}
              mono
              data-testid="chaos-source-badge"
            >
              {chaosSource === 'live' ? t('evals.chaosSourceLive') : t('evals.chaosSourceDemo')}
            </Badge>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {[
            {
              id: 'chaos-metric-pave',
              label: t('evals.chaosMetricAvgPave'),
              value: formatPercent(chaosBenchmark.avgPaveScore, i18n.language, 1),
              color:
                chaosBenchmark.avgPaveScore >= 0.85
                  ? 'var(--status-healthy)'
                  : 'var(--status-warning)',
            },
            {
              id: 'chaos-metric-recovery',
              label: t('evals.chaosMetricTnrRecovery'),
              value: formatPercent(chaosBenchmark.tnrRecoveryRate, i18n.language, 0),
              color:
                chaosBenchmark.tnrRecoveryRate >= 0.95
                  ? 'var(--status-healthy)'
                  : 'var(--status-warning)',
            },
            {
              id: 'chaos-metric-rollback',
              label: t('evals.chaosMetricTnrRollback'),
              value: formatPercent(chaosBenchmark.tnrAutoRollbackRate, i18n.language, 0),
              color:
                chaosBenchmark.tnrAutoRollbackRate >= 0.95
                  ? 'var(--status-healthy)'
                  : 'var(--status-warning)',
            },
            {
              id: 'chaos-metric-zero-false-write',
              label: t('evals.chaosMetricZeroFalseWrite'),
              value: formatPercent(chaosBenchmark.zeroFalseWriteRate, i18n.language, 0),
              color:
                chaosBenchmark.zeroFalseWriteRate >= 1
                  ? 'var(--status-healthy)'
                  : 'var(--status-critical)',
            },
          ].map((metric) => (
            <div
              key={metric.id}
              data-testid={metric.id}
              className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-2.5"
            >
              <div className="text-[11px] text-[var(--text-secondary)] truncate">
                {metric.label}
              </div>
              <div
                className="font-mono text-xl font-bold tabular-nums mt-0.5"
                style={{ color: metric.color }}
              >
                {metric.value}
              </div>
            </div>
          ))}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-[var(--text-secondary)] tabular-nums">
          <span>
            {t('evals.chaosMetaP95', { ms: chaosBenchmark.p95LatencyMs })}
          </span>
          <span>
            {t('evals.chaosMetaGuardStats', {
              requests: guardStatus.requestsTotal,
              blocked: guardStatus.blockedTotal,
              errors: guardStatus.errorsTotal,
            })}
          </span>
          {chaosBenchmark.signatureHmacSha256 && (
            <span className="truncate max-w-xs" title={chaosBenchmark.signatureHmacSha256}>
              {chaosBenchmark.signatureHmacSha256.slice(0, 32)}…
            </span>
          )}
        </div>

        <div className="overflow-x-auto rounded-md border border-[var(--border-subtle)]">
          <table
            className="w-full border-collapse text-left text-xs"
            data-testid="chaos-scenarios-table"
          >
            <thead>
              <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                <th className="px-3 py-2 whitespace-nowrap">{t('evals.chaosColScenario')}</th>
                <th className="px-3 py-2">{t('evals.chaosColTitle')}</th>
                <th className="px-3 py-2 whitespace-nowrap">{t('evals.chaosColPave')}</th>
                <th className="px-3 py-2 whitespace-nowrap">{t('evals.chaosColRecovery')}</th>
                <th className="px-3 py-2 whitespace-nowrap">{t('evals.chaosColRollback')}</th>
                <th className="px-3 py-2 whitespace-nowrap text-right">
                  {t('evals.chaosColLatency')}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]/70">
              {chaosBenchmark.scenarios.map((scenario) => (
                <tr
                  key={scenario.scenarioId}
                  data-testid={`chaos-scenario-${scenario.scenarioId}`}
                  className="hover:bg-[var(--bg-elevated)]/40"
                >
                  <td className="px-3 py-2 font-mono font-semibold whitespace-nowrap text-[var(--text-primary)]">
                    {scenario.scenarioId}
                  </td>
                  <td className="px-3 py-2 text-[var(--text-primary)]">{scenario.title}</td>
                  <td className="px-3 py-2 font-mono font-semibold tabular-nums whitespace-nowrap">
                    {formatPercent(scenario.paveScore, i18n.language, 0)}
                  </td>
                  <td className="px-3 py-2 whitespace-nowrap">
                    <Badge tone={scenario.tnrRecoveryPassed ? 'healthy' : 'critical'}>
                      {scenario.tnrRecoveryPassed
                        ? t('evals.chaosPassed')
                        : t('evals.chaosFailed')}
                    </Badge>
                  </td>
                  <td className="px-3 py-2 whitespace-nowrap">
                    <Badge tone={scenario.tnrAutoRollbackPassed ? 'healthy' : 'critical'}>
                      {scenario.tnrAutoRollbackPassed
                        ? t('evals.chaosPassed')
                        : t('evals.chaosFailed')}
                    </Badge>
                  </td>
                  <td className="px-3 py-2 font-mono tabular-nums text-right text-[var(--text-secondary)] whitespace-nowrap">
                    {scenario.latencyMs} ms
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Interactive VCR Side-by-Side Diff Drawer/Panel */}
      {diffOpen && (
        <VcrDiffPanel
          diff={selectedDiff}
          caseName={selectedCase.name}
          onClose={() => setDiffOpen(false)}
        />
      )}

      {/* OpenRCA PAVE Regression Table */}
      <Card className="overflow-hidden">
        <div className="px-4 py-2.5 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40 text-xs font-semibold text-[var(--text-primary)]">
          {t('evals.tableTitle')}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              {table.getHeaderGroups().map((headerGroup) => (
                <tr key={headerGroup.id} className="border-b border-[var(--border-subtle)]">
                  {headerGroup.headers.map((header) => (
                    <th
                      key={header.id}
                      className="px-4 py-2 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-secondary)] whitespace-nowrap"
                    >
                      {header.isPlaceholder
                        ? null
                        : flexRender(header.column.columnDef.header, header.getContext())}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]/70">
              {table.getRowModel().rows.map((row) => {
                const isSelected = diffOpen && row.original.id === selectedCaseId;
                return (
                  <tr
                    key={row.id}
                    onClick={() => {
                      setSelectedCaseId(row.original.id);
                      setDiffOpen(true);
                    }}
                    className={`cursor-pointer transition-colors ${
                      isSelected
                        ? 'bg-[var(--accent-primary-soft)]/70'
                        : 'hover:bg-[var(--bg-elevated)]/50'
                    }`}
                  >
                    {row.getVisibleCells().map((cell) => (
                      <td key={cell.id} className="px-4 py-2.5 whitespace-nowrap">
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    ))}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
