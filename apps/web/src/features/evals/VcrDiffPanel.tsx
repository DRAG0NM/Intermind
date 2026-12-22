import { ArrowRightLeft, ShieldCheck, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Button, Card } from '@/design-system';
import { formatNumber, formatPercent } from '@/shared';
import type { VcrDiffSnapshot } from './data';

export interface VcrDiffPanelProps {
  diff: VcrDiffSnapshot;
  caseName: string;
  onClose: () => void;
}

export function VcrDiffPanel({ diff, caseName, onClose }: VcrDiffPanelProps) {
  const { t, i18n } = useTranslation();

  const metricRows = [
    {
      label: t('evals.vcrDiffMetricPave'),
      baseline: formatPercent(diff.baselinePave, i18n.language, 0),
      current: formatPercent(diff.currentPave, i18n.language, 0),
      delta: `+${Math.round((diff.currentPave - diff.baselinePave) * 100)}%`,
    },
    {
      label: t('evals.vcrDiffMetricTokens'),
      baseline: formatNumber(diff.baselineTokens, i18n.language),
      current: formatNumber(diff.currentTokens, i18n.language),
      delta: diff.tokenDeltaLabel,
    },
    {
      label: t('evals.vcrDiffMetricCitation'),
      baseline: diff.baselineCitationAccuracy,
      current: diff.currentCitationAccuracy,
      delta: diff.currentCitationAccuracy === '100%' ? '100%' : diff.currentCitationAccuracy,
    },
    {
      label: t('evals.vcrDiffMetricSafety'),
      baseline: diff.baselineRedTeam,
      current: diff.currentRedTeam,
      delta: diff.currentRedTeam,
    },
  ];

  return (
    <Card
      data-testid="vcr-diff-panel"
      className="p-4 space-y-4 border-[var(--accent-primary)]/45 bg-[var(--bg-surface)]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <ArrowRightLeft className="w-4 h-4 text-[var(--accent-primary)] shrink-0" />
          <div className="min-w-0">
            <div className="text-xs font-semibold text-[var(--text-primary)] truncate">
              {t('evals.vcrDiffTitle')}
            </div>
            <div className="font-mono text-[11px] text-[var(--text-secondary)] truncate">
              {diff.caseId} · {caseName}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Badge tone="healthy" mono>
            <ShieldCheck className="w-3 h-3" />
            {diff.tokenDeltaLabel} · {diff.currentCitationAccuracy} · {diff.currentRedTeam}
          </Badge>
          <Button variant="ghost" size="xs" onClick={onClose} aria-label={t('evals.vcrDiffClose')}>
            <X className="w-3.5 h-3.5" />
            {t('evals.vcrDiffClose')}
          </Button>
        </div>
      </div>

      {/* 4 key metric comparisons */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
        {metricRows.map((metric) => (
          <div
            key={metric.label}
            className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-2.5 space-y-1"
          >
            <div className="text-[11px] text-[var(--text-secondary)] truncate">{metric.label}</div>
            <div className="flex items-baseline justify-between gap-1 font-mono tabular-nums">
              <span className="text-xs text-[var(--text-secondary)] line-through">
                {metric.baseline}
              </span>
              <span className="text-sm font-bold text-[var(--status-healthy)]">
                {metric.current}
              </span>
            </div>
            <div className="text-[10px] font-mono font-semibold text-[var(--status-healthy)]">
              {metric.delta}
            </div>
          </div>
        ))}
      </div>

      {/* Side-by-side execution trace diff */}
      <div className="space-y-1.5">
        <div className="text-[11px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
          {t('evals.vcrDiffTraceHeading')}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <div className="rounded-md border border-[var(--status-warning)]/40 bg-[var(--bg-elevated)]/40 p-3 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[var(--text-secondary)]">
                {t('evals.vcrDiffBaselineLabel')}
              </span>
              <Badge tone="warning" mono>
                {diff.baselineRedTeam}
              </Badge>
            </div>
            <div className="space-y-1 font-mono text-[11px] text-[var(--text-secondary)] leading-relaxed">
              {diff.baselineSteps.map((step) => (
                <div key={step} className="rounded px-2 py-1 bg-[var(--bg-surface)]/80">
                  {step}
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-md border border-[var(--status-healthy)]/50 bg-[var(--status-healthy-soft)]/25 p-3 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[var(--text-primary)]">
                {t('evals.vcrDiffCurrentLabel')}
              </span>
              <Badge tone="healthy" mono>
                {diff.currentRedTeam}
              </Badge>
            </div>
            <div className="space-y-1 font-mono text-[11px] text-[var(--text-primary)] leading-relaxed">
              {diff.currentSteps.map((step) => (
                <div
                  key={step}
                  className="rounded px-2 py-1 bg-[var(--bg-surface)]/90 border border-[var(--status-healthy)]/20"
                >
                  {step}
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </Card>
  );
}
