import { useState } from 'react';
import { AlertTriangle, CheckCircle2, Loader2, ShieldAlert, Sparkles } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { TnrInterruptPayload, ToolTraceStep, Verdict } from '@/ag-ui';
import { Badge, Button, Card } from '@/design-system';
import {
  approveTnrProposal,
  executeTnrAction,
  formatPercent,
  type ApiSource,
  type TnrActionMode,
  type TnrActionResponse,
} from '@/shared';

export interface RightHarnessPanelProps {
  incidentId?: string;
  verdict: Verdict | null | undefined;
  toolTrace: ToolTraceStep[];
  eventCount: number;
  interrupt: TnrInterruptPayload;
  dataMode?: ApiSource;
  onSelectEvidence: (id: string) => void;
  onDataSourceChange?: (source: ApiSource) => void;
}

type HitlDecision = 'pending' | 'approved' | 'dry_run' | 'rejected' | 'simulated' | 'failed';

export function RightHarnessPanel({
  incidentId = 'INC-2041',
  verdict,
  toolTrace,
  eventCount,
  interrupt,
  dataMode = 'demo',
  onSelectEvidence,
  onDataSourceChange,
}: RightHarnessPanelProps) {
  const { t, i18n } = useTranslation();
  const [decision, setDecision] = useState<HitlDecision>('pending');
  const [submitting, setSubmitting] = useState(false);
  const [tnrResult, setTnrResult] = useState<TnrActionResponse | null>(null);
  const [tnrSource, setTnrSource] = useState<ApiSource>('demo');
  const [tnrError, setTnrError] = useState<string | null>(null);

  const handleTnrAction = async (mode: TnrActionMode) => {
    setSubmitting(true);
    setTnrError(null);
    try {
      const demoMode = dataMode === 'demo';
      let approvalToken: string | undefined;

      // Two-step HITL approval flow in live mode: request single-use approvalToken before execution.
      if (!demoMode && mode === 'approve') {
        const approvalRes = await approveTnrProposal(
          incidentId,
          {
            txnId: interrupt.txn_id,
            capability: interrupt.action,
            targetVersion: interrupt.target,
          },
          undefined,
          { demoMode: false },
        );
        if (!approvalRes.ok) {
          setTnrError(approvalRes.error);
          return;
        }
        approvalToken = approvalRes.data.approvalToken;
      }

      const result = await executeTnrAction(
        incidentId,
        {
          action: interrupt.action,
          target: interrupt.target,
          mode,
          txnId: interrupt.txn_id,
          approvalToken,
          idempotencyKey: interrupt.idempotency_key,
          snapshotId: interrupt.snapshot_id,
          observationWindowSec: interrupt.observation_window_sec,
        },
        undefined,
        { demoMode },
      );

      if (!result.ok) {
        // Never overwrite prior state with fake approval on live write failure.
        setTnrError(result.error);
        return;
      }

      setTnrResult(result.data);
      setTnrSource(result.source);
      setDecision(result.data.status);
      onDataSourceChange?.(result.source);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <aside className="flex flex-col h-full border-l border-[var(--border-subtle)] bg-[var(--bg-surface)] overflow-hidden">
      <div className="flex-1 overflow-y-auto p-3 space-y-3">
        {/* 1) Root-Cause Verdict */}
        <Card className="p-3 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 min-w-0">
              <Sparkles className="w-3.5 h-3.5 text-[var(--accent-primary)] shrink-0" />
              <span className="text-xs font-semibold truncate">{t('investigate.verdictTitle')}</span>
            </div>
            {verdict && (
              <Badge tone="healthy" mono>
                {formatPercent(verdict.confidence, i18n.language, 0)}
              </Badge>
            )}
          </div>

          <p className="text-xs leading-relaxed text-[var(--text-primary)] m-0">
            {verdict?.summary ?? 'Synthesizing evidence stream…'}
          </p>

          <div className="flex flex-wrap gap-1.5 pt-0.5">
            <Badge tone="accent" mono onClick={() => onSelectEvidence('ev-91a2')}>
              ev-91a2
            </Badge>
            <Badge tone="warning" mono>
              sop@v3#2.1
            </Badge>
            {typeof verdict?.paveScore === 'number' && (
              <Badge tone="neutral" mono>
                {t('investigate.paveScore', { score: verdict.paveScore.toFixed(2) })}
              </Badge>
            )}
            {verdict?.degradedMode && (
              <Badge tone="warning">{t('investigate.verdictDegraded')}</Badge>
            )}
          </div>
        </Card>

        {/* 2) Multi-Agent AG-UI Trace */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
              {t('investigate.traceTitle')}
            </span>
            <span className="font-mono text-[10px] text-[var(--text-secondary)] tabular-nums">
              {t('investigate.eventsProcessed', { count: eventCount })}
            </span>
          </div>

          <div className="space-y-1.5">
            {toolTrace.map((step) => (
              <div
                key={step.id}
                className="flex items-center justify-between gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 px-2.5 py-1.5"
              >
                <div className="flex items-center gap-1.5 min-w-0">
                  {step.status === 'completed' ? (
                    <CheckCircle2 className="w-3.5 h-3.5 text-[var(--status-healthy)] shrink-0" />
                  ) : (
                    <Loader2 className="w-3.5 h-3.5 text-[var(--status-warning)] animate-spin shrink-0" />
                  )}
                  <span className="font-mono text-[11px] text-[var(--text-primary)] truncate">
                    {step.name}
                  </span>
                </div>
                {step.durationMs !== undefined && (
                  <span className="font-mono text-[10px] text-[var(--text-secondary)] shrink-0 tabular-nums">
                    {(step.durationMs / 1000).toFixed(1)}s
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 3) Pinned HITL + STRATUS TNR Approval Card */}
      <div className="p-3 border-t border-[var(--border-subtle)] bg-[var(--bg-elevated)]/70">
        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 space-y-2.5 shadow-sm">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 min-w-0">
              <ShieldAlert className="w-4 h-4 text-[var(--status-warning)] shrink-0" />
              <span className="text-xs font-semibold truncate">{t('investigate.hitlTitle')}</span>
            </div>
            <Badge tone="warning" mono>
              {t('investigate.hitlWindow', {
                seconds: interrupt.observation_window_sec ?? 180,
              })}
            </Badge>
          </div>

          <div className="space-y-1 text-[11px]">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[var(--text-secondary)]">{t('investigate.hitlTarget')}</span>
              <span className="font-mono font-medium text-[var(--text-primary)] truncate">
                {interrupt.target}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[var(--text-secondary)]">{t('investigate.hitlContract')}</span>
              <span className="font-mono text-[var(--status-healthy)]">5xx &lt; 1% · PG &lt; 80%</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[var(--text-secondary)]">{t('investigate.hitlSnapshot')}</span>
              <span className="font-mono text-[var(--text-secondary)] truncate">
                {interrupt.snapshot_id ?? 'snap_auto'}
              </span>
            </div>
          </div>

          {tnrError && (
            <div
              role="alert"
              data-testid="tnr-error-banner"
              className="rounded px-2 py-1.5 text-[11px] font-medium bg-[var(--status-critical-soft)] text-[var(--status-critical)] flex items-start gap-1.5"
            >
              <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
              <span>{t('investigate.hitlRequestFailed', { error: tnrError })}</span>
            </div>
          )}

          {decision !== 'pending' && (
            <div
              data-testid="tnr-decision-feedback"
              className={`rounded px-2 py-1.5 text-[11px] font-medium space-y-1 ${
                decision === 'approved'
                  ? 'bg-[var(--status-healthy-soft)] text-[var(--status-healthy)]'
                  : decision === 'simulated'
                    ? 'bg-[var(--status-warning-soft,var(--accent-primary-soft))] text-[var(--status-warning)]'
                    : decision === 'dry_run'
                      ? 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)]'
                      : 'bg-[var(--status-critical-soft)] text-[var(--status-critical)]'
              }`}
            >
              <div className="flex items-center justify-between gap-1.5">
                <span>
                  {decision === 'approved'
                    ? t('investigate.hitlApprovedState')
                    : decision === 'simulated'
                      ? tnrSource === 'live' && tnrResult?.incidentMitigated === false
                        ? t('investigate.hitlSimulatedNotMitigated')
                        : t('investigate.hitlSimulatedState')
                      : decision === 'dry_run'
                        ? t('investigate.hitlDryRunState')
                        : decision === 'failed'
                          ? t('investigate.hitlFailedState')
                          : t('investigate.hitlRejectedState')}
                </span>
                {(tnrSource === 'demo' || tnrResult?.simulated) && (
                  <Badge tone="warning" mono>
                    {t('investigate.hitlOfflineSim')}
                  </Badge>
                )}
              </div>
              {tnrResult && tnrResult.invariants.length > 0 && (
                <div className="flex flex-wrap items-center gap-1 pt-0.5">
                  {tnrResult.invariantsVerified && (
                    <Badge tone="healthy" mono>
                      {t('investigate.hitlInvariantsOk')}
                    </Badge>
                  )}
                  {tnrResult.rollbackReady && (
                    <Badge tone="accent" mono>
                      {t('investigate.hitlRollbackReady')}
                    </Badge>
                  )}
                </div>
              )}
            </div>
          )}

          <div className="flex items-center gap-1.5">
            <Button
              variant="primary"
              size="sm"
              className="flex-1"
              disabled={submitting}
              onClick={() => void handleTnrAction('approve')}
            >
              {submitting ? t('investigate.hitlSubmitting') : t('investigate.hitlApprove')}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              className="flex-1"
              disabled={submitting}
              onClick={() => void handleTnrAction('dry_run')}
            >
              {t('investigate.hitlDryRun')}
            </Button>
            <Button
              variant="ghost"
              size="sm"
              disabled={submitting}
              onClick={() => void handleTnrAction('reject')}
            >
              {t('investigate.hitlReject')}
            </Button>
          </div>
        </div>
      </div>
    </aside>
  );
}
