import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Loader2, ShieldAlert, Sparkles } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { TnrInterruptPayload, ToolTraceStep, Verdict } from '@/ag-ui';
import { Badge, Button, Card } from '@/design-system';
import {
  approveTnrProposal,
  createTnrProposal,
  executeTnrAction,
  formatPercent,
  type ApiSource,
  type TnrActionMode,
  type TnrActionResponse,
  type TnrProposalResponse,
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
  const [pendingProposal, setPendingProposal] = useState<TnrProposalResponse | null>(null);
  const [approverToken, setApproverToken] = useState('');

  useEffect(() => {
    setPendingProposal(null);
    setApproverToken('');
    setTnrError(null);
  }, [incidentId, interrupt.txn_id]);

  // Step 1 (live mode): create a server-tracked TNR proposal before approval (H3-08).
  const handleCreateProposal = async () => {
    setSubmitting(true);
    setTnrError(null);
    try {
      const proposalRes = await createTnrProposal(
        incidentId,
        {
          txnId: interrupt.txn_id,
          capability: interrupt.action,
          targetVersion: interrupt.target,
        },
        undefined,
        { demoMode: false },
      );
      if (!proposalRes.ok) {
        setTnrError(proposalRes.error);
        return;
      }
      setPendingProposal(proposalRes.data);
      setTnrSource(proposalRes.source);
      onDataSourceChange?.(proposalRes.source);
    } finally {
      setSubmitting(false);
    }
  };

  // Step 2 (live mode) or single-step demo/dry-run/reject execution.
  const handleTnrAction = async (mode: TnrActionMode) => {
    setSubmitting(true);
    setTnrError(null);
    try {
      const demoMode = dataMode === 'demo';
      let approvalToken: string | undefined;
      let effectiveTxnId = interrupt.txn_id;

      if (mode === 'reject') {
        setPendingProposal(null);
        setApproverToken('');
      }

      // Live approve requires an existing proposal created via /tnr/proposals first (H3-08).
      if (!demoMode && mode === 'approve') {
        let activeProposal = pendingProposal;
        if (!activeProposal) {
          const proposalRes = await createTnrProposal(
            incidentId,
            {
              txnId: interrupt.txn_id,
              capability: interrupt.action,
              targetVersion: interrupt.target,
            },
            undefined,
            { demoMode: false },
          );
          if (!proposalRes.ok) {
            setTnrError(proposalRes.error);
            return;
          }
          activeProposal = proposalRes.data;
          setPendingProposal(activeProposal);
        }

        effectiveTxnId = activeProposal.txnId;
        const overrideToken = approverToken.trim() || undefined;
        const approvalRes = await approveTnrProposal(
          incidentId,
          {
            txnId: activeProposal.txnId,
            proposalId: activeProposal.proposalId,
            capability: activeProposal.capability,
            targetVersion: activeProposal.targetVersion,
          },
          undefined,
          {
            demoMode: false,
            ...(overrideToken ? { authToken: overrideToken } : {}),
          },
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
          txnId: effectiveTxnId,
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

      if (mode === 'approve') {
        setPendingProposal(null);
        setApproverToken('');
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

          {pendingProposal && dataMode === 'live' && (
            <div
              data-testid="tnr-proposal-pending"
              className="rounded border border-[var(--status-warning)]/40 bg-[var(--status-warning-soft,var(--accent-primary-soft))]/40 p-2 space-y-1.5 text-[11px]"
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="font-medium text-[var(--text-primary)]">
                  {t('investigate.hitlProposalPending', { id: pendingProposal.proposalId })}
                </span>
                <Badge tone="warning" mono data-testid="tnr-proposal-id">
                  {pendingProposal.proposalId}
                </Badge>
              </div>
              <label className="block space-y-1">
                <span className="text-[10px] text-[var(--text-secondary)]">
                  {t('investigate.hitlApproverTokenLabel')}
                </span>
                <input
                  type="password"
                  data-testid="tnr-approver-token-input"
                  value={approverToken}
                  onChange={(e) => setApproverToken(e.target.value)}
                  placeholder={t('investigate.hitlApproverTokenPlaceholder')}
                  autoComplete="off"
                  className="w-full h-7 px-2 rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] font-mono text-[11px] text-[var(--text-primary)] outline-none focus:border-[var(--accent-primary)]"
                />
              </label>
              <div className="flex justify-end">
                <Button
                  variant="ghost"
                  size="xs"
                  data-testid="tnr-cancel-proposal-btn"
                  disabled={submitting}
                  onClick={() => {
                    setPendingProposal(null);
                    setApproverToken('');
                    setTnrError(null);
                  }}
                >
                  {t('investigate.hitlCancelProposal')}
                </Button>
              </div>
            </div>
          )}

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
            {dataMode === 'live' && !pendingProposal ? (
              <Button
                variant="primary"
                size="sm"
                className="flex-1"
                data-testid="tnr-propose-btn"
                disabled={submitting}
                onClick={() => void handleCreateProposal()}
              >
                {submitting ? t('investigate.hitlSubmitting') : t('investigate.hitlPropose')}
              </Button>
            ) : (
              <Button
                variant="primary"
                size="sm"
                className="flex-1"
                data-testid="tnr-approve-execute-btn"
                disabled={submitting}
                onClick={() => void handleTnrAction('approve')}
              >
                {submitting ? t('investigate.hitlSubmitting') : t('investigate.hitlApprove')}
              </Button>
            )}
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
