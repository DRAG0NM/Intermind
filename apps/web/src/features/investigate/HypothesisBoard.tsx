import { CheckCircle2, HelpCircle, Loader2, XCircle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { Hypothesis } from '@/ag-ui';
import { Badge, Card } from '@/design-system';
import { formatPercent } from '@/shared';

export interface HypothesisBoardProps {
  hypotheses: Hypothesis[];
  onSelectEvidence: (evidenceId: string) => void;
}

export function HypothesisBoard({ hypotheses, onSelectEvidence }: HypothesisBoardProps) {
  const { t, i18n } = useTranslation();

  const statusMeta = (status: Hypothesis['status']) => {
    switch (status) {
      case 'supported':
        return {
          tone: 'healthy' as const,
          label: t('investigate.hypothesisSupported'),
          icon: <CheckCircle2 className="w-3.5 h-3.5 text-[var(--status-healthy)] shrink-0" />,
        };
      case 'falsified':
        return {
          tone: 'neutral' as const,
          label: t('investigate.hypothesisFalsified'),
          icon: <XCircle className="w-3.5 h-3.5 text-[var(--text-secondary)] shrink-0" />,
        };
      case 'testing':
        return {
          tone: 'warning' as const,
          label: t('investigate.hypothesisTesting'),
          icon: <Loader2 className="w-3.5 h-3.5 text-[var(--status-warning)] animate-spin shrink-0" />,
        };
      default:
        return {
          tone: 'accent' as const,
          label: t('investigate.hypothesisProposed'),
          icon: <HelpCircle className="w-3.5 h-3.5 text-[var(--text-secondary)] shrink-0" />,
        };
    }
  };

  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 p-3">
      {hypotheses.map((h) => {
        const meta = statusMeta(h.status);
        return (
          <Card
            key={h.id}
            elevated={h.status === 'falsified'}
            className={`p-2.5 flex flex-col gap-2 ${
              h.status === 'supported' ? 'border-[var(--status-healthy)]/60' : ''
            }`}
          >
            <div className="flex items-center justify-between gap-1.5">
              <div className="flex items-center gap-1.5 min-w-0">
                {meta.icon}
                <span className="font-mono text-xs font-semibold">{h.id}</span>
              </div>
              <Badge tone={meta.tone}>{meta.label}</Badge>
            </div>

            <p className="text-xs leading-snug text-[var(--text-primary)] m-0">{h.title}</p>

            <div className="mt-auto space-y-1.5">
              <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
                <span className="tabular-nums">
                  {t('investigate.confidence', {
                    value: formatPercent(h.confidence, i18n.language, 0),
                  })}
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-[var(--bg-elevated)] overflow-hidden">
                <div
                  className="h-full rounded-full transition-all duration-300"
                  style={{
                    width: `${Math.round(h.confidence * 100)}%`,
                    backgroundColor:
                      h.status === 'supported'
                        ? 'var(--status-healthy)'
                        : h.status === 'testing'
                          ? 'var(--status-warning)'
                          : 'var(--text-secondary)',
                  }}
                />
              </div>
              <div className="flex flex-wrap gap-1 pt-0.5">
                {h.evidenceIds?.map((ev) => (
                  <Badge
                    key={ev}
                    tone="accent"
                    mono
                    onClick={() => onSelectEvidence(ev)}
                  >
                    {ev}
                  </Badge>
                ))}
                {h.sopRefs?.map((sop) => (
                  <Badge key={sop} tone="warning" mono>
                    {sop}
                  </Badge>
                ))}
              </div>
            </div>
          </Card>
        );
      })}
    </div>
  );
}
