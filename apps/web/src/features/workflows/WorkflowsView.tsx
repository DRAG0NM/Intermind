import { Zap } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Card } from '@/design-system';

export function WorkflowsView() {
  const { t } = useTranslation();
  return (
    <div className="h-full overflow-y-auto p-6 bg-[var(--bg-canvas)]">
      <Card className="max-w-3xl p-6 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Zap className="w-5 h-5 text-[var(--accent-primary)]" />
            <h1 className="text-base font-semibold m-0">{t('shells.workflowsTitle')}</h1>
          </div>
          <Badge tone="neutral">{t('shells.phaseBadge')}</Badge>
        </div>
        <p className="text-xs text-[var(--text-secondary)] m-0">{t('shells.workflowsDesc')}</p>
        <div className="rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 font-mono text-[11px] text-[var(--text-secondary)]">
          workflows/checkout-502-triage.yaml · guard-policy@2.2 · TNR enforced
        </div>
      </Card>
    </div>
  );
}
