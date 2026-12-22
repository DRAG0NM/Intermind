import { Shield } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Card } from '@/design-system';

export function AuditView() {
  const { t } = useTranslation();
  return (
    <div className="h-full overflow-y-auto p-6 bg-[var(--bg-canvas)]">
      <Card className="max-w-3xl p-6 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Shield className="w-5 h-5 text-[var(--accent-primary)]" />
            <h1 className="text-base font-semibold m-0">{t('shells.auditTitle')}</h1>
          </div>
          <Badge tone="neutral">{t('shells.phaseBadge')}</Badge>
        </div>
        <p className="text-xs text-[var(--text-secondary)] m-0">{t('shells.auditDesc')}</p>
        <div className="flex flex-wrap gap-2 pt-1">
          <Badge tone="healthy" mono>Biscuit Ed25519 · verified</Badge>
          <Badge tone="warning" mono>Budget circuit breaker: $50/day</Badge>
          <Badge tone="neutral" mono>Legal Hold: 0 active</Badge>
        </div>
      </Card>
    </div>
  );
}
