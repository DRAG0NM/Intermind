import { Inbox } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Card } from '@/design-system';

export function InboxView() {
  const { t } = useTranslation();
  return (
    <div className="h-full overflow-y-auto p-6 bg-[var(--bg-canvas)]">
      <Card className="max-w-3xl p-6 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Inbox className="w-5 h-5 text-[var(--accent-primary)]" />
            <h1 className="text-base font-semibold m-0">{t('shells.inboxTitle')}</h1>
          </div>
          <Badge tone="neutral">{t('shells.phaseBadge')}</Badge>
        </div>
        <p className="text-xs text-[var(--text-secondary)] m-0">{t('shells.inboxDesc')}</p>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-2">
          <div className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 p-3">
            <div className="font-mono text-xs font-semibold">INC-2041</div>
            <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">checkout-api · 12 alerts</div>
          </div>
          <div className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 p-3">
            <div className="font-mono text-xs font-semibold">INC-2039</div>
            <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">orders-replica-02 · 4 alerts</div>
          </div>
          <div className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 p-3">
            <div className="font-mono text-xs font-semibold">INC-2035</div>
            <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">redis-session · 3 alerts</div>
          </div>
        </div>
      </Card>
    </div>
  );
}
