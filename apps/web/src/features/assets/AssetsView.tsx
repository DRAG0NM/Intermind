import { Server } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Card } from '@/design-system';

export function AssetsView() {
  const { t } = useTranslation();
  return (
    <div className="h-full overflow-y-auto p-6 bg-[var(--bg-canvas)]">
      <Card className="max-w-3xl p-6 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Server className="w-5 h-5 text-[var(--accent-primary)]" />
            <h1 className="text-base font-semibold m-0">{t('shells.assetsTitle')}</h1>
          </div>
          <Badge tone="healthy" mono>
            ALPN intermind-tunnel/1
          </Badge>
        </div>
        <p className="text-xs text-[var(--text-secondary)] m-0">{t('shells.assetsDesc')}</p>
        <div className="flex flex-wrap gap-2 pt-1">
          <Badge tone="healthy" mono>quinn ↔ quic-go · 3/3 online</Badge>
          <Badge tone="neutral" mono>yamux fallback ready</Badge>
          <Badge tone="neutral">{t('shells.phaseBadge')}</Badge>
        </div>
      </Card>
    </div>
  );
}
