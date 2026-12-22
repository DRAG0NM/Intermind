import { Terminal } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Card } from '@/design-system';

export function ConsolesView() {
  const { t } = useTranslation();
  return (
    <div className="h-full overflow-y-auto p-6 bg-[var(--bg-canvas)]">
      <Card className="max-w-3xl p-6 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="w-5 h-5 text-[var(--accent-primary)]" />
            <h1 className="text-base font-semibold m-0">{t('shells.consolesTitle')}</h1>
          </div>
          <Badge tone="healthy" mono>
            AST Guard · Strict Read-Only
          </Badge>
        </div>
        <p className="text-xs text-[var(--text-secondary)] m-0">{t('shells.consolesDesc')}</p>
        <div className="rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 font-mono text-[11px] text-[var(--text-secondary)]">
          SQL allowed: SELECT · EXPLAIN · SHOW (max LIMIT 500) · Shell: brush-parser allowlist
        </div>
      </Card>
    </div>
  );
}
