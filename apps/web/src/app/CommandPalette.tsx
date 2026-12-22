import { useEffect, useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge } from '@/design-system';
import type { IncidentSummary, NavRouteId } from '@/shared';
import { ALL_NAV_ITEMS } from './navConfig';

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  incidents: IncidentSummary[];
  onNavigate: (route: NavRouteId) => void;
  onSelectIncident: (id: string) => void;
}

export function CommandPalette({
  open,
  onClose,
  incidents,
  onNavigate,
  onSelectIncident,
}: CommandPaletteProps) {
  const { t } = useTranslation();
  const [query, setQuery] = useState('');

  useEffect(() => {
    if (!open) {
      setQuery('');
      return;
    }
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [open, onClose]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    const navMatches = ALL_NAV_ITEMS.filter(
      (item) =>
        !q ||
        t(item.labelKey).toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q),
    );
    const incMatches = incidents.filter(
      (inc) =>
        !q ||
        inc.id.toLowerCase().includes(q) ||
        inc.title.toLowerCase().includes(q) ||
        inc.service.toLowerCase().includes(q),
    );
    return { navMatches, incMatches };
  }, [query, incidents, t]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/45 pt-[12vh] px-4"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={t('command.title')}
    >
      <div
        className="w-full max-w-lg rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 px-3 py-2.5 border-b border-[var(--border-subtle)]">
          <Search className="w-4 h-4 text-[var(--text-secondary)] shrink-0" />
          <input
            autoFocus
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('app.searchPlaceholder')}
            className="flex-1 bg-transparent text-xs text-[var(--text-primary)] placeholder:text-[var(--text-secondary)] outline-none"
          />
          <Badge tone="neutral" mono>
            {t('command.close')}
          </Badge>
        </div>

        <div className="max-h-[320px] overflow-y-auto p-2 space-y-2">
          {results.navMatches.length === 0 && results.incMatches.length === 0 && (
            <div className="py-6 text-center text-xs text-[var(--text-secondary)]">
              {t('command.empty')}
            </div>
          )}

          {results.navMatches.length > 0 && (
            <div className="space-y-0.5">
              {results.navMatches.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      onNavigate(item.id);
                      onClose();
                    }}
                    className="w-full flex items-center justify-between gap-2 rounded-md px-2.5 py-2 text-xs text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
                  >
                    <span className="flex items-center gap-2">
                      <Icon className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
                      {t(item.labelKey)}
                    </span>
                    <span className="text-[10px] text-[var(--text-secondary)]">
                      {t('command.hintNavigate')}
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          {results.incMatches.length > 0 && (
            <div className="space-y-0.5 pt-1 border-t border-[var(--border-subtle)]">
              {results.incMatches.map((inc) => (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => {
                    onSelectIncident(inc.id);
                    onNavigate('investigate');
                    onClose();
                  }}
                  className="w-full flex items-center justify-between gap-2 rounded-md px-2.5 py-2 text-xs text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <Badge tone={inc.severity === 'P1' ? 'critical' : 'warning'}>
                      {inc.severity}
                    </Badge>
                    <span className="font-mono font-semibold">{inc.id}</span>
                    <span className="text-[var(--text-secondary)] truncate">{inc.title}</span>
                  </span>
                  <span className="text-[10px] text-[var(--text-secondary)] shrink-0">
                    {t('command.hintIncident')}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
