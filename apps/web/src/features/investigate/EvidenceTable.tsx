import { useEffect, useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { useTranslation } from 'react-i18next';
import { Badge } from '@/design-system';
import { formatTimestamp } from '@/shared';
import { EVIDENCE_RECORDS, type EvidenceRecord } from './data';

export interface EvidenceTableProps {
  highlightedEvidenceId: string | null;
  onSelectEvidence: (id: string) => void;
}

const ROW_HEIGHT = 36;

export function EvidenceTable({ highlightedEvidenceId, onSelectEvidence }: EvidenceTableProps) {
  const { t, i18n } = useTranslation();
  const [filter, setFilter] = useState('');
  const parentRef = useRef<HTMLDivElement>(null);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return EVIDENCE_RECORDS;
    return EVIDENCE_RECORDS.filter(
      (r) =>
        r.id.toLowerCase().includes(q) ||
        r.entity.toLowerCase().includes(q) ||
        r.summary.toLowerCase().includes(q) ||
        r.source.toLowerCase().includes(q),
    );
  }, [filter]);

  const virtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 8,
  });

  useEffect(() => {
    if (!highlightedEvidenceId) return;
    const idx = filtered.findIndex((r) => r.id === highlightedEvidenceId);
    if (idx >= 0) {
      virtualizer.scrollToIndex(idx, { align: 'center' });
    }
  }, [highlightedEvidenceId, filtered, virtualizer]);

  const severityTone = (s: EvidenceRecord['severity']) =>
    s === 'critical' ? 'critical' : s === 'warning' ? 'warning' : 'neutral';

  return (
    <div className="flex flex-col h-full min-h-[210px]">
      <div className="flex items-center justify-between gap-2 px-3 py-1.5 border-b border-[var(--border-subtle)]">
        <input
          type="text"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder={t('investigate.evidenceSearch')}
          className="h-6 w-full max-w-[280px] rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-secondary)] outline-none focus:border-[var(--accent-primary)]"
        />
        <span className="text-[11px] text-[var(--text-secondary)] whitespace-nowrap shrink-0 tabular-nums">
          {t('investigate.evidenceRows', { count: filtered.length })}
        </span>
      </div>

      {/* Header */}
      <div className="grid grid-cols-[78px_86px_74px_118px_1fr] gap-2 px-3 py-1 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-secondary)] border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40">
        <span>{t('investigate.evidenceColId')}</span>
        <span>{t('investigate.evidenceColTime')}</span>
        <span>{t('investigate.evidenceColSeverity')}</span>
        <span>{t('investigate.evidenceColEntity')}</span>
        <span>{t('investigate.evidenceColSummary')}</span>
      </div>

      {/* Virtualized body */}
      <div
        ref={parentRef}
        data-testid="evidence-virtual-scroll"
        className="flex-1 overflow-auto max-h-[220px]"
      >
        <div
          style={{
            height: `${virtualizer.getTotalSize()}px`,
            width: '100%',
            position: 'relative',
          }}
        >
          {virtualizer.getVirtualItems().map((virtualRow) => {
            const row = filtered[virtualRow.index];
            const isHighlighted = highlightedEvidenceId === row.id;
            return (
              <button
                type="button"
                key={row.id}
                onClick={() => onSelectEvidence(row.id)}
                style={{
                  position: 'absolute',
                  top: 0,
                  left: 0,
                  width: '100%',
                  height: `${virtualRow.size}px`,
                  transform: `translateY(${virtualRow.start}px)`,
                }}
                className={`grid grid-cols-[78px_86px_74px_118px_1fr] items-center gap-2 px-3 text-left text-xs border-b border-[var(--border-subtle)]/60 transition-colors cursor-pointer ${
                  isHighlighted
                    ? 'bg-[var(--accent-primary-soft)]'
                    : 'hover:bg-[var(--bg-elevated)]/60'
                }`}
              >
                <span className="font-mono text-[11px] font-medium text-[var(--text-primary)] truncate">
                  {row.id}
                </span>
                <span className="font-mono text-[11px] text-[var(--text-secondary)] tabular-nums truncate">
                  {formatTimestamp(row.time, i18n.language)}
                </span>
                <div>
                  <Badge tone={severityTone(row.severity)}>{row.severity}</Badge>
                </div>
                <span className="font-mono text-[11px] text-[var(--text-primary)] truncate">
                  {row.entity}
                </span>
                <span className="text-[11px] text-[var(--text-secondary)] truncate">
                  {row.summary}
                </span>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
