import type { ReactNode } from 'react';
import { cn } from '@/shared';

export type BadgeTone = 'neutral' | 'accent' | 'critical' | 'warning' | 'healthy';

export interface BadgeProps {
  tone?: BadgeTone;
  children: ReactNode;
  className?: string;
  mono?: boolean;
  onClick?: () => void;
  title?: string;
  'data-testid'?: string;
  'data-status'?: string;
}

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral: 'bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-subtle)]',
  accent: 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)] border-[var(--accent-primary)]/40',
  critical: 'bg-[var(--status-critical-soft)] text-[var(--status-critical)] border-[var(--status-critical)]/30',
  warning: 'bg-[var(--status-warning-soft)] text-[var(--status-warning)] border-[var(--status-warning)]/30',
  healthy: 'bg-[var(--status-healthy-soft)] text-[var(--status-healthy)] border-[var(--status-healthy)]/30',
};

export function Badge({
  tone = 'neutral',
  children,
  className,
  mono = false,
  onClick,
  title,
  'data-testid': testId,
  'data-status': dataStatus,
}: BadgeProps) {
  const classes = cn(
    'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium leading-tight whitespace-nowrap shrink-0',
    mono && 'font-mono',
    TONE_CLASSES[tone],
    onClick && 'cursor-pointer hover:brightness-95 transition-all',
    className,
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className={classes}
        title={title}
        data-testid={testId}
        data-status={dataStatus}
      >
        {children}
      </button>
    );
  }

  return (
    <span className={classes} title={title} data-testid={testId} data-status={dataStatus}>
      {children}
    </span>
  );
}
