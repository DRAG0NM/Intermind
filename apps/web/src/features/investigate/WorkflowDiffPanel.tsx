import { CheckCircle2, Clock } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { DEPLOYMENT_DIFF_LINES, WORKFLOW_STEPS } from './data';

export function WorkflowDiffPanel() {
  const { t } = useTranslation();

  return (
    <div className="grid grid-cols-1 lg:grid-cols-[260px_1fr] gap-3 p-3">
      {/* Workflow steps */}
      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-2.5">
        <div className="text-[11px] font-semibold text-[var(--text-secondary)] mb-2">
          {t('investigate.workflowTitle')}
        </div>
        <ol className="space-y-1.5 list-none m-0 p-0">
          {WORKFLOW_STEPS.map((step) => (
            <li
              key={step.id}
              className="flex items-center justify-between gap-2 rounded px-2 py-1 text-xs bg-[var(--bg-surface)] border border-[var(--border-subtle)]"
            >
              <div className="flex items-center gap-1.5 min-w-0">
                {step.status === 'done' ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-[var(--status-healthy)] shrink-0" />
                ) : (
                  <Clock className="w-3.5 h-3.5 text-[var(--status-warning)] shrink-0" />
                )}
                <span className="font-mono text-[11px] truncate">{step.name}</span>
              </div>
              <span className="font-mono text-[10px] text-[var(--text-secondary)] shrink-0 tabular-nums">
                {step.duration}
              </span>
            </li>
          ))}
        </ol>
      </div>

      {/* Unified YAML diff */}
      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] overflow-hidden">
        <div className="px-2.5 py-1.5 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 text-[11px] font-semibold text-[var(--text-secondary)]">
          {t('investigate.workflowDiffTitle')}
        </div>
        <pre className="m-0 p-2 font-mono text-[11px] leading-relaxed overflow-x-auto max-h-[200px]">
          {DEPLOYMENT_DIFF_LINES.map((line, i) => (
            <div
              key={i}
              className={
                line.type === 'del'
                  ? 'bg-[var(--status-critical-soft)] text-[var(--status-critical)] px-1.5 rounded-sm'
                  : line.type === 'add'
                    ? 'bg-[var(--status-healthy-soft)] text-[var(--status-healthy)] px-1.5 rounded-sm'
                    : 'text-[var(--text-primary)] px-1.5'
              }
            >
              {line.text}
            </div>
          ))}
        </pre>
      </div>
    </div>
  );
}
