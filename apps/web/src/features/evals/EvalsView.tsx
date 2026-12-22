import { useMemo } from 'react';
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from '@tanstack/react-table';
import { Award, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Card } from '@/design-system';
import { formatNumber, formatPercent } from '@/shared';
import { EVAL_CASES, HARNESS_CARD, type EvalCaseRow } from './data';

const columnHelper = createColumnHelper<EvalCaseRow>();

export function EvalsView() {
  const { t, i18n } = useTranslation();

  const columns = useMemo(
    () => [
      columnHelper.accessor('id', {
        header: () => 'ID',
        cell: (info) => <span className="font-mono text-xs font-semibold">{info.getValue()}</span>,
      }),
      columnHelper.accessor('name', {
        header: () => t('evals.colCase'),
        cell: (info) => <span className="text-xs text-[var(--text-primary)]">{info.getValue()}</span>,
      }),
      columnHelper.accessor('category', {
        header: () => t('evals.colCategory'),
        cell: (info) => <Badge tone="neutral">{info.getValue()}</Badge>,
      }),
      columnHelper.accessor('baseline', {
        header: () => t('evals.colBaseline'),
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)] tabular-nums">
            {formatPercent(info.getValue(), i18n.language, 0)}
          </span>
        ),
      }),
      columnHelper.accessor('current', {
        header: () => t('evals.colCurrent'),
        cell: (info) => (
          <span className="font-mono text-xs font-semibold text-[var(--text-primary)] tabular-nums">
            {formatPercent(info.getValue(), i18n.language, 0)}
          </span>
        ),
      }),
      columnHelper.display({
        id: 'delta',
        header: () => t('evals.colDelta'),
        cell: ({ row }) => {
          const diff = row.original.current - row.original.baseline;
          const sign = diff > 0 ? '+' : '';
          const color =
            diff > 0
              ? 'var(--status-healthy)'
              : diff < 0
                ? 'var(--status-warning)'
                : 'var(--text-secondary)';
          return (
            <span className="font-mono text-xs font-medium tabular-nums" style={{ color }}>
              {sign}
              {Math.round(diff * 100)}%
            </span>
          );
        },
      }),
      columnHelper.accessor('tokens', {
        header: () => t('evals.colTokens'),
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)] tabular-nums">
            {formatNumber(info.getValue(), i18n.language)}
          </span>
        ),
      }),
      columnHelper.accessor('status', {
        header: () => t('evals.colStatus'),
        cell: (info) => {
          const val = info.getValue();
          const tone = val === 'improved' ? 'healthy' : val === 'warn' ? 'warning' : 'neutral';
          const label =
            val === 'improved'
              ? t('evals.statusImproved')
              : val === 'warn'
                ? t('evals.statusWarn')
                : t('evals.statusPass');
          return <Badge tone={tone}>{label}</Badge>;
        },
      }),
    ],
    [t, i18n.language],
  );

  const table = useReactTable({
    data: EVAL_CASES,
    columns,
    getCoreRowModel: getCoreRowModel(),
  });

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4 bg-[var(--bg-canvas)]">
      <div>
        <h1 className="text-lg font-semibold text-[var(--text-primary)] m-0">
          {t('evals.title')}
        </h1>
        <p className="text-xs text-[var(--text-secondary)] mt-0.5 m-0">{t('evals.subtitle')}</p>
      </div>

      {/* HarnessCard Fingerprint */}
      <Card className="p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Award className="w-4 h-4 text-[var(--accent-primary)]" />
            <span className="text-xs font-semibold text-[var(--text-primary)]">
              {t('evals.fingerprintTitle')}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone="neutral" mono>
              {HARNESS_CARD.modelId}
            </Badge>
            <Badge tone="accent" mono>
              {HARNESS_CARD.promptVer}
            </Badge>
            <Badge tone="healthy" mono>
              <ShieldCheck className="w-3 h-3" />
              {HARNESS_CARD.guardPolicyVer}
            </Badge>
            <Badge tone="warning" mono>
              {HARNESS_CARD.memoryPolicyVer}
            </Badge>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
          {[
            {
              label: t('evals.metricPave'),
              value: formatPercent(HARNESS_CARD.paveCausalScore, i18n.language, 0),
              color: 'var(--status-healthy)',
            },
            {
              label: t('evals.metricCitation'),
              value: formatPercent(HARNESS_CARD.citationAccuracy, i18n.language, 1),
              color: 'var(--status-healthy)',
            },
            {
              label: t('evals.metricSecurity'),
              value: formatPercent(HARNESS_CARD.securityPassRate, i18n.language, 0),
              color: 'var(--status-healthy)',
            },
            {
              label: t('evals.metricCost'),
              value: HARNESS_CARD.avgTokenCost,
              color: 'var(--text-primary)',
            },
            {
              label: t('evals.metricLatency'),
              value: HARNESS_CARD.p95Latency,
              color: 'var(--text-primary)',
            },
          ].map((metric) => (
            <div
              key={metric.label}
              className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-2.5"
            >
              <div className="text-[11px] text-[var(--text-secondary)] truncate">{metric.label}</div>
              <div
                className="font-mono text-xl font-bold tabular-nums mt-0.5"
                style={{ color: metric.color }}
              >
                {metric.value}
              </div>
            </div>
          ))}
        </div>
      </Card>

      {/* OpenRCA PAVE Regression Table */}
      <Card className="overflow-hidden">
        <div className="px-4 py-2.5 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40 text-xs font-semibold text-[var(--text-primary)]">
          {t('evals.tableTitle')}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              {table.getHeaderGroups().map((headerGroup) => (
                <tr key={headerGroup.id} className="border-b border-[var(--border-subtle)]">
                  {headerGroup.headers.map((header) => (
                    <th
                      key={header.id}
                      className="px-4 py-2 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-secondary)] whitespace-nowrap"
                    >
                      {header.isPlaceholder
                        ? null
                        : flexRender(header.column.columnDef.header, header.getContext())}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]/70">
              {table.getRowModel().rows.map((row) => (
                <tr
                  key={row.id}
                  className="hover:bg-[var(--bg-elevated)]/50 transition-colors"
                >
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id} className="px-4 py-2.5 whitespace-nowrap">
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
