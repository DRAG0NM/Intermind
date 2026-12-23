import { useState } from 'react';
import { PanelLeftClose, PanelLeftOpen } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { InvestigationState, TnrInterruptPayload, ToolTraceStep } from '@/ag-ui';
import { Badge, Card, Sparkline } from '@/design-system';
import type { ApiSource, IncidentSummary } from '@/shared';
import { CausalCanvas } from './CausalCanvas';
import { EvidenceTable } from './EvidenceTable';
import { HypothesisBoard } from './HypothesisBoard';
import { RightHarnessPanel } from './RightHarnessPanel';
import { WorkflowDiffPanel } from './WorkflowDiffPanel';
import { ACTIVE_INCIDENTS } from './data';

type BottomTab = 'evidence' | 'hypothesis' | 'workflow';

export interface InvestigateViewProps {
  incidents?: IncidentSummary[];
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
  state: InvestigationState;
  toolTrace: ToolTraceStep[];
  eventCount: number;
  interrupt: TnrInterruptPayload;
  dataMode?: ApiSource;
  isStreaming?: boolean;
  onDataSourceChange?: (source: ApiSource) => void;
}

const KPI_CARDS = [
  {
    key: 'investigate.kpiErrorRate',
    value: '18.4%',
    delta: '+18.2%',
    color: 'var(--status-critical)',
    data: [0.2, 0.3, 0.2, 0.5, 2.1, 6.4, 12.8, 18.4],
  },
  {
    key: 'investigate.kpiP95',
    value: '2,840ms',
    delta: '+11.4x',
    color: 'var(--status-warning)',
    data: [190, 210, 205, 240, 720, 1450, 2190, 2840],
  },
  {
    key: 'investigate.kpiHosts',
    value: '6 / 8',
    delta: 'prod-us',
    color: 'var(--status-critical)',
    data: [0, 0, 1, 2, 4, 5, 6, 6],
  },
  {
    key: 'investigate.kpiAlerts',
    value: '12',
    delta: 'dedup 43',
    color: 'var(--accent-primary)',
    data: [1, 1, 2, 4, 6, 9, 11, 12],
  },
];

export function InvestigateView({
  incidents = ACTIVE_INCIDENTS,
  selectedIncidentId,
  onSelectIncident,
  state,
  toolTrace,
  eventCount,
  interrupt,
  dataMode = 'demo',
  isStreaming = false,
  onDataSourceChange,
}: InvestigateViewProps) {
  const { t } = useTranslation();
  const [listCollapsed, setListCollapsed] = useState(false);
  const [canvasMode, setCanvasMode] = useState<'causal' | 'live'>('causal');
  const [activeTab, setActiveTab] = useState<BottomTab>('evidence');
  const [highlightedEvidenceId, setHighlightedEvidenceId] = useState<string | null>('ev-91a2');

  const handleSelectEvidence = (evId: string) => {
    setHighlightedEvidenceId(evId);
    setActiveTab('evidence');
  };

  return (
    <div className="flex h-full min-h-0 overflow-hidden">
      {/* Left column: Active Incidents (240px collapsible) */}
      <aside
        className={`hidden md:flex flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface)] transition-all duration-150 shrink-0 ${
          listCollapsed ? 'w-10' : 'w-[240px]'
        }`}
      >
        <div className="flex items-center justify-between h-9 px-2.5 border-b border-[var(--border-subtle)]">
          {!listCollapsed && (
            <span className="text-[11px] font-semibold uppercase tracking-wide text-[var(--text-secondary)] truncate">
              {t('investigate.incidentsTitle')}
            </span>
          )}
          <button
            type="button"
            onClick={() => setListCollapsed((prev) => !prev)}
            className="p-1 rounded text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] cursor-pointer"
            aria-label={listCollapsed ? 'Expand incidents' : 'Collapse incidents'}
          >
            {listCollapsed ? (
              <PanelLeftOpen className="w-3.5 h-3.5" />
            ) : (
              <PanelLeftClose className="w-3.5 h-3.5" />
            )}
          </button>
        </div>

        {!listCollapsed && (
          <div className="flex-1 overflow-y-auto p-2 space-y-1.5">
            {incidents.map((inc) => {
              const active = inc.id === selectedIncidentId;
              return (
                <button
                  type="button"
                  key={inc.id}
                  onClick={() => onSelectIncident(inc.id)}
                  className={`w-full text-left rounded-md border p-2 transition-colors cursor-pointer ${
                    active
                      ? 'border-[var(--accent-primary)]/60 bg-[var(--accent-primary-soft)]'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)]/60'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="font-mono text-[11px] font-semibold text-[var(--text-primary)]">
                      {inc.id}
                    </span>
                    <Badge tone={inc.severity === 'P1' ? 'critical' : 'warning'}>
                      {inc.severity}
                    </Badge>
                  </div>
                  <div className="text-xs font-medium text-[var(--text-primary)] truncate mt-1">
                    {inc.title}
                  </div>
                  <div className="flex items-center justify-between text-[10px] text-[var(--text-secondary)] mt-1 tabular-nums">
                    <span>{t('investigate.alertsCount', { count: inc.alertCount })}</span>
                    <span>{inc.age}</span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </aside>

      {/* Center column: KPIs + React Flow Causal Canvas + Progressive Disclosure Bottom Tabs */}
      <div className="flex-1 flex flex-col min-w-0 overflow-y-auto p-3 gap-3 bg-[var(--bg-canvas)]">
        {/* 4 compact Sparkline KPIs */}
        <div className="grid grid-cols-2 xl:grid-cols-4 gap-2.5">
          {KPI_CARDS.map((kpi) => (
            <Card key={kpi.key} className="px-3 py-2 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[11px] text-[var(--text-secondary)] truncate">
                  {t(kpi.key)}
                </div>
                <div className="flex items-baseline gap-1.5 mt-0.5 whitespace-nowrap">
                  <span className="text-base font-semibold tracking-tight text-[var(--text-primary)] tabular-nums whitespace-nowrap">
                    {kpi.value}
                  </span>
                  <span
                    className="font-mono text-[10px] font-medium tabular-nums truncate"
                    style={{ color: kpi.color }}
                  >
                    {kpi.delta}
                  </span>
                </div>
              </div>
              <Sparkline data={kpi.data} color={kpi.color} width={68} height={22} />
            </Card>
          ))}
        </div>

        {/* Entity Causal & Blast-Radius Canvas */}
        <CausalCanvas
          causalChain={state.causalChain}
          mode={canvasMode}
          onModeChange={setCanvasMode}
          highlightedEvidenceId={highlightedEvidenceId}
          onSelectEvidence={handleSelectEvidence}
          isStreaming={isStreaming}
        />

        {/* Progressive Disclosure Bottom Tabs */}
        <div className="flex flex-col flex-1 min-h-[250px] rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] overflow-hidden">
          <div className="flex items-center gap-1 px-2 pt-1.5 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40 overflow-x-auto">
            {(
              [
                { id: 'evidence', label: t('investigate.tabEvidence') },
                { id: 'hypothesis', label: t('investigate.tabHypothesis') },
                { id: 'workflow', label: t('investigate.tabWorkflow') },
              ] as const
            ).map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  type="button"
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-t-md border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'border-[var(--accent-primary)] text-[var(--text-primary)] bg-[var(--bg-surface)]'
                      : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <div className="flex-1 min-h-0 overflow-auto">
            {activeTab === 'evidence' && (
              <EvidenceTable
                highlightedEvidenceId={highlightedEvidenceId}
                onSelectEvidence={handleSelectEvidence}
              />
            )}
            {activeTab === 'hypothesis' && (
              <HypothesisBoard
                hypotheses={state.hypotheses}
                onSelectEvidence={handleSelectEvidence}
              />
            )}
            {activeTab === 'workflow' && <WorkflowDiffPanel />}
          </div>
        </div>
      </div>

      {/* Right column: 380px AI Harness */}
      <div className="hidden lg:block w-[360px] xl:w-[380px] shrink-0 h-full overflow-hidden">
        <RightHarnessPanel
          incidentId={selectedIncidentId}
          verdict={state.verdict}
          toolTrace={toolTrace}
          eventCount={eventCount}
          interrupt={interrupt}
          dataMode={dataMode}
          onSelectEvidence={handleSelectEvidence}
          onDataSourceChange={onDataSourceChange}
        />
      </div>
    </div>
  );
}
