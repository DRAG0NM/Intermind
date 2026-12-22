import { useCallback, useEffect, useRef, useState } from 'react';
import {
  INC_2041_INITIAL_STATE,
  INC_2041_INITIAL_TOOL_TRACE,
  INC_2041_VCR_STREAM,
  IntermindAgUiClient,
  playVcrReplay,
  type InvestigationState,
  type TnrInterruptPayload,
  type ToolTraceStep,
} from '@/ag-ui';
import { AssetsView } from '@/features/assets';
import { AuditView } from '@/features/audit';
import { CapabilitiesView } from '@/features/capabilities';
import { ConsolesView } from '@/features/consoles';
import { EvalsView } from '@/features/evals';
import { InboxView } from '@/features/inbox';
import { ACTIVE_INCIDENTS, InvestigateView } from '@/features/investigate';
import { MemoryView } from '@/features/memory';
import { WorkflowsView } from '@/features/workflows';
import type { NavRouteId } from '@/shared';
import { AppShell } from './AppShell';
import { CommandPalette } from './CommandPalette';
import { ThemeProvider } from './ThemeProvider';

const DEFAULT_INTERRUPT: TnrInterruptPayload = {
  txn_id: 'tnr_01_inc2041',
  action: 'k8s.rollout_rollback',
  target: 'checkout-api:rev41',
  idempotency_key: 'idem_inc2041_rollback_v41',
  snapshot_id: 'snap_deploy_rev42_0439z',
  observation_window_sec: 180,
};

function IntermindWorkspace() {
  const [activeRoute, setActiveRoute] = useState<NavRouteId>('investigate');
  const [selectedIncidentId, setSelectedIncidentId] = useState('INC-2041');
  const [searchOpen, setSearchOpen] = useState(false);

  const [investigationState, setInvestigationState] = useState<InvestigationState>(
    INC_2041_INITIAL_STATE,
  );
  const [toolTrace, setToolTrace] = useState<ToolTraceStep[]>(INC_2041_INITIAL_TOOL_TRACE);
  const [eventCount, setEventCount] = useState(INC_2041_VCR_STREAM.length);
  const [interrupt, setInterrupt] = useState<TnrInterruptPayload>(DEFAULT_INTERRUPT);
  const [isReplaying, setIsReplaying] = useState(false);

  const clientRef = useRef<IntermindAgUiClient | null>(null);
  const stopReplayRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    const client = new IntermindAgUiClient(INC_2041_INITIAL_STATE, {
      onState: setInvestigationState,
      onToolTrace: setToolTrace,
      onInterrupt: setInterrupt,
      onEventCount: setEventCount,
      onComplete: () => setIsReplaying(false),
    });
    clientRef.current = client;
    return () => {
      stopReplayRef.current?.();
      client.dispose();
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleReplay = useCallback(() => {
    const client = clientRef.current;
    if (!client) return;
    stopReplayRef.current?.();
    setActiveRoute('investigate');
    setSelectedIncidentId('INC-2041');
    setIsReplaying(true);
    client.reset({ hypotheses: [], causalChain: [], verdict: null });
    stopReplayRef.current = playVcrReplay((env) => client.processEnvelope(env), 240);
  }, []);

  const renderContent = () => {
    switch (activeRoute) {
      case 'investigate':
        return (
          <InvestigateView
            selectedIncidentId={selectedIncidentId}
            onSelectIncident={setSelectedIncidentId}
            state={investigationState}
            toolTrace={toolTrace}
            eventCount={eventCount}
            interrupt={interrupt}
          />
        );
      case 'memory':
        return <MemoryView />;
      case 'evals':
        return <EvalsView />;
      case 'inbox':
        return <InboxView />;
      case 'workflows':
        return <WorkflowsView />;
      case 'assets':
        return <AssetsView />;
      case 'capabilities':
        return <CapabilitiesView />;
      case 'consoles':
        return <ConsolesView />;
      case 'audit':
        return <AuditView />;
    }
  };

  return (
    <>
      <AppShell
        activeRoute={activeRoute}
        onNavigate={setActiveRoute}
        selectedIncidentId={selectedIncidentId}
        isReplaying={isReplaying}
        onReplay={handleReplay}
        onOpenSearch={() => setSearchOpen(true)}
      >
        {renderContent()}
      </AppShell>

      <CommandPalette
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        incidents={ACTIVE_INCIDENTS}
        onNavigate={setActiveRoute}
        onSelectIncident={setSelectedIncidentId}
      />
    </>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <IntermindWorkspace />
    </ThemeProvider>
  );
}

export default App;
