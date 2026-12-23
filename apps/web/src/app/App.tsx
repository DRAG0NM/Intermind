import { Component, Suspense, lazy, useCallback, useEffect, useRef, useState, type ErrorInfo, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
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
import { ACTIVE_INCIDENTS, InvestigateView } from '@/features/investigate';
import {
  fetchIncidents,
  getAuthHeaders,
  getHarnessStreamUrl,
  isForceDemoMode,
  isHarnessUrlConfigured,
  type ApiSource,
  type IncidentSummary,
  type NavRouteId,
} from '@/shared';
import { AppShell, type ConnectionBadgeStatus } from './AppShell';
import { CommandPalette } from './CommandPalette';
import { ThemeProvider } from './ThemeProvider';

const InboxView = lazy(() =>
  import('@/features/inbox').then((m) => ({ default: m.InboxView })),
);
const WorkflowsView = lazy(() =>
  import('@/features/workflows').then((m) => ({ default: m.WorkflowsView })),
);
const MemoryView = lazy(() =>
  import('@/features/memory').then((m) => ({ default: m.MemoryView })),
);
const EvalsView = lazy(() =>
  import('@/features/evals').then((m) => ({ default: m.EvalsView })),
);
const AssetsView = lazy(() =>
  import('@/features/assets').then((m) => ({ default: m.AssetsView })),
);
const CapabilitiesView = lazy(() =>
  import('@/features/capabilities').then((m) => ({ default: m.CapabilitiesView })),
);
const ConsolesView = lazy(() =>
  import('@/features/consoles').then((m) => ({ default: m.ConsolesView })),
);
const AuditView = lazy(() =>
  import('@/features/audit').then((m) => ({ default: m.AuditView })),
);

const DEFAULT_INTERRUPT: TnrInterruptPayload = {
  txn_id: 'tnr_01_inc2041',
  action: 'k8s.rollout_rollback',
  target: 'checkout-api:rev41',
  idempotency_key: 'idem_inc2041_rollback_v41',
  snapshot_id: 'snap_deploy_rev42_0439z',
  observation_window_sec: 180,
};

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

class WorkspaceErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false, errorMessage: '' };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, errorMessage: error?.message || 'Unexpected workspace error' };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('[Intermind Workspace ErrorBoundary]', error, info.componentStack);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          data-testid="workspace-error-boundary"
          className="flex flex-col items-center justify-center h-full p-6 text-center gap-3 bg-[var(--bg-canvas)] text-[var(--text-primary)]"
        >
          <h2 className="text-base font-semibold m-0">Workspace view failed to render</h2>
          <p className="text-xs text-[var(--text-secondary)] max-w-md m-0 font-mono">
            {this.state.errorMessage}
          </p>
          <button
            type="button"
            onClick={() => this.setState({ hasError: false, errorMessage: '' })}
            className="h-8 px-3 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs font-medium hover:bg-[var(--bg-elevated)] cursor-pointer"
          >
            Retry view
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

function ViewLoadingFallback() {
  return (
    <div
      data-testid="route-loading-fallback"
      className="flex items-center justify-center h-full p-6 text-xs font-mono text-[var(--text-secondary)] bg-[var(--bg-canvas)]"
    >
      Loading module…
    </div>
  );
}

function IntermindWorkspace() {
  const { i18n } = useTranslation();
  const [activeRoute, setActiveRoute] = useState<NavRouteId>('investigate');
  const [selectedIncidentId, setSelectedIncidentId] = useState('INC-2041');
  const [searchOpen, setSearchOpen] = useState(false);
  const [incidents, setIncidents] = useState<IncidentSummary[]>(ACTIVE_INCIDENTS);
  const [dataMode, setDataMode] = useState<ApiSource>('demo');
  const [connectionStatus, setConnectionStatus] = useState<ConnectionBadgeStatus>('demo');

  const [investigationState, setInvestigationState] = useState<InvestigationState>(
    INC_2041_INITIAL_STATE,
  );
  const [toolTrace, setToolTrace] = useState<ToolTraceStep[]>(INC_2041_INITIAL_TOOL_TRACE);
  const [eventCount, setEventCount] = useState(INC_2041_VCR_STREAM.length);
  const [interrupt, setInterrupt] = useState<TnrInterruptPayload>(DEFAULT_INTERRUPT);
  const [isReplaying, setIsReplaying] = useState(false);

  const clientRef = useRef<IntermindAgUiClient | null>(null);
  const stopReplayRef = useRef<(() => void) | null>(null);
  const streamAbortRef = useRef<AbortController | null>(null);
  const lastEventIdByIncidentRef = useRef<Map<string, string>>(new Map());
  const activeIncidentIdRef = useRef(selectedIncidentId);
  const dataModeRef = useRef<ApiSource>(dataMode);
  const localeRef = useRef(i18n.language);

  activeIncidentIdRef.current = selectedIncidentId;
  dataModeRef.current = dataMode;
  localeRef.current = i18n.language;

  useEffect(() => {
    const client = new IntermindAgUiClient(INC_2041_INITIAL_STATE, {
      onState: setInvestigationState,
      onToolTrace: setToolTrace,
      onInterrupt: setInterrupt,
      onEventCount: (count) => {
        setEventCount(count);
        const lastId = client.getLastEventId();
        if (lastId) {
          lastEventIdByIncidentRef.current.set(activeIncidentIdRef.current, lastId);
        }
      },
      onComplete: () => {
        const lastId = client.getLastEventId();
        if (lastId) {
          lastEventIdByIncidentRef.current.set(activeIncidentIdRef.current, lastId);
        }
        setIsReplaying(false);
      },
      onError: () => {
        setIsReplaying(false);
      },
    });
    clientRef.current = client;
    return () => {
      stopReplayRef.current?.();
      stopReplayRef.current = null;
      streamAbortRef.current?.abort();
      streamAbortRef.current = null;
      client.close();
      client.dispose();
      clientRef.current = null;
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

  useEffect(() => {
    const controller = new AbortController();
    void fetchIncidents(ACTIVE_INCIDENTS, { signal: controller.signal }).then((result) => {
      if (controller.signal.aborted) return;
      setIncidents(result.data);
      setDataMode(result.source);
      setConnectionStatus(result.source === 'live' ? 'live' : 'demo');
    });
    return () => controller.abort();
  }, []);

  const stopActiveStream = useCallback(() => {
    stopReplayRef.current?.();
    stopReplayRef.current = null;
    streamAbortRef.current?.abort();
    streamAbortRef.current = null;
    clientRef.current?.close();
  }, []);

  const replayDemo = useCallback(
    (incidentId?: string) => {
      const client = clientRef.current;
      if (!client) return;
      stopActiveStream();
      setActiveRoute('investigate');
      setSelectedIncidentId(incidentId || 'INC-2041');
      setIsReplaying(true);
      client.reset({ hypotheses: [], causalChain: [], verdict: null });
      stopReplayRef.current = playVcrReplay((env) => client.processEnvelope(env), 240);
    },
    [stopActiveStream],
  );

  const connectLiveStream = useCallback(
    async (incidentId: string, options: { resume?: boolean; fallbackToDemo?: boolean } = {}) => {
      const client = clientRef.current;
      if (!client) return;

      stopActiveStream();
      const controller = new AbortController();
      streamAbortRef.current = controller;

      const resumeId = options.resume
        ? lastEventIdByIncidentRef.current.get(incidentId)
        : undefined;

      if (!resumeId) {
        lastEventIdByIncidentRef.current.delete(incidentId);
        client.reset({ hypotheses: [], causalChain: [], verdict: null });
      }

      setIsReplaying(true);
      const ok = await client.connectSse({
        url: getHarnessStreamUrl(incidentId),
        body: {
          threadId: `thr_${incidentId.toLowerCase()}`,
          runId: `run_${incidentId.toLowerCase()}_${Date.now()}`,
          messages: [
            {
              id: `msg_${incidentId.toLowerCase()}`,
              role: 'user',
              content: `Investigate incident ${incidentId}`,
            },
          ],
        },
        lastEventId: resumeId,
        signal: controller.signal,
        locale: localeRef.current,
        headers: getAuthHeaders(),
      });

      if (controller.signal.aborted || streamAbortRef.current !== controller) {
        return;
      }
      streamAbortRef.current = null;

      if (ok) {
        const lastId = client.getLastEventId();
        if (lastId) {
          lastEventIdByIncidentRef.current.set(incidentId, lastId);
        }
        setDataMode('live');
        setConnectionStatus('live');
        setIsReplaying(false);
        return;
      }

      // Immediately downgrade badge on SSE failure so UI never claims "Live API · Connected" during fallback.
      setDataMode('demo');
      setConnectionStatus('demo_fallback');
      if (options.fallbackToDemo !== false) {
        replayDemo(incidentId);
      } else {
        setIsReplaying(false);
      }
    },
    [replayDemo, stopActiveStream],
  );

  const shouldUseLiveStream = useCallback(
    () => !isForceDemoMode() && (dataModeRef.current === 'live' || isHarnessUrlConfigured()),
    [],
  );

  const handleDataSource = useCallback((source: ApiSource) => {
    setDataMode(source);
    setConnectionStatus((prev) =>
      source === 'live' ? 'live' : prev === 'demo_fallback' ? 'demo_fallback' : 'demo',
    );
  }, []);

  const handleSelectIncident = useCallback(
    (incidentId: string) => {
      const isSameIncident = incidentId === activeIncidentIdRef.current;
      stopActiveStream();
      setSelectedIncidentId(incidentId);
      activeIncidentIdRef.current = incidentId;
      setIsReplaying(false);

      if (shouldUseLiveStream()) {
        void connectLiveStream(incidentId, {
          resume: isSameIncident && lastEventIdByIncidentRef.current.has(incidentId),
          fallbackToDemo: true,
        });
      }
    },
    [connectLiveStream, shouldUseLiveStream, stopActiveStream],
  );

  const handleReplay = useCallback(() => {
    setActiveRoute('investigate');
    const targetIncidentId = activeIncidentIdRef.current || 'INC-2041';
    if (shouldUseLiveStream()) {
      void connectLiveStream(targetIncidentId, { resume: false, fallbackToDemo: true });
      return;
    }
    replayDemo(targetIncidentId);
  }, [connectLiveStream, replayDemo, shouldUseLiveStream]);

  const renderContent = () => {
    switch (activeRoute) {
      case 'investigate':
        return (
          <InvestigateView
            incidents={incidents}
            selectedIncidentId={selectedIncidentId}
            onSelectIncident={handleSelectIncident}
            state={investigationState}
            toolTrace={toolTrace}
            eventCount={eventCount}
            interrupt={interrupt}
            dataMode={dataMode}
            isStreaming={isReplaying}
            onDataSourceChange={handleDataSource}
          />
        );
      case 'memory':
        return <MemoryView dataMode={dataMode} onDataSourceChange={handleDataSource} />;
      case 'evals':
        return <EvalsView onDataSourceChange={handleDataSource} />;
      case 'inbox':
        return <InboxView />;
      case 'workflows':
        return <WorkflowsView />;
      case 'assets':
        return <AssetsView />;
      case 'capabilities':
        return <CapabilitiesView onDataSourceChange={handleDataSource} />;
      case 'consoles':
        return <ConsolesView />;
      case 'audit':
        return <AuditView dataMode={dataMode} />;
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
        dataMode={dataMode}
        connectionStatus={connectionStatus}
      >
        <WorkspaceErrorBoundary>
          <Suspense fallback={<ViewLoadingFallback />}>{renderContent()}</Suspense>
        </WorkspaceErrorBoundary>
      </AppShell>

      <CommandPalette
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        incidents={incidents}
        onNavigate={setActiveRoute}
        onSelectIncident={handleSelectIncident}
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
