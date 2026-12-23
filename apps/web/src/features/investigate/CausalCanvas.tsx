import { useEffect, useMemo, useState } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { useTranslation } from 'react-i18next';
import type { CausalEdge } from '@/ag-ui';
import { Badge } from '@/design-system';
import { computeLayoutAsync, terminateActiveLayoutWorker, type LayoutPositions } from './layoutWorker';

export interface CausalCanvasProps {
  causalChain: CausalEdge[];
  mode: 'causal' | 'live';
  onModeChange: (mode: 'causal' | 'live') => void;
  highlightedEvidenceId: string | null;
  onSelectEvidence: (evidenceId: string) => void;
  isStreaming?: boolean;
}

const NODE_POSITIONS: Record<string, { x: number; y: number; label: string; sub: string; status: 'critical' | 'warning' | 'healthy' }> = {
  'urn:gateway:prod:edge/service/api-gateway': {
    x: 20,
    y: 90,
    label: 'api-gateway',
    sub: '5xx: 18.4%',
    status: 'critical',
  },
  'urn:k8s:prod:checkout/deployment/checkout-api': {
    x: 295,
    y: 90,
    label: 'checkout-api',
    sub: 'rev42 · pool=100',
    status: 'critical',
  },
  'urn:pg:prod:orders/db/orders-primary': {
    x: 585,
    y: 28,
    label: 'orders-primary',
    sub: 'conns 100/100',
    status: 'critical',
  },
  'urn:redis:prod:session/cluster/redis-session': {
    x: 585,
    y: 148,
    label: 'redis-session',
    sub: 'hit 99.4% · ok',
    status: 'healthy',
  },
};

function statusBorderColor(status: 'critical' | 'warning' | 'healthy'): string {
  if (status === 'critical') return 'var(--status-critical)';
  if (status === 'warning') return 'var(--status-warning)';
  return 'var(--status-healthy)';
}

function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState<boolean>(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return false;
    }
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  });

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = (event: MediaQueryListEvent) => setReduced(event.matches);
    if (typeof mq.addEventListener === 'function') {
      mq.addEventListener('change', onChange);
      return () => mq.removeEventListener('change', onChange);
    }
    return undefined;
  }, []);

  return reduced;
}

export function CausalCanvas({
  causalChain,
  mode,
  onModeChange,
  highlightedEvidenceId,
  onSelectEvidence,
  isStreaming = false,
}: CausalCanvasProps) {
  const { t } = useTranslation();
  const prefersReducedMotion = usePrefersReducedMotion();
  const [asyncPositions, setAsyncPositions] = useState<LayoutPositions>({});

  const nodeDescriptors = useMemo(() => {
    const map = new Map<
      string,
      { label: string; sub: string; status: 'critical' | 'warning' | 'healthy' }
    >();
    for (const [urn, meta] of Object.entries(NODE_POSITIONS)) {
      map.set(urn, { label: meta.label, sub: meta.sub, status: meta.status });
    }
    for (const edge of causalChain) {
      if (!map.has(edge.fromUrn)) {
        const seg = edge.fromUrn.split('/').pop() || edge.fromUrn;
        map.set(edge.fromUrn, {
          label: seg,
          sub: edge.relation,
          status: edge.verified ? 'critical' : 'warning',
        });
      }
      if (!map.has(edge.toUrn)) {
        const seg = edge.toUrn.split('/').pop() || edge.toUrn;
        map.set(edge.toUrn, {
          label: seg,
          sub: edge.relation,
          status: edge.verified ? 'critical' : 'healthy',
        });
      }
    }
    return map;
  }, [causalChain]);

  const needsAsyncLayout = nodeDescriptors.size > Object.keys(NODE_POSITIONS).length;

  useEffect(() => {
    if (!needsAsyncLayout) return;
    let cancelled = false;
    const layoutNodes = [...nodeDescriptors.keys()].map((id) => ({ id }));
    const layoutEdges = causalChain.map((e) => ({ source: e.fromUrn, target: e.toUrn }));
    void computeLayoutAsync(layoutNodes, layoutEdges).then((res) => {
      if (!cancelled) {
        setAsyncPositions(res.positions);
      }
    });
    return () => {
      cancelled = true;
      terminateActiveLayoutWorker();
    };
  }, [needsAsyncLayout, nodeDescriptors, causalChain]);

  const nodes: Node[] = useMemo(() => {
    return [...nodeDescriptors.entries()].map(([urn, meta], idx) => {
      const staticPos = NODE_POSITIONS[urn];
      const computedPos = asyncPositions[urn];
      const position = staticPos
        ? { x: staticPos.x, y: staticPos.y }
        : computedPos ?? { x: 40 + (idx % 4) * 210, y: 40 + Math.floor(idx / 4) * 90 };

      return {
        id: urn,
        position,
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div className="text-left leading-tight">
              <div className="text-[11px] font-semibold text-[var(--text-primary)]">{meta.label}</div>
              <div className="font-mono text-[10px] text-[var(--text-secondary)] mt-0.5">{meta.sub}</div>
            </div>
          ),
        },
        style: {
          width: 158,
          padding: '8px 10px',
          borderRadius: '8px',
          backgroundColor: 'var(--bg-surface)',
          border: `1.5px solid ${statusBorderColor(meta.status)}`,
          boxShadow: '0 1px 2px rgba(0,0,0,0.06)',
          opacity: mode === 'causal' && meta.status === 'healthy' ? 0.55 : 1,
        },
      };
    });
  }, [nodeDescriptors, asyncPositions, mode]);

  const isLargeTopology = nodes.length > 100;

  const edges: Edge[] = useMemo(() => {
    const sourceEdges: CausalEdge[] =
      causalChain.length > 0
        ? causalChain
        : [
            {
              fromUrn: 'urn:gateway:prod:edge/service/api-gateway',
              toUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
              relation: 'upstream_502',
              evidenceId: 'ev-91b7',
              verified: true,
            },
            {
              fromUrn: 'urn:k8s:prod:checkout/deployment/checkout-api',
              toUrn: 'urn:pg:prod:orders/db/orders-primary',
              relation: 'pool_exhausted',
              evidenceId: 'ev-91a2',
              verified: true,
            },
          ];

    return sourceEdges.map((edge, idx) => {
      const isHighlighted = highlightedEvidenceId === edge.evidenceId;
      const isCausal = mode === 'causal' && edge.verified;
      const stroke = edge.verified ? 'var(--status-critical)' : 'var(--status-healthy)';

      const shouldAnimate = Boolean(isHighlighted && isStreaming && !prefersReducedMotion);

      return {
        id: `${edge.fromUrn}-${edge.toUrn}-${idx}`,
        source: edge.fromUrn,
        target: edge.toUrn,
        label: `${edge.relation} [${edge.evidenceId}]`,
        // Never run infinite idle pulse/SVG animations; animate only while actively streaming and motion is allowed.
        animated: shouldAnimate,
        className: shouldAnimate ? 'causal-edge-highlight' : undefined,
        style: {
          stroke,
          strokeWidth: isHighlighted ? 3 : isCausal ? 2.2 : 1.4,
          opacity: mode === 'causal' && !edge.verified ? 0.35 : 1,
        },
        labelStyle: {
          fontSize: 10,
          fill: 'var(--text-primary)',
          fontFamily: 'var(--font-mono)',
        },
        labelBgStyle: {
          fill: 'var(--bg-surface)',
          fillOpacity: 0.92,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: stroke,
        },
        data: { evidenceId: edge.evidenceId },
      };
    });
  }, [causalChain, mode, highlightedEvidenceId, isStreaming, prefersReducedMotion]);

  return (
    <div className="flex flex-col rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] overflow-hidden">
      <div className="flex items-center justify-between px-3 py-1.5 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50">
        <div className="flex items-center gap-2 min-w-0">
          <span className="text-xs font-semibold truncate">{t('investigate.canvasTitle')}</span>
          <Badge tone="critical" mono>
            OpenRCA causal_chain[]
          </Badge>
          {isLargeTopology && (
            <Badge tone="accent" mono>
              {t('investigate.largeTopoCulling', { count: nodes.length })}
            </Badge>
          )}
        </div>
        <div className="flex items-center gap-1 shrink-0">
          <button
            type="button"
            onClick={() => onModeChange('causal')}
            className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer ${
              mode === 'causal'
                ? 'bg-[var(--accent-primary)] text-[var(--accent-primary-fg)] font-medium'
                : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
            }`}
          >
            {t('investigate.modeCausal')}
          </button>
          <button
            type="button"
            onClick={() => onModeChange('live')}
            className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer ${
              mode === 'live'
                ? 'bg-[var(--accent-primary)] text-[var(--accent-primary-fg)] font-medium'
                : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
            }`}
          >
            {t('investigate.modeLive')}
          </button>
        </div>
      </div>

      <div className="h-[240px] w-full">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          onlyRenderVisibleElements={isLargeTopology}
          proOptions={{ hideAttribution: true }}
          onEdgeClick={(_event, edge) => {
            const evId = (edge.data as { evidenceId?: string } | undefined)?.evidenceId;
            if (evId) onSelectEvidence(evId);
          }}
        >
          <Background color="var(--border-subtle)" gap={18} size={1} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
    </div>
  );
}
