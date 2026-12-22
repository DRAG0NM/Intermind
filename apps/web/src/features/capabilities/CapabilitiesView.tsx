import { useEffect, useMemo, useState } from 'react';
import {
  Box,
  Cpu,
  KeyRound,
  Lock,
  Puzzle,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Card } from '@/design-system';
import { fetchCapabilities, type ApiSource, type CapabilityManifestDto } from '@/shared';

type CapabilityFilter = 'all' | 'core' | 'l1_wasm' | 'l2_oci';

interface EnrichedCapability extends CapabilityManifestDto {
  tier: 'core' | 'l1_wasm' | 'l2_oci';
  cold_start_ms: string;
  fuel_cap: string;
  memory_cap_mb: number;
  sandbox: string;
  biscuit_scope: string;
}

const FALLBACK_CAPABILITIES: EnrichedCapability[] = [
  {
    capability: 'k8s.rollout_rollback',
    description: 'Transactional rollback of Kubernetes Deployment to last known healthy snapshot.',
    version: '1.1.0',
    risk_level: 'high',
    requires_hitl: true,
    tier: 'core',
    cold_start_ms: '4 ms',
    fuel_cap: 'n/a (native)',
    memory_cap_mb: 32,
    sandbox: 'AST-guarded',
    biscuit_scope: 'k8s:rollout:rollback',
    tnr: { observation_window_sec: 180, rollback_action: 'k8s.rollout_undo' },
  },
  {
    capability: 'pg.stat_activity',
    description: 'AST-guarded read-only PostgreSQL active connection and wait queue snapshot.',
    version: '1.1.0',
    risk_level: 'low',
    requires_hitl: false,
    tier: 'core',
    cold_start_ms: '3 ms',
    fuel_cap: 'n/a (native)',
    memory_cap_mb: 16,
    sandbox: 'AST-guarded',
    biscuit_scope: 'pg:stats:ro',
  },
  {
    capability: 'monty.code_mode',
    description: 'Sandboxed AsyncMonty code execution for batched read-only telemetry analysis.',
    version: '1.1.0',
    risk_level: 'low',
    requires_hitl: false,
    tier: 'core',
    cold_start_ms: '1.8 ms',
    fuel_cap: '1.0M ops',
    memory_cap_mb: 24,
    sandbox: 'zero-FS/net',
    biscuit_scope: 'telemetry:analyze:ro',
  },
  {
    capability: 'k8s.deployment_diff',
    description: 'Compare active Deployment spec against previous revisions for env and limit drift.',
    version: '1.1.0',
    risk_level: 'low',
    requires_hitl: false,
    tier: 'core',
    cold_start_ms: '2.5 ms',
    fuel_cap: 'n/a (native)',
    memory_cap_mb: 16,
    sandbox: 'AST-guarded',
    biscuit_scope: 'k8s:spec:read',
  },
  {
    capability: 'l1-alert-normalizer',
    description: 'In-process WASM component normalizing multi-source alert payloads into CloudEvents v1.',
    version: '1.1.0',
    risk_level: 'low',
    requires_hitl: false,
    tier: 'l1_wasm',
    cold_start_ms: '< 2 ms',
    fuel_cap: '500k ops',
    memory_cap_mb: 16,
    sandbox: 'zero-FS/net',
    biscuit_scope: 'alerts:normalize:ro',
  },
  {
    capability: 'l1-pii-redactor',
    description: 'Zero-I/O WASM filter scrubbing tokens, emails and session keys from trace spans.',
    version: '1.1.0',
    risk_level: 'low',
    requires_hitl: false,
    tier: 'l1_wasm',
    cold_start_ms: '< 2 ms',
    fuel_cap: '250k ops',
    memory_cap_mb: 8,
    sandbox: 'zero-FS/net',
    biscuit_scope: 'logs:redact:ro',
  },
  {
    capability: 'l2-finops-billing-mcp',
    description: 'Isolated OCI/mTLS MCP plugin querying cloud unit-cost attribution and anomaly deltas.',
    version: '1.1.0',
    risk_level: 'low',
    requires_hitl: false,
    tier: 'l2_oci',
    cold_start_ms: '180 ms',
    fuel_cap: '2 vCPU / 30s',
    memory_cap_mb: 256,
    sandbox: 'OCI · mTLS SPIFFE',
    biscuit_scope: 'finops:billing:read',
    tnr: { observation_window_sec: 60, rollback_action: 'none.readonly' },
  },
];

function enrichCapability(cap: CapabilityManifestDto): EnrichedCapability {
  const inferredTier: EnrichedCapability['tier'] =
    cap.tier ??
    (cap.capability.startsWith('l1-')
      ? 'l1_wasm'
      : cap.capability.startsWith('l2-')
        ? 'l2_oci'
        : 'core');

  return {
    ...cap,
    tier: inferredTier,
    cold_start_ms: cap.cold_start_ms ?? (inferredTier === 'l1_wasm' ? '< 2 ms' : inferredTier === 'l2_oci' ? '180 ms' : '3 ms'),
    fuel_cap: cap.fuel_cap ?? (inferredTier === 'l1_wasm' ? '500k ops' : inferredTier === 'l2_oci' ? '2 vCPU / 30s' : 'n/a (native)'),
    memory_cap_mb: cap.memory_cap_mb ?? (inferredTier === 'l2_oci' ? 256 : 16),
    sandbox: cap.sandbox ?? (inferredTier === 'l1_wasm' ? 'zero-FS/net' : inferredTier === 'l2_oci' ? 'OCI · mTLS SPIFFE' : 'AST-guarded'),
    biscuit_scope: cap.biscuit_scope ?? `${cap.capability.replace(/[.-]/g, ':')}:ro`,
  };
}

export interface CapabilitiesViewProps {
  onDataSourceChange?: (source: ApiSource) => void;
}

export function CapabilitiesView({ onDataSourceChange }: CapabilitiesViewProps = {}) {
  const { t } = useTranslation();
  const [capabilities, setCapabilities] = useState<EnrichedCapability[]>(FALLBACK_CAPABILITIES);
  const [source, setSource] = useState<ApiSource>('demo');
  const [filter, setFilter] = useState<CapabilityFilter>('all');

  useEffect(() => {
    const controller = new AbortController();
    void fetchCapabilities(FALLBACK_CAPABILITIES, { signal: controller.signal }).then((result) => {
      if (controller.signal.aborted) return;
      if (result.source === 'live') {
        // Never backfill live control-plane responses with static mock capabilities.
        setCapabilities(result.data.map(enrichCapability));
      } else {
        setCapabilities(FALLBACK_CAPABILITIES);
      }
      setSource(result.source);
      onDataSourceChange?.(result.source);
    });
    return () => controller.abort();
  }, [onDataSourceChange]);

  const filtered = useMemo(() => {
    if (filter === 'all') return capabilities;
    return capabilities.filter((cap) => cap.tier === filter);
  }, [capabilities, filter]);

  const filterTabs: ReadonlyArray<{ id: CapabilityFilter; label: string; count: number }> = [
    { id: 'all', label: t('capabilities.filterAll'), count: capabilities.length },
    {
      id: 'core',
      label: t('capabilities.filterCore'),
      count: capabilities.filter((c) => c.tier === 'core').length,
    },
    {
      id: 'l1_wasm',
      label: t('capabilities.filterL1'),
      count: capabilities.filter((c) => c.tier === 'l1_wasm').length,
    },
    {
      id: 'l2_oci',
      label: t('capabilities.filterL2'),
      count: capabilities.filter((c) => c.tier === 'l2_oci').length,
    },
  ];

  const tierLabel = (tier: EnrichedCapability['tier']) => {
    if (tier === 'l1_wasm') return t('capabilities.tierL1');
    if (tier === 'l2_oci') return t('capabilities.tierL2');
    return t('capabilities.tierCore');
  };

  const sandboxLabel = (sandbox: string) => {
    if (sandbox === 'zero-FS/net') return t('capabilities.sandboxZeroFsNet');
    if (sandbox.includes('mTLS')) return t('capabilities.sandboxMtlsOci');
    return t('capabilities.sandboxHostGuarded');
  };

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4 bg-[var(--bg-canvas)]">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 max-w-6xl">
        <div>
          <div className="flex items-center gap-2">
            <Puzzle className="w-5 h-5 text-[var(--accent-primary)]" />
            <h1 className="text-lg font-semibold m-0">{t('shells.capabilitiesTitle')}</h1>
          </div>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5 m-0">
            {t('shells.capabilitiesDesc')}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone={source === 'live' ? 'healthy' : 'warning'} mono>
            {source === 'live' ? t('shells.capabilitiesSourceLive') : t('shells.capabilitiesSourceDemo')}
          </Badge>
          <Badge tone="accent" mono>
            {t('shells.phaseBadge')}
          </Badge>
        </div>
      </div>

      {/* Filter Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2 max-w-6xl border-b border-[var(--border-subtle)] pb-2">
        <div role="tablist" aria-label={t('shells.capabilitiesTitle')} className="flex flex-wrap gap-1.5">
          {filterTabs.map((tab) => {
            const active = filter === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                data-testid={`cap-filter-${tab.id}`}
                onClick={() => setFilter(tab.id)}
                className={`inline-flex items-center gap-1.5 h-8 px-3 rounded-md text-xs font-medium border transition-colors cursor-pointer ${
                  active
                    ? 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)] border-[var(--accent-primary)]/40'
                    : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
                }`}
              >
                <span>{tab.label}</span>
                <span className="font-mono text-[10px] opacity-80 tabular-nums">{tab.count}</span>
              </button>
            );
          })}
        </div>
        <span className="font-mono text-[11px] text-[var(--text-secondary)] tabular-nums">
          {t('capabilities.summaryTotal', { count: filtered.length })}
        </span>
      </div>

      {/* Catalog Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-w-6xl">
        {filtered.map((cap) => {
          const isHigh = cap.risk_level.toLowerCase() === 'high' || cap.requires_hitl;
          const tierTone =
            cap.tier === 'l1_wasm' ? 'healthy' : cap.tier === 'l2_oci' ? 'accent' : 'neutral';

          return (
            <Card
              key={cap.capability}
              data-testid={`cap-card-${cap.capability}`}
              className="p-4 space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-mono text-xs font-semibold text-[var(--text-primary)] truncate">
                    {cap.capability}
                  </span>
                  <Badge tone={tierTone} mono>
                    {tierLabel(cap.tier)}
                  </Badge>
                </div>
                <div className="flex items-center gap-1">
                  <Badge tone={isHigh ? 'warning' : 'healthy'} mono>
                    {t('shells.capabilitiesRisk', { level: cap.risk_level })}
                  </Badge>
                  {cap.version && (
                    <Badge tone="neutral" mono>
                      v{cap.version}
                    </Badge>
                  )}
                </div>
              </div>

              {cap.description && (
                <p className="text-xs text-[var(--text-secondary)] m-0 leading-relaxed">
                  {cap.description}
                </p>
              )}

              {/* Runtime Constraints */}
              <div className="grid grid-cols-3 gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-2 text-[11px]">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-1 text-[var(--text-secondary)]">
                    <Zap className="w-3 h-3" />
                    <span>{t('capabilities.labelColdStart')}</span>
                  </div>
                  <div className="font-mono font-semibold tabular-nums">{cap.cold_start_ms}</div>
                </div>
                <div className="space-y-0.5">
                  <div className="flex items-center gap-1 text-[var(--text-secondary)]">
                    <Cpu className="w-3 h-3" />
                    <span>{t('capabilities.labelFuelCap')}</span>
                  </div>
                  <div className="font-mono font-semibold tabular-nums truncate">{cap.fuel_cap}</div>
                </div>
                <div className="space-y-0.5">
                  <div className="flex items-center gap-1 text-[var(--text-secondary)]">
                    <Box className="w-3 h-3" />
                    <span>{t('capabilities.labelMemCap')}</span>
                  </div>
                  <div className="font-mono font-semibold tabular-nums">{cap.memory_cap_mb} MB</div>
                </div>
              </div>

              {/* Security & Governance Badges */}
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge tone={cap.sandbox === 'zero-FS/net' ? 'healthy' : 'neutral'} mono>
                  <Lock className="w-3 h-3" />
                  {sandboxLabel(cap.sandbox)}
                </Badge>
                <Badge tone="neutral" mono>
                  <KeyRound className="w-3 h-3" />
                  {cap.biscuit_scope}
                </Badge>
                {cap.requires_hitl ? (
                  <Badge tone="warning" mono>
                    <ShieldAlert className="w-3 h-3" />
                    {t('shells.capabilitiesHitl')}
                  </Badge>
                ) : (
                  <Badge tone="accent" mono>
                    <ShieldCheck className="w-3 h-3" />
                    {t('shells.capabilitiesReadonly')}
                  </Badge>
                )}
                {cap.tnr && (
                  <Badge tone="healthy" mono>
                    {t('shells.capabilitiesTnr')}
                  </Badge>
                )}
              </div>
            </Card>
          );
        })}
      </div>
    </div>
  );
}
