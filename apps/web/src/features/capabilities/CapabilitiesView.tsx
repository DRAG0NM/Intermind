import { useEffect, useState } from 'react';
import { Puzzle, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Card } from '@/design-system';
import { fetchCapabilities, type ApiSource, type CapabilityManifestDto } from '@/shared';

const FALLBACK_CAPABILITIES: CapabilityManifestDto[] = [
  {
    capability: 'k8s.rollout_rollback',
    description: 'Transactional rollback of Kubernetes Deployment to last known healthy snapshot.',
    version: '1.0.0',
    risk_level: 'high',
    requires_hitl: true,
    tnr: { observation_window_sec: 180, rollback_action: 'k8s.rollout_undo' },
  },
  {
    capability: 'pg.stat_activity',
    description: 'AST-guarded read-only PostgreSQL active connection and wait queue snapshot.',
    version: '1.0.0',
    risk_level: 'low',
    requires_hitl: false,
  },
  {
    capability: 'monty.code_mode',
    description: 'Sandboxed AsyncMonty code execution for batched read-only telemetry analysis.',
    version: '1.0.0',
    risk_level: 'low',
    requires_hitl: false,
  },
  {
    capability: 'k8s.deployment_diff',
    description: 'Compare active Deployment spec against previous revisions for env/limit drift.',
    version: '1.0.0',
    risk_level: 'low',
    requires_hitl: false,
  },
];

export interface CapabilitiesViewProps {
  onDataSourceChange?: (source: ApiSource) => void;
}

export function CapabilitiesView({ onDataSourceChange }: CapabilitiesViewProps = {}) {
  const { t } = useTranslation();
  const [capabilities, setCapabilities] = useState<CapabilityManifestDto[]>(FALLBACK_CAPABILITIES);
  const [source, setSource] = useState<ApiSource>('demo');

  useEffect(() => {
    const controller = new AbortController();
    void fetchCapabilities(FALLBACK_CAPABILITIES, { signal: controller.signal }).then((result) => {
      if (controller.signal.aborted) return;
      setCapabilities(result.data);
      setSource(result.source);
      onDataSourceChange?.(result.source);
    });
    return () => controller.abort();
  }, [onDataSourceChange]);

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4 bg-[var(--bg-canvas)]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <Puzzle className="w-5 h-5 text-[var(--accent-primary)]" />
            <h1 className="text-lg font-semibold m-0">{t('shells.capabilitiesTitle')}</h1>
          </div>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5 m-0">
            {t('shells.capabilitiesDesc')}
          </p>
        </div>
        <Badge tone={source === 'live' ? 'healthy' : 'warning'} mono>
          {source === 'live' ? t('shells.capabilitiesSourceLive') : t('shells.capabilitiesSourceDemo')}
        </Badge>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-w-5xl">
        {capabilities.map((cap) => {
          const isHigh = cap.risk_level.toLowerCase() === 'high' || cap.requires_hitl;
          return (
            <Card key={cap.capability} className="p-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-[var(--text-primary)]">
                  {cap.capability}
                </span>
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
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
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
