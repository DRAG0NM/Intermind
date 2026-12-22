import { useState } from 'react';
import {
  Activity,
  Container,
  Database,
  GlobeLock,
  Network,
  Server,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Card } from '@/design-system';

type AssetTab = 'hosts' | 'k8s' | 'databases' | 'nginx';

interface HostInventoryItem {
  id: string;
  hostname: string;
  zone: string;
  transport: 'quic' | 'yamux';
  rttMs: string;
  cpuPct: number;
  memPct: number;
  probeVersion: string;
  status: 'online' | 'degraded';
}

interface EbpfEdgeItem {
  id: string;
  source: string;
  dest: string;
  port: number;
  proto: string;
  rttP95Ms: string;
  retransmits: number;
  throughput: string;
}

interface K8sWorkloadItem {
  id: string;
  workload: string;
  namespace: string;
  revisionTransition: string;
  replicas: string;
  imageTag: string;
  drift: 'drift' | 'synced';
  status: 'warning' | 'healthy';
}

interface DatabaseInstanceItem {
  id: string;
  instance: string;
  engine: string;
  poolUsed: number;
  poolMax: number;
  active: number;
  waiting: number;
  lag: string;
  mode: string;
}

interface NginxTlsItem {
  id: string;
  gateway: string;
  sni: string;
  tlsVersion: string;
  ttlDays: number;
  upstream5xx: string;
  alpn: string;
}

const HOSTS: HostInventoryItem[] = [
  {
    id: 'host-01',
    hostname: 'edge-gw-01.prod',
    zone: 'ap-east-1a',
    transport: 'quic',
    rttMs: '4.2 ms',
    cpuPct: 38,
    memPct: 61,
    probeVersion: 'intermind-agent 1.1.0',
    status: 'online',
  },
  {
    id: 'host-02',
    hostname: 'checkout-node-04.prod',
    zone: 'ap-east-1b',
    transport: 'quic',
    rttMs: '5.8 ms',
    cpuPct: 79,
    memPct: 84,
    probeVersion: 'intermind-agent 1.1.0',
    status: 'degraded',
  },
  {
    id: 'host-03',
    hostname: 'pg-pool-node-02.prod',
    zone: 'ap-east-1c',
    transport: 'yamux',
    rttMs: '11.4 ms',
    cpuPct: 64,
    memPct: 72,
    probeVersion: 'intermind-agent 1.1.0',
    status: 'online',
  },
];

const EBPF_EDGES: EbpfEdgeItem[] = [
  {
    id: 'edge-01',
    source: 'nginx-edge-01',
    dest: 'checkout-api',
    port: 8443,
    proto: 'HTTP/2',
    rttP95Ms: '142 ms',
    retransmits: 14,
    throughput: '48.2 MB/s',
  },
  {
    id: 'edge-02',
    source: 'checkout-api',
    dest: 'pgbouncer-checkout',
    port: 6432,
    proto: 'TCP/PG',
    rttP95Ms: '1240 ms',
    retransmits: 47,
    throughput: '19.6 MB/s',
  },
  {
    id: 'edge-03',
    source: 'pgbouncer-checkout',
    dest: 'checkout-pg-primary',
    port: 5432,
    proto: 'TCP/PG',
    rttP95Ms: '18.4 ms',
    retransmits: 3,
    throughput: '18.9 MB/s',
  },
  {
    id: 'edge-04',
    source: 'checkout-api',
    dest: 'redis-session-01',
    port: 6379,
    proto: 'RESP3',
    rttP95Ms: '1.9 ms',
    retransmits: 0,
    throughput: '9.1 MB/s',
  },
];

const K8S_WORKLOADS: K8sWorkloadItem[] = [
  {
    id: 'k8s-01',
    workload: 'checkout-api',
    namespace: 'checkout',
    revisionTransition: 'rev41 → rev42',
    replicas: '6 / 6',
    imageTag: 'ghcr.io/intermind/checkout:42.3',
    drift: 'drift',
    status: 'warning',
  },
  {
    id: 'k8s-02',
    workload: 'orders-worker',
    namespace: 'checkout',
    revisionTransition: 'rev18 → rev18',
    replicas: '4 / 4',
    imageTag: 'ghcr.io/intermind/orders:18.1',
    drift: 'synced',
    status: 'healthy',
  },
  {
    id: 'k8s-03',
    workload: 'payments-gateway',
    namespace: 'payments',
    revisionTransition: 'rev29 → rev29',
    replicas: '3 / 3',
    imageTag: 'ghcr.io/intermind/payments:29.0',
    drift: 'synced',
    status: 'healthy',
  },
];

const DB_INSTANCES: DatabaseInstanceItem[] = [
  {
    id: 'db-01',
    instance: 'checkout-pg-primary',
    engine: 'PostgreSQL 17 + pgvector',
    poolUsed: 100,
    poolMax: 100,
    active: 98,
    waiting: 42,
    lag: '0 ms (primary)',
    mode: 'PgBouncer tx',
  },
  {
    id: 'db-02',
    instance: 'checkout-pg-replica-01',
    engine: 'PostgreSQL 17',
    poolUsed: 34,
    poolMax: 100,
    active: 14,
    waiting: 0,
    lag: '18 ms',
    mode: 'PgBouncer tx',
  },
  {
    id: 'db-03',
    instance: 'intermind-memory-db',
    engine: 'PostgreSQL 17 + pgvector',
    poolUsed: 22,
    poolMax: 60,
    active: 6,
    waiting: 0,
    lag: '0 ms (primary)',
    mode: 'session',
  },
];

const NGINX_TLS_ITEMS: NginxTlsItem[] = [
  {
    id: 'tls-01',
    gateway: 'nginx-edge-01',
    sni: 'checkout.prod.intermind.io',
    tlsVersion: 'TLS 1.3',
    ttlDays: 9,
    upstream5xx: '18.4%',
    alpn: 'intermind-tunnel/1',
  },
  {
    id: 'tls-02',
    gateway: 'nginx-edge-02',
    sni: 'api.prod.intermind.io',
    tlsVersion: 'TLS 1.3',
    ttlDays: 64,
    upstream5xx: '0.1%',
    alpn: 'h2',
  },
  {
    id: 'tls-03',
    gateway: 'nginx-internal-01',
    sni: 'mcp.mesh.intermind.internal',
    tlsVersion: 'TLS 1.3 mTLS',
    ttlDays: 180,
    upstream5xx: '0.0%',
    alpn: 'intermind-tunnel/1',
  },
];

export function AssetsView() {
  const { t } = useTranslation();
  const [activeTab, setActiveTab] = useState<AssetTab>('hosts');

  const tabs: ReadonlyArray<{ id: AssetTab; label: string; icon: typeof Server }> = [
    { id: 'hosts', label: t('assets.tabHosts'), icon: Network },
    { id: 'k8s', label: t('assets.tabK8s'), icon: Container },
    { id: 'databases', label: t('assets.tabDatabases'), icon: Database },
    { id: 'nginx', label: t('assets.tabNginx'), icon: GlobeLock },
  ];

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4 bg-[var(--bg-canvas)]">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 max-w-6xl">
        <div>
          <div className="flex items-center gap-2">
            <Server className="w-5 h-5 text-[var(--accent-primary)]" />
            <h1 className="text-lg font-semibold m-0">{t('shells.assetsTitle')}</h1>
          </div>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5 m-0">
            {t('assets.subtitle')}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone="healthy" mono>
            ALPN intermind-tunnel/1
          </Badge>
          <Badge tone="accent" mono>
            {t('shells.phaseBadge')}
          </Badge>
        </div>
      </div>

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 max-w-6xl">
        <Card className="p-3 space-y-1">
          <div className="text-[11px] text-[var(--text-secondary)]">{t('assets.kpiHostsOnline')}</div>
          <div className="flex items-baseline justify-between">
            <span className="font-mono text-lg font-semibold tabular-nums">3/3</span>
            <Badge tone="healthy" mono>quinn ↔ quic-go</Badge>
          </div>
        </Card>
        <Card className="p-3 space-y-1">
          <div className="text-[11px] text-[var(--text-secondary)]">{t('assets.kpiEbpfEdges')}</div>
          <div className="flex items-baseline justify-between">
            <span className="font-mono text-lg font-semibold tabular-nums">{EBPF_EDGES.length}</span>
            <Badge tone="accent" mono>
              <Activity className="w-3 h-3" />
              eBPF
            </Badge>
          </div>
        </Card>
        <Card className="p-3 space-y-1">
          <div className="text-[11px] text-[var(--text-secondary)]">{t('assets.kpiPgPool')}</div>
          <div className="flex items-baseline justify-between">
            <span className="font-mono text-lg font-semibold tabular-nums text-[var(--status-critical)]">
              100/100
            </span>
            <Badge tone="critical">{t('assets.poolSaturated')}</Badge>
          </div>
        </Card>
        <Card className="p-3 space-y-1">
          <div className="text-[11px] text-[var(--text-secondary)]">{t('assets.kpiTlsMinTtl')}</div>
          <div className="flex items-baseline justify-between">
            <span className="font-mono text-lg font-semibold tabular-nums text-[var(--status-warning)]">
              {t('assets.ttlDays', { days: 9 })}
            </span>
            <Badge tone="warning">{t('assets.ttlExpiring')}</Badge>
          </div>
        </Card>
      </div>

      {/* Domain Tabs */}
      <div
        role="tablist"
        aria-label={t('shells.assetsTitle')}
        className="flex flex-wrap items-center gap-1.5 border-b border-[var(--border-subtle)] pb-2 max-w-6xl"
      >
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              data-testid={`assets-tab-${tab.id}`}
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-1.5 h-8 px-3 rounded-md text-xs font-medium border transition-colors cursor-pointer ${
                active
                  ? 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)] border-[var(--accent-primary)]/40'
                  : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      <div className="max-w-6xl space-y-4">
        {activeTab === 'hosts' && (
          <>
            <Card className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 text-[var(--text-secondary)]">
                    <th className="py-2.5 px-3 font-medium">{t('assets.colHost')}</th>
                    <th className="py-2.5 px-3 font-medium">{t('assets.colTransport')}</th>
                    <th className="py-2.5 px-3 font-medium">{t('assets.colRtt')}</th>
                    <th className="py-2.5 px-3 font-medium">{t('assets.colResources')}</th>
                    <th className="py-2.5 px-3 font-medium">{t('assets.colProbe')}</th>
                    <th className="py-2.5 px-3 font-medium">{t('assets.colStatus')}</th>
                  </tr>
                </thead>
                <tbody>
                  {HOSTS.map((host) => (
                    <tr
                      key={host.id}
                      className="border-b border-[var(--border-subtle)] last:border-b-0 hover:bg-[var(--bg-elevated)]/40"
                    >
                      <td className="py-2.5 px-3">
                        <div className="font-mono font-semibold text-[var(--text-primary)]">
                          {host.hostname}
                        </div>
                        <div className="text-[11px] text-[var(--text-secondary)]">{host.zone}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <Badge tone={host.transport === 'quic' ? 'healthy' : 'warning'} mono>
                          {host.transport === 'quic'
                            ? t('assets.transportQuic')
                            : t('assets.transportYamux')}
                        </Badge>
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums">{host.rttMs}</td>
                      <td className="py-2.5 px-3 font-mono tabular-nums">
                        CPU {host.cpuPct}% · MEM {host.memPct}%
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--text-secondary)]">
                        {host.probeVersion}
                      </td>
                      <td className="py-2.5 px-3">
                        <Badge tone={host.status === 'online' ? 'healthy' : 'warning'}>
                          {host.status === 'online' ? 'ONLINE' : 'DEGRADED'}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>

            <Card className="p-4 space-y-3 overflow-x-auto">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-xs font-semibold m-0">{t('assets.edgesTitle')}</h2>
                <Badge tone="neutral" mono>
                  TCP / eBPF tracepoint
                </Badge>
              </div>
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] text-[var(--text-secondary)]">
                    <th className="py-2 px-2 font-medium">{t('assets.colSource')}</th>
                    <th className="py-2 px-2 font-medium">{t('assets.colDest')}</th>
                    <th className="py-2 px-2 font-medium">{t('assets.colPort')}</th>
                    <th className="py-2 px-2 font-medium">{t('assets.colProto')}</th>
                    <th className="py-2 px-2 font-medium">{t('assets.colRtt')} (P95)</th>
                    <th className="py-2 px-2 font-medium">{t('assets.colRetransmit')}</th>
                    <th className="py-2 px-2 font-medium">{t('assets.colThroughput')}</th>
                  </tr>
                </thead>
                <tbody>
                  {EBPF_EDGES.map((edge) => (
                    <tr
                      key={edge.id}
                      className="border-b border-[var(--border-subtle)] last:border-b-0"
                    >
                      <td className="py-2 px-2 font-mono">{edge.source}</td>
                      <td className="py-2 px-2 font-mono">{edge.dest}</td>
                      <td className="py-2 px-2 font-mono tabular-nums">{edge.port}</td>
                      <td className="py-2 px-2">
                        <Badge tone="neutral" mono>{edge.proto}</Badge>
                      </td>
                      <td
                        className={`py-2 px-2 font-mono tabular-nums ${
                          edge.retransmits > 20 ? 'text-[var(--status-critical)] font-semibold' : ''
                        }`}
                      >
                        {edge.rttP95Ms}
                      </td>
                      <td className="py-2 px-2 font-mono tabular-nums">{edge.retransmits}</td>
                      <td className="py-2 px-2 font-mono tabular-nums">{edge.throughput}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          </>
        )}

        {activeTab === 'k8s' && (
          <Card className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 text-[var(--text-secondary)]">
                  <th className="py-2.5 px-3 font-medium">{t('assets.colWorkload')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colNamespace')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colRevision')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colReplicas')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colImage')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colDrift')}</th>
                </tr>
              </thead>
              <tbody>
                {K8S_WORKLOADS.map((w) => (
                  <tr
                    key={w.id}
                    className="border-b border-[var(--border-subtle)] last:border-b-0 hover:bg-[var(--bg-elevated)]/40"
                  >
                    <td className="py-2.5 px-3 font-mono font-semibold">{w.workload}</td>
                    <td className="py-2.5 px-3 font-mono text-[var(--text-secondary)]">
                      {w.namespace}
                    </td>
                    <td className="py-2.5 px-3">
                      <Badge tone={w.drift === 'drift' ? 'warning' : 'neutral'} mono>
                        {w.revisionTransition}
                      </Badge>
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums">{w.replicas}</td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--text-secondary)]">
                      {w.imageTag}
                    </td>
                    <td className="py-2.5 px-3">
                      <Badge tone={w.drift === 'drift' ? 'warning' : 'healthy'}>
                        {w.drift === 'drift' ? t('assets.driftDetected') : t('assets.driftSynced')}
                      </Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        )}

        {activeTab === 'databases' && (
          <Card className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 text-[var(--text-secondary)]">
                  <th className="py-2.5 px-3 font-medium">{t('assets.colInstance')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colEngine')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colPoolUsage')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colActiveWaiting')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colLag')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colMode')}</th>
                </tr>
              </thead>
              <tbody>
                {DB_INSTANCES.map((db) => {
                  const ratio = Math.round((db.poolUsed / db.poolMax) * 100);
                  const saturated = ratio >= 95;
                  return (
                    <tr
                      key={db.id}
                      className="border-b border-[var(--border-subtle)] last:border-b-0 hover:bg-[var(--bg-elevated)]/40"
                    >
                      <td className="py-2.5 px-3 font-mono font-semibold">{db.instance}</td>
                      <td className="py-2.5 px-3 text-[var(--text-secondary)]">{db.engine}</td>
                      <td className="py-2.5 px-3 min-w-[180px]">
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <span
                            className={`font-mono font-semibold tabular-nums ${
                              saturated ? 'text-[var(--status-critical)]' : ''
                            }`}
                          >
                            {db.poolUsed}/{db.poolMax}
                          </span>
                          <Badge tone={saturated ? 'critical' : 'healthy'}>
                            {saturated ? t('assets.poolSaturated') : t('assets.poolHealthy')}
                          </Badge>
                        </div>
                        <div className="h-1.5 w-full rounded-full bg-[var(--bg-elevated)] overflow-hidden">
                          <div
                            className={`h-full rounded-full ${
                              saturated ? 'bg-[var(--status-critical)]' : 'bg-[var(--status-healthy)]'
                            }`}
                            style={{ width: `${ratio}%` }}
                          />
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums">
                        {db.active} / {db.waiting}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums">{db.lag}</td>
                      <td className="py-2.5 px-3">
                        <Badge tone="neutral" mono>{db.mode}</Badge>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </Card>
        )}

        {activeTab === 'nginx' && (
          <Card className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 text-[var(--text-secondary)]">
                  <th className="py-2.5 px-3 font-medium">{t('assets.colGateway')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colSni')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colTlsVersion')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colCertTtl')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colUpstream5xx')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colAlpn')}</th>
                </tr>
              </thead>
              <tbody>
                {NGINX_TLS_ITEMS.map((item) => {
                  const expiring = item.ttlDays <= 14;
                  const highErr = Number.parseFloat(item.upstream5xx) >= 5;
                  return (
                    <tr
                      key={item.id}
                      className="border-b border-[var(--border-subtle)] last:border-b-0 hover:bg-[var(--bg-elevated)]/40"
                    >
                      <td className="py-2.5 px-3 font-mono font-semibold">{item.gateway}</td>
                      <td className="py-2.5 px-3 font-mono text-[var(--text-secondary)]">
                        {item.sni}
                      </td>
                      <td className="py-2.5 px-3">
                        <Badge tone="neutral" mono>{item.tlsVersion}</Badge>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="flex items-center gap-1.5">
                          <Badge tone={expiring ? 'warning' : 'healthy'} mono>
                            {t('assets.ttlDays', { days: item.ttlDays })}
                          </Badge>
                          <Badge tone={expiring ? 'warning' : 'healthy'}>
                            {expiring ? t('assets.ttlExpiring') : t('assets.ttlValid')}
                          </Badge>
                        </div>
                      </td>
                      <td
                        className={`py-2.5 px-3 font-mono tabular-nums font-semibold ${
                          highErr ? 'text-[var(--status-critical)]' : 'text-[var(--status-healthy)]'
                        }`}
                      >
                        {item.upstream5xx}
                      </td>
                      <td className="py-2.5 px-3">
                        <Badge tone="accent" mono>{item.alpn}</Badge>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </Card>
        )}
      </div>
    </div>
  );
}
