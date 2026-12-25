import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Container,
  Database,
  Globe,
  GlobeLock,
  Network,
  RefreshCw,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge, Button, Card } from '@/design-system';
import {
  DEFAULT_REGION_LEASES,
  fetchDatabases,
  fetchFederatedClusters,
  fetchK8sDeployments,
  fetchNginxUpstreams,
  fetchRegionLeases,
  triggerRegionFailover,
  type ApiSource,
  type DatabaseInstanceDto,
  type FederatedClusterDto,
  type K8sDeploymentDto,
  type NginxUpstreamDto,
  type RegionFailoverResponse,
  type RegionHealthState,
  type RegionLeaseDto,
} from '@/shared';

type AssetTab = 'hosts' | 'k8s' | 'databases' | 'nginx';

interface HostInventoryItem {
  id: string;
  cluster: string;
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
  cluster: string;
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
  cluster: string;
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
  cluster: string;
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
  cluster: string;
  gateway: string;
  sni: string;
  tlsVersion: string;
  ttlDays: number;
  upstream5xx: string;
  alpn: string;
}

const FEDERATED_CLUSTERS: FederatedClusterDto[] = [
  {
    id: 'prod-us-east',
    region: 'us-east-1',
    status: 'healthy',
    nodeCount: 18,
    crossClusterLinksHealthy: 2,
    crossClusterLinksTotal: 2,
    avgRttMs: 4.2,
    transport: 'quic',
  },
  {
    id: 'prod-eu-west',
    region: 'eu-west-1',
    status: 'healthy',
    nodeCount: 14,
    crossClusterLinksHealthy: 2,
    crossClusterLinksTotal: 2,
    avgRttMs: 6.8,
    transport: 'quic',
  },
  {
    id: 'prod-ap-sg',
    region: 'ap-southeast-1',
    status: 'degraded',
    nodeCount: 12,
    crossClusterLinksHealthy: 1,
    crossClusterLinksTotal: 2,
    avgRttMs: 14.6,
    transport: 'yamux',
  },
];

const HOSTS: HostInventoryItem[] = [
  {
    id: 'host-01',
    cluster: 'prod-us-east',
    hostname: 'edge-gw-01.prod',
    zone: 'us-east-1a',
    transport: 'quic',
    rttMs: '4.2 ms',
    cpuPct: 38,
    memPct: 61,
    probeVersion: 'intermind-agent 1.1.0',
    status: 'online',
  },
  {
    id: 'host-02',
    cluster: 'prod-ap-sg',
    hostname: 'checkout-node-04.prod',
    zone: 'ap-southeast-1b',
    transport: 'quic',
    rttMs: '5.8 ms',
    cpuPct: 79,
    memPct: 84,
    probeVersion: 'intermind-agent 1.1.0',
    status: 'degraded',
  },
  {
    id: 'host-03',
    cluster: 'prod-eu-west',
    hostname: 'pg-pool-node-02.prod',
    zone: 'eu-west-1c',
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
    cluster: 'prod-us-east',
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
    cluster: 'prod-ap-sg',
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
    cluster: 'prod-eu-west',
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
    cluster: 'prod-us-east',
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
    cluster: 'prod-ap-sg',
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
    cluster: 'prod-us-east',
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
    cluster: 'prod-eu-west',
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
    cluster: 'prod-ap-sg',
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
    cluster: 'prod-eu-west',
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
    cluster: 'prod-us-east',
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
    cluster: 'prod-ap-sg',
    gateway: 'nginx-edge-01',
    sni: 'checkout.prod.intermind.io',
    tlsVersion: 'TLS 1.3',
    ttlDays: 9,
    upstream5xx: '18.4%',
    alpn: 'intermind-tunnel/1',
  },
  {
    id: 'tls-02',
    cluster: 'prod-us-east',
    gateway: 'nginx-edge-02',
    sni: 'api.prod.intermind.io',
    tlsVersion: 'TLS 1.3',
    ttlDays: 64,
    upstream5xx: '0.1%',
    alpn: 'h2',
  },
  {
    id: 'tls-03',
    cluster: 'prod-eu-west',
    gateway: 'nginx-internal-01',
    sni: 'mcp.mesh.intermind.internal',
    tlsVersion: 'TLS 1.3 mTLS',
    ttlDays: 180,
    upstream5xx: '0.0%',
    alpn: 'intermind-tunnel/1',
  },
];

export interface AssetsViewProps {
  onDataSourceChange?: (source: ApiSource) => void;
}

function mapK8sDeployment(dto: K8sDeploymentDto, idx: number): K8sWorkloadItem {
  const rev = typeof dto.revision === 'number' ? dto.revision : 1;
  const history = Array.isArray(dto.rollout_history) ? dto.rollout_history : [];
  const prevRev =
    history.length >= 2 && typeof history[history.length - 2]?.revision === 'number'
      ? history[history.length - 2].revision
      : rev;
  const totalReplicas = typeof dto.replicas === 'number' ? dto.replicas : 0;
  const availReplicas = typeof dto.available_replicas === 'number' ? dto.available_replicas : totalReplicas;
  const isDrift =
    dto.status === 'degraded' ||
    dto.status === 'progressing' ||
    availReplicas < totalReplicas ||
    prevRev !== rev;
  return {
    id: dto.id ?? dto.urn ?? `k8s-live-${idx}`,
    cluster: dto.cluster ?? dto.labels?.cluster ?? 'prod-us-east',
    workload: dto.name ?? dto.urn ?? 'unknown',
    namespace: dto.namespace ?? 'default',
    revisionTransition: prevRev !== rev ? `rev${prevRev} → rev${rev}` : `rev${rev}`,
    replicas: `${availReplicas} / ${totalReplicas}`,
    imageTag: dto.image ?? 'unknown',
    drift: isDrift ? 'drift' : 'synced',
    status: isDrift ? 'warning' : 'healthy',
  };
}

function mapDatabaseInstance(dto: DatabaseInstanceDto, idx: number): DatabaseInstanceItem {
  const maxConns = typeof dto.pool_max_conns === 'number' && dto.pool_max_conns > 0 ? dto.pool_max_conns : 100;
  const activeConns = typeof dto.pool_active_conns === 'number' ? dto.pool_active_conns : 0;
  const waitingVal = Number(dto.metadata?.waiting ?? 0);
  return {
    id: dto.id ?? dto.urn ?? `db-live-${idx}`,
    cluster: dto.metadata?.cluster ?? 'prod-us-east',
    instance: dto.name ?? dto.database_name ?? dto.urn ?? 'unknown',
    engine: dto.engine ?? 'postgres',
    poolUsed: activeConns,
    poolMax: maxConns,
    active: activeConns,
    waiting: Number.isFinite(waitingVal) ? waitingVal : 0,
    lag: dto.metadata?.replica_lag ?? (dto.status === 'online' ? '0 ms' : dto.status ?? 'n/a'),
    mode: dto.metadata?.pool_mode ?? dto.engine ?? 'session',
  };
}

function mapNginxUpstreams(items: NginxUpstreamDto[]): NginxTlsItem[] {
  const rows: NginxTlsItem[] = [];
  items.forEach((u, uIdx) => {
    const vhosts = Array.isArray(u.vhosts) ? u.vhosts : [];
    const backends = Array.isArray(u.backends) ? u.backends : [];
    const failedCount = backends.filter((b) => b.status && b.status !== 'up').length;
    const errSummary =
      backends.length > 0
        ? `${((failedCount / backends.length) * 100).toFixed(1)}%`
        : u.status === 'healthy'
          ? '0.0%'
          : u.status ?? 'n/a';
    const alpn = u.version_tag ?? (u.last_test_passed ? 'verified' : 'unverified');
    const cluster = u.cluster ?? 'prod-us-east';

    if (vhosts.length === 0) {
      rows.push({
        id: u.id ?? u.urn ?? `nginx-live-${uIdx}`,
        cluster,
        gateway: u.name ?? u.urn ?? 'unknown',
        sni: u.cluster ?? u.host_urn ?? 'n/a',
        tlsVersion: 'HTTP',
        ttlDays: 365,
        upstream5xx: errSummary,
        alpn,
      });
      return;
    }

    vhosts.forEach((vh, vIdx) => {
      let ttlDays = 365;
      if (vh.cert_expires_at) {
        const expMs = Date.parse(vh.cert_expires_at);
        if (Number.isFinite(expMs)) {
          ttlDays = Math.max(0, Math.floor((expMs - Date.now()) / (1000 * 60 * 60 * 24)));
        }
      }
      rows.push({
        id: `${u.id ?? u.urn ?? `nginx-live-${uIdx}`}-${vIdx}`,
        cluster,
        gateway: u.name ?? u.urn ?? 'unknown',
        sni: vh.server_name ?? u.cluster ?? 'n/a',
        tlsVersion: vh.tls_enabled ? 'TLS 1.3' : 'HTTP',
        ttlDays,
        upstream5xx: errSummary,
        alpn,
      });
    });
  });
  return rows;
}

export function AssetsView({ onDataSourceChange }: AssetsViewProps = {}) {
  const { t } = useTranslation();
  const [activeTab, setActiveTab] = useState<AssetTab>('hosts');
  const [clusters, setClusters] = useState<FederatedClusterDto[]>(FEDERATED_CLUSTERS);
  const [clustersSource, setClustersSource] = useState<ApiSource>('demo');
  const [selectedCluster, setSelectedCluster] = useState<string>('all');
  const [regionLeases, setRegionLeases] = useState<RegionLeaseDto[]>(() =>
    DEFAULT_REGION_LEASES.map((lease) => ({ ...lease })),
  );
  const [leasesSource, setLeasesSource] = useState<ApiSource>('demo');
  const [failoverBusyRegion, setFailoverBusyRegion] = useState<string | null>(null);
  const [failoverPreview, setFailoverPreview] = useState<{
    data: RegionFailoverResponse;
    source: ApiSource;
    simulated: boolean;
  } | null>(null);
  const [failoverConfirmed, setFailoverConfirmed] = useState<{
    data: RegionFailoverResponse;
    source: ApiSource;
    simulated: boolean;
  } | null>(null);
  const [failoverError, setFailoverError] = useState<string | null>(null);
  const [failoverLeaseToken, setFailoverLeaseToken] = useState('');
  const [failoverForceFence, setFailoverForceFence] = useState(false);
  const [k8sWorkloads, setK8sWorkloads] = useState<K8sWorkloadItem[]>(K8S_WORKLOADS);
  const [dbInstances, setDbInstances] = useState<DatabaseInstanceItem[]>(DB_INSTANCES);
  const [nginxItems, setNginxItems] = useState<NginxTlsItem[]>(NGINX_TLS_ITEMS);
  const [k8sSource, setK8sSource] = useState<ApiSource>('demo');
  const [dbSource, setDbSource] = useState<ApiSource>('demo');
  const [nginxSource, setNginxSource] = useState<ApiSource>('demo');
  const [assetsProvenance, setAssetsProvenance] = useState<'live' | 'partial' | 'demo'>('demo');
  const [liveEndpointCount, setLiveEndpointCount] = useState(0);
  const [syncing, setSyncing] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    setSyncing(true);
    void Promise.all([
      fetchFederatedClusters(FEDERATED_CLUSTERS, { signal: controller.signal }),
      fetchRegionLeases(controller.signal),
      fetchK8sDeployments([], { signal: controller.signal }),
      fetchDatabases([], { signal: controller.signal }),
      fetchNginxUpstreams([], { signal: controller.signal }),
    ]).then(([clustersRes, leasesRes, k8sRes, dbRes, nginxRes]) => {
      if (controller.signal.aborted) return;
      setSyncing(false);

      if (clustersRes.source === 'live') {
        setClusters(clustersRes.data);
        setClustersSource('live');
        setSelectedCluster((prev) =>
          prev === 'all' || clustersRes.data.some((c) => c.id === prev) ? prev : 'all',
        );
      } else {
        setClustersSource('demo');
      }

      if (leasesRes.source === 'live') {
        setRegionLeases(leasesRes.data);
        setLeasesSource('live');
      } else {
        setLeasesSource('demo');
      }

      if (k8sRes.source === 'live') {
        setK8sWorkloads(k8sRes.data.map(mapK8sDeployment));
        setK8sSource('live');
      } else {
        setK8sSource('demo');
      }
      if (dbRes.source === 'live') {
        setDbInstances(dbRes.data.map(mapDatabaseInstance));
        setDbSource('live');
      } else {
        setDbSource('demo');
      }
      if (nginxRes.source === 'live') {
        setNginxItems(mapNginxUpstreams(nginxRes.data));
        setNginxSource('live');
      } else {
        setNginxSource('demo');
      }

      const sources: ApiSource[] = [
        clustersRes.source,
        leasesRes.source,
        k8sRes.source,
        dbRes.source,
        nginxRes.source,
      ];
      const liveCount = sources.filter((s) => s === 'live').length;
      const allLive = liveCount === sources.length;
      const nextProvenance: 'live' | 'partial' | 'demo' = allLive
        ? 'live'
        : liveCount > 0
          ? 'partial'
          : 'demo';
      setLiveEndpointCount(liveCount);
      setAssetsProvenance(nextProvenance);
      // Never mark the global page live unless all primary control-plane sources succeeded.
      onDataSourceChange?.(allLive ? 'live' : 'demo');
    });
    return () => controller.abort();
  }, [onDataSourceChange]);

  const resolveTargetRegion = (sourceRegion: string): string => {
    const activeCandidate = regionLeases.find(
      (item) => item.region !== sourceRegion && item.healthState === 'active',
    );
    if (activeCandidate) return activeCandidate.region;
    const fallbackCandidate = regionLeases.find((item) => item.region !== sourceRegion);
    return fallbackCandidate?.region ?? 'us-east-1';
  };

  const handleDryRunFailover = async (sourceRegion: string) => {
    const targetRegion = resolveTargetRegion(sourceRegion);
    const sourceLease = regionLeases.find((item) => item.region === sourceRegion);
    const targetLease = regionLeases.find((item) => item.region === targetRegion);
    setFailoverBusyRegion(sourceRegion);
    setFailoverConfirmed(null);
    setFailoverError(null);
    setFailoverLeaseToken('');
    setFailoverForceFence(false);
    const res = await triggerRegionFailover(
      {
        sourceRegion,
        targetRegion,
        targetInstanceId: targetLease?.leaderInstanceId,
        expectedEpoch: sourceLease?.epoch,
        dryRun: true,
      },
      undefined,
      { demoMode: leasesSource === 'demo' },
    );
    setFailoverBusyRegion(null);
    if (!res.ok) {
      setFailoverPreview(null);
      setFailoverError(res.error);
      return;
    }
    setFailoverPreview({ data: res.data, source: res.source, simulated: res.simulated });
  };

  const handleConfirmFailover = async () => {
    if (!failoverPreview) return;
    const { sourceRegion, targetRegion } = failoverPreview.data;
    const sourceLease = regionLeases.find((item) => item.region === sourceRegion);
    const targetLease = regionLeases.find((item) => item.region === targetRegion);
    setFailoverBusyRegion(sourceRegion);
    setFailoverError(null);
    const trimmedLeaseToken = failoverLeaseToken.trim() || undefined;
    const res = await triggerRegionFailover(
      {
        sourceRegion,
        targetRegion,
        targetInstanceId: targetLease?.leaderInstanceId ?? failoverPreview.data.newLeaderInstanceId,
        expectedEpoch: sourceLease?.epoch ?? failoverPreview.data.previousEpoch,
        leaseToken: trimmedLeaseToken,
        dryRun: false,
        forceFence: failoverForceFence,
        idempotencyKey: `failover-${sourceRegion}-${targetRegion}-${sourceLease?.epoch ?? 0}`,
      },
      undefined,
      { demoMode: false },
    );
    setFailoverBusyRegion(null);
    setFailoverPreview(null);
    setFailoverLeaseToken('');
    setFailoverForceFence(false);

    // STRICT WRITE HONESTY: Never mutate local regionLeases on error or simulated response!
    if (!res.ok) {
      setFailoverConfirmed(null);
      setFailoverError(res.error);
      return;
    }

    setFailoverConfirmed({ data: res.data, source: res.source, simulated: res.simulated });

    if (res.source !== 'live' || res.simulated) {
      return;
    }

    setRegionLeases((prev) =>
      prev.map((lease) => {
        if (lease.region === res.data.sourceRegion) {
          if (res.data.sourceLease) {
            return { ...lease, ...res.data.sourceLease };
          }
          return {
            ...lease,
            healthState: 'fenced',
            failoverCount: lease.failoverCount + 1,
          };
        }
        if (lease.region === res.data.targetRegion) {
          if (res.data.targetLease) {
            return { ...lease, ...res.data.targetLease };
          }
          return {
            ...lease,
            leaderInstanceId: res.data.newLeaderInstanceId,
            epoch: res.data.newEpoch,
            healthState: 'active',
          };
        }
        return lease;
      }),
    );
  };

  const leaseHealthMeta = (state: RegionHealthState) => {
    if (state === 'active') {
      return { tone: 'healthy' as const, label: t('assets.leaseHealthActive') };
    }
    if (state === 'degraded') {
      return { tone: 'warning' as const, label: t('assets.leaseHealthDegraded') };
    }
    if (state === 'draining') {
      return { tone: 'warning' as const, label: t('assets.leaseHealthDraining') };
    }
    return { tone: 'critical' as const, label: t('assets.leaseHealthFenced') };
  };

  const matchesCluster = (cluster: string) =>
    selectedCluster === 'all' || cluster === selectedCluster;

  const filteredHosts = HOSTS.filter((h) => matchesCluster(h.cluster));
  const filteredEbpfEdges = EBPF_EDGES.filter((e) => matchesCluster(e.cluster));
  const filteredK8s = k8sWorkloads.filter((w) => matchesCluster(w.cluster));
  const filteredDbs = dbInstances.filter((d) => matchesCluster(d.cluster));
  const filteredNginx = nginxItems.filter((n) => matchesCluster(n.cluster));
  const totalFederatedNodes = clusters.reduce((sum, c) => sum + c.nodeCount, 0);

  const peakDb = filteredDbs.reduce<DatabaseInstanceItem | null>((best, curr) => {
    if (!best) return curr;
    const bestRatio = best.poolMax > 0 ? best.poolUsed / best.poolMax : 0;
    const currRatio = curr.poolMax > 0 ? curr.poolUsed / curr.poolMax : 0;
    return currRatio > bestRatio ? curr : best;
  }, null);
  const peakDbRatio = peakDb && peakDb.poolMax > 0 ? Math.round((peakDb.poolUsed / peakDb.poolMax) * 100) : 0;
  const minTtlDays =
    filteredNginx.length > 0 ? Math.min(...filteredNginx.map((item) => item.ttlDays)) : null;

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
          {assetsProvenance === 'live' ? (
            <Badge tone="healthy" mono data-testid="assets-source-badge">
              {t('assets.sourceLive')}
            </Badge>
          ) : assetsProvenance === 'partial' ? (
            <Badge tone="warning" mono data-testid="assets-source-badge">
              {t('assets.sourcePartial', { live: liveEndpointCount, total: 5 })}
            </Badge>
          ) : (
            <>
              <Badge tone="warning" mono data-testid="assets-source-badge">
                {syncing ? t('assets.sourceLoading') : t('assets.sourceDemo')}
              </Badge>
              <Badge tone="accent" mono>
                {t('shells.phaseBadge')}
              </Badge>
            </>
          )}
        </div>
      </div>

      {/* Federated Clusters Strip */}
      <Card className="p-3 space-y-2.5 max-w-6xl" data-testid="federated-clusters-strip">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-[var(--accent-primary)]" />
            <h2 className="text-xs font-semibold m-0">{t('assets.federationTitle')}</h2>
            <span className="text-[11px] font-mono text-[var(--text-secondary)] tabular-nums">
              {t('assets.federationTotalNodes', {
                nodes: totalFederatedNodes,
                clusters: clusters.length,
              })}
            </span>
          </div>
          <Badge
            tone={clustersSource === 'live' ? 'healthy' : 'warning'}
            mono
            data-testid="federation-source-badge"
          >
            {clustersSource === 'live'
              ? t('assets.federationSourceLive')
              : t('assets.federationSourceDemo')}
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-2" role="group" aria-label={t('assets.federationTitle')}>
          <button
            type="button"
            data-testid="cluster-filter-all"
            aria-pressed={selectedCluster === 'all'}
            onClick={() => setSelectedCluster('all')}
            className={`inline-flex items-center gap-1.5 h-8 px-3 rounded-md text-xs font-medium border transition-colors cursor-pointer ${
              selectedCluster === 'all'
                ? 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)] border-[var(--accent-primary)]/40'
                : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
            }`}
          >
            {t('assets.federationAllClusters')}
          </button>

          {clusters.map((cluster) => {
            const active = selectedCluster === cluster.id;
            const tone =
              cluster.status === 'healthy'
                ? 'healthy'
                : cluster.status === 'degraded'
                  ? 'warning'
                  : cluster.status === 'offline'
                    ? 'critical'
                    : 'neutral';
            const statusLabel =
              cluster.status === 'healthy'
                ? t('assets.federationStatusHealthy')
                : cluster.status === 'degraded'
                  ? t('assets.federationStatusDegraded')
                  : cluster.status === 'offline'
                    ? t('assets.federationStatusOffline')
                    : t('assets.federationStatusUnknown');
            const hasLinks =
              cluster.crossClusterLinksHealthy !== null &&
              cluster.crossClusterLinksTotal !== null &&
              cluster.crossClusterLinksTotal > 0;
            const linksHealthy =
              hasLinks &&
              cluster.crossClusterLinksHealthy !== null &&
              cluster.crossClusterLinksTotal !== null &&
              cluster.crossClusterLinksHealthy >= cluster.crossClusterLinksTotal;
            return (
              <button
                key={cluster.id}
                type="button"
                data-testid={`cluster-filter-${cluster.id}`}
                aria-pressed={active}
                onClick={() => setSelectedCluster(active ? 'all' : cluster.id)}
                className={`inline-flex flex-wrap items-center gap-2 px-2.5 py-1.5 rounded-md text-xs border transition-colors cursor-pointer ${
                  active
                    ? 'bg-[var(--accent-primary-soft)] text-[var(--text-primary)] border-[var(--accent-primary)]/50'
                    : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
                }`}
              >
                <span className="font-mono font-semibold text-[var(--text-primary)]">
                  {cluster.id}
                </span>
                <span className="font-mono text-[10px] text-[var(--text-secondary)]">
                  {cluster.region}
                </span>
                <Badge tone={tone} data-testid={`cluster-status-${cluster.id}`}>
                  {statusLabel}
                </Badge>
                <span className="font-mono text-[11px] tabular-nums">
                  {t('assets.federationNodes', { count: cluster.nodeCount })}
                </span>
                <span
                  data-testid={`cluster-links-${cluster.id}`}
                  className={`font-mono text-[11px] tabular-nums ${
                    !hasLinks
                      ? 'text-[var(--text-secondary)]'
                      : linksHealthy
                        ? 'text-[var(--status-healthy)]'
                        : 'text-[var(--status-warning)]'
                  }`}
                >
                  {cluster.crossClusterLinksHealthy !== null &&
                  cluster.crossClusterLinksTotal !== null
                    ? t('assets.federationLinks', {
                        healthy: cluster.crossClusterLinksHealthy,
                        total: cluster.crossClusterLinksTotal,
                      })
                    : '—'}
                </span>
                <span
                  data-testid={`cluster-rtt-${cluster.id}`}
                  className="font-mono text-[10px] text-[var(--text-secondary)] tabular-nums"
                >
                  {cluster.avgRttMs !== null ? `${cluster.avgRttMs} ms` : '—'}
                </span>
              </button>
            );
          })}
        </div>
      </Card>

      {/* Active-Active Region Leases & Failover */}
      <Card className="p-3.5 space-y-3 max-w-6xl" data-testid="region-leases-card">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <RefreshCw className="w-4 h-4 text-[var(--accent-primary)]" />
            <h2 className="text-xs font-semibold m-0">{t('assets.regionLeasesTitle')}</h2>
            <span className="text-[11px] font-mono text-[var(--text-secondary)]">
              {t('assets.regionLeasesSubtitle')}
            </span>
          </div>
          <Badge
            tone={leasesSource === 'live' ? 'healthy' : 'warning'}
            mono
            data-testid="region-leases-source-badge"
          >
            {leasesSource === 'live'
              ? t('assets.regionLeasesSourceLive')
              : t('assets.regionLeasesSourceDemo')}
          </Badge>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
          {regionLeases.map((lease) => {
            const meta = leaseHealthMeta(lease.healthState);
            const busy = failoverBusyRegion === lease.region;
            const targetRegion = resolveTargetRegion(lease.region);
            return (
              <div
                key={lease.region}
                data-testid={`region-lease-${lease.region}`}
                className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40 p-2.5 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-[var(--text-primary)]">
                    {lease.region}
                  </span>
                  <Badge tone={meta.tone} data-testid={`region-health-${lease.region}`}>
                    {meta.label}
                  </Badge>
                </div>

                <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-[11px]">
                  <span className="text-[var(--text-secondary)]">
                    {t('assets.leaseLeaderLabel')}
                  </span>
                  <span className="font-mono text-right text-[var(--text-primary)] truncate">
                    {lease.leaderInstanceId}
                  </span>

                  <span className="text-[var(--text-secondary)]">
                    {t('assets.leaseEpochLabel')}
                  </span>
                  <span
                    data-testid={`region-epoch-${lease.region}`}
                    className="font-mono font-semibold text-right tabular-nums text-[var(--text-primary)]"
                  >
                    #{lease.epoch}
                  </span>

                  <span className="text-[var(--text-secondary)]">
                    {t('assets.leaseFingerprintLabel')}
                  </span>
                  <span className="font-mono text-right text-[10px] text-[var(--text-secondary)] truncate">
                    {lease.leaseTokenFingerprint}
                  </span>

                  <span className="text-[var(--text-secondary)]">
                    {t('assets.leaseFailoverCount')}
                  </span>
                  <span className="font-mono text-right tabular-nums text-[var(--text-secondary)]">
                    {lease.failoverCount}
                  </span>
                </div>

                <div className="pt-1 border-t border-[var(--border-subtle)]/70 flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] text-[var(--text-secondary)] truncate">
                    → {targetRegion}
                  </span>
                  <Button
                    variant="secondary"
                    size="xs"
                    disabled={busy || lease.healthState === 'fenced'}
                    data-testid={`failover-dryrun-${lease.region}`}
                    onClick={() => void handleDryRunFailover(lease.region)}
                  >
                    {busy ? t('assets.failoverRunningBtn') : t('assets.failoverDryRunBtn')}
                  </Button>
                </div>
              </div>
            );
          })}
        </div>

        {failoverPreview && (
          <div
            data-testid="failover-preview-panel"
            className="rounded-md border border-[var(--status-warning)]/40 bg-[var(--status-warning-soft)]/50 p-3 space-y-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4 text-[var(--status-warning)] shrink-0" />
                <span className="text-xs font-semibold text-[var(--text-primary)]">
                  {t('assets.failoverPreviewTitle', {
                    source: failoverPreview.data.sourceRegion,
                    target: failoverPreview.data.targetRegion,
                  })}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge tone="warning" mono data-testid="failover-preview-epoch">
                  {t('assets.failoverNextEpoch', {
                    prev: failoverPreview.data.previousEpoch,
                    next: failoverPreview.data.nextEpoch,
                  })}
                </Badge>
                <Badge tone="neutral" mono>
                  {t('assets.failoverCutoverEst', {
                    ms: failoverPreview.data.estimatedCutoverMs,
                  })}
                </Badge>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="text-[var(--text-secondary)] font-medium">
                {t('assets.failoverImpactedServices')}:
              </span>
              {failoverPreview.data.impactedServices.map((svc) => (
                <Badge key={svc} tone="neutral" mono>
                  {svc}
                </Badge>
              ))}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-1 border-t border-[var(--border-subtle)]/60">
              <label className="block space-y-1 text-[11px]">
                <span className="text-[var(--text-secondary)]">
                  {t('assets.failoverLeaseTokenLabel')}
                </span>
                <input
                  type="password"
                  data-testid="failover-lease-token-input"
                  value={failoverLeaseToken}
                  onChange={(e) => setFailoverLeaseToken(e.target.value)}
                  placeholder={t('assets.failoverLeaseTokenPlaceholder')}
                  autoComplete="off"
                  className="w-full h-7 px-2 rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] font-mono text-[11px] text-[var(--text-primary)] outline-none focus:border-[var(--accent-primary)]"
                />
              </label>

              <label className="flex items-end gap-2 pb-1 text-[11px] text-[var(--text-secondary)] cursor-pointer">
                <input
                  type="checkbox"
                  data-testid="failover-force-fence-checkbox"
                  checked={failoverForceFence}
                  onChange={(e) => setFailoverForceFence(e.target.checked)}
                  className="rounded border-[var(--border-subtle)]"
                />
                <span>{t('assets.failoverForceFenceLabel')}</span>
              </label>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-[var(--border-subtle)]/60">
              <span className="text-[11px] text-[var(--text-secondary)]">
                {t('assets.failoverNoMutationNotice')}
              </span>
              <div className="flex items-center gap-1.5">
                <Button
                  variant="ghost"
                  size="xs"
                  data-testid="failover-preview-cancel"
                  onClick={() => {
                    setFailoverPreview(null);
                    setFailoverLeaseToken('');
                    setFailoverForceFence(false);
                  }}
                >
                  {t('assets.failoverCancelBtn')}
                </Button>
                <Button
                  variant="danger"
                  size="xs"
                  disabled={failoverBusyRegion !== null}
                  data-testid="failover-confirm-btn"
                  onClick={() => void handleConfirmFailover()}
                >
                  {t('assets.failoverConfirmBtn')}
                </Button>
              </div>
            </div>
          </div>
        )}

        {failoverError && (
          <div
            role="alert"
            data-testid="failover-error-banner"
            className="rounded-md border border-[var(--status-critical)]/40 bg-[var(--status-critical-soft)] px-3 py-2 flex items-start gap-2 text-xs text-[var(--status-critical)]"
          >
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="font-mono">
              {t('assets.failoverError', { error: failoverError })}
            </span>
          </div>
        )}

        {failoverConfirmed && (
          <div
            data-testid="failover-confirmed-banner"
            className={`rounded-md border px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs ${
              failoverConfirmed.simulated
                ? 'border-[var(--status-warning)]/40 bg-[var(--status-warning-soft)]/50'
                : 'border-[var(--status-healthy)]/30 bg-[var(--status-healthy-soft)]/50'
            }`}
          >
            <div className="space-y-0.5">
              <div className="font-mono text-[var(--text-primary)]">
                {failoverConfirmed.simulated
                  ? t('assets.failoverSimulatedNotice')
                  : t('assets.failoverConfirmedLive', {
                      source: failoverConfirmed.data.sourceRegion,
                      target: failoverConfirmed.data.targetRegion,
                      epoch: failoverConfirmed.data.newEpoch,
                    })}
              </div>
              {!failoverConfirmed.simulated && failoverConfirmed.data.controlPlaneLeaseOnly && (
                <div className="text-[11px] text-[var(--text-secondary)]">
                  {t('assets.failoverControlPlaneOnly')}
                </div>
              )}
            </div>
            <Badge tone={failoverConfirmed.simulated ? 'warning' : 'healthy'} mono>
              {failoverConfirmed.data.newLeaderInstanceId}
            </Badge>
          </div>
        )}
      </Card>

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 max-w-6xl">
        <Card className="p-3 space-y-1">
          <div className="text-[11px] text-[var(--text-secondary)]">{t('assets.kpiHostsOnline')}</div>
          <div className="flex items-baseline justify-between">
            <span className="font-mono text-lg font-semibold tabular-nums">
              {filteredHosts.length}/{filteredHosts.length}
            </span>
            <Badge tone="healthy" mono>quinn ↔ quic-go</Badge>
          </div>
        </Card>
        <Card className="p-3 space-y-1">
          <div className="text-[11px] text-[var(--text-secondary)]">{t('assets.kpiEbpfEdges')}</div>
          <div className="flex items-baseline justify-between">
            <span className="font-mono text-lg font-semibold tabular-nums">{filteredEbpfEdges.length}</span>
            <Badge tone="accent" mono>
              <Activity className="w-3 h-3" />
              eBPF
            </Badge>
          </div>
        </Card>
        <Card className="p-3 space-y-1">
          <div className="text-[11px] text-[var(--text-secondary)]">{t('assets.kpiPgPool')}</div>
          <div className="flex items-baseline justify-between">
            <span
              className={`font-mono text-lg font-semibold tabular-nums ${
                peakDbRatio >= 95 ? 'text-[var(--status-critical)]' : ''
              }`}
            >
              {peakDb ? `${peakDb.poolUsed}/${peakDb.poolMax}` : '0/0'}
            </span>
            <Badge tone={peakDbRatio >= 95 ? 'critical' : 'healthy'}>
              {peakDbRatio >= 95 ? t('assets.poolSaturated') : t('assets.poolHealthy')}
            </Badge>
          </div>
        </Card>
        <Card className="p-3 space-y-1">
          <div className="text-[11px] text-[var(--text-secondary)]">{t('assets.kpiTlsMinTtl')}</div>
          <div className="flex items-baseline justify-between">
            <span
              className={`font-mono text-lg font-semibold tabular-nums ${
                minTtlDays !== null && minTtlDays <= 14 ? 'text-[var(--status-warning)]' : ''
              }`}
            >
              {minTtlDays !== null ? t('assets.ttlDays', { days: minTtlDays }) : '—'}
            </span>
            <Badge tone={minTtlDays !== null && minTtlDays <= 14 ? 'warning' : 'healthy'}>
              {minTtlDays !== null && minTtlDays <= 14 ? t('assets.ttlExpiring') : t('assets.ttlValid')}
            </Badge>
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
          const tabSource: ApiSource | null =
            tab.id === 'k8s'
              ? k8sSource
              : tab.id === 'databases'
                ? dbSource
                : tab.id === 'nginx'
                  ? nginxSource
                  : 'demo';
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
              {tabSource && (
                <span
                  data-testid={`assets-tab-source-${tab.id}`}
                  className={`font-mono text-[10px] px-1 rounded ${
                    tabSource === 'live'
                      ? 'bg-[var(--status-healthy-soft)] text-[var(--status-healthy)]'
                      : 'bg-[var(--bg-elevated)] text-[var(--text-secondary)]'
                  }`}
                >
                  {tabSource === 'live' ? t('assets.tabSourceLive') : t('assets.tabSourceDemo')}
                </span>
              )}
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
                  {filteredHosts.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-4 px-3 text-center text-[var(--text-secondary)]">
                        {t('assets.federationEmpty', { cluster: selectedCluster })}
                      </td>
                    </tr>
                  ) : (
                    filteredHosts.map((host) => (
                      <tr
                        key={host.id}
                        className="border-b border-[var(--border-subtle)] last:border-b-0 hover:bg-[var(--bg-elevated)]/40"
                      >
                        <td className="py-2.5 px-3">
                          <div className="font-mono font-semibold text-[var(--text-primary)]">
                            {host.hostname}
                          </div>
                          <div className="text-[11px] text-[var(--text-secondary)]">
                            {host.cluster} · {host.zone}
                          </div>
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
                    ))
                  )}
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
                  {filteredEbpfEdges.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-4 px-2 text-center text-[var(--text-secondary)]">
                        {t('assets.federationEmpty', { cluster: selectedCluster })}
                      </td>
                    </tr>
                  ) : (
                    filteredEbpfEdges.map((edge) => (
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
                    ))
                  )}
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
                  <th className="py-2.5 px-3 font-medium">{t('assets.colCluster')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colNamespace')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colRevision')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colReplicas')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colImage')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colDrift')}</th>
                </tr>
              </thead>
              <tbody>
                {filteredK8s.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-4 px-3 text-center text-[var(--text-secondary)]">
                      {t('assets.federationEmpty', { cluster: selectedCluster })}
                    </td>
                  </tr>
                ) : (
                  filteredK8s.map((w) => (
                    <tr
                      key={w.id}
                      className="border-b border-[var(--border-subtle)] last:border-b-0 hover:bg-[var(--bg-elevated)]/40"
                    >
                      <td className="py-2.5 px-3 font-mono font-semibold">{w.workload}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--text-secondary)]">
                        {w.cluster}
                      </td>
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
                  ))
                )}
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
                  <th className="py-2.5 px-3 font-medium">{t('assets.colCluster')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colEngine')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colPoolUsage')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colActiveWaiting')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colLag')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colMode')}</th>
                </tr>
              </thead>
              <tbody>
                {filteredDbs.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-4 px-3 text-center text-[var(--text-secondary)]">
                      {t('assets.federationEmpty', { cluster: selectedCluster })}
                    </td>
                  </tr>
                ) : (
                  filteredDbs.map((db) => {
                    const ratio = db.poolMax > 0 ? Math.round((db.poolUsed / db.poolMax) * 100) : 0;
                    const saturated = ratio >= 95;
                    return (
                      <tr
                        key={db.id}
                        className="border-b border-[var(--border-subtle)] last:border-b-0 hover:bg-[var(--bg-elevated)]/40"
                      >
                        <td className="py-2.5 px-3 font-mono font-semibold">{db.instance}</td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--text-secondary)]">
                          {db.cluster}
                        </td>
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
                  })
                )}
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
                  <th className="py-2.5 px-3 font-medium">{t('assets.colCluster')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colSni')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colTlsVersion')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colCertTtl')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colUpstream5xx')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('assets.colAlpn')}</th>
                </tr>
              </thead>
              <tbody>
                {filteredNginx.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-4 px-3 text-center text-[var(--text-secondary)]">
                      {t('assets.federationEmpty', { cluster: selectedCluster })}
                    </td>
                  </tr>
                ) : (
                  filteredNginx.map((item) => {
                    const expiring = item.ttlDays <= 14;
                    const highErr = Number.parseFloat(item.upstream5xx) >= 5;
                    return (
                      <tr
                        key={item.id}
                        className="border-b border-[var(--border-subtle)] last:border-b-0 hover:bg-[var(--bg-elevated)]/40"
                      >
                        <td className="py-2.5 px-3 font-mono font-semibold">{item.gateway}</td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--text-secondary)]">
                          {item.cluster}
                        </td>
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
                  })
                )}
              </tbody>
            </table>
          </Card>
        )}
      </div>
    </div>
  );
}
