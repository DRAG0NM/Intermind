//! Intermind v2.2 edge telemetry agent binary entrypoint.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use intermind_agent::{
    AdaptiveSampler, ControlHeartbeat, ControlHello, DictCodec, DiskWal, EbpfProbeBackend,
    KeyValue, ProcNetTcpFallbackProbe, SamplerThresholds, TopologyDiscoveryEmitter, TunnelConfig,
    TunnelTransport, WalConfig, WireEnvelope,
};
use tracing::{error, info, warn};

fn parse_env_bool(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        .unwrap_or(false)
}

#[derive(Debug)]
struct AgentEnvConfig {
    agent_id: String,
    workspace_id: String,
    spiffe_id: String,
    wal_dir: PathBuf,
    server_addr: Option<SocketAddr>,
    server_name: String,
    ca_cert_path: Option<PathBuf>,
    client_cert_path: Option<PathBuf>,
    client_key_path: Option<PathBuf>,
    discovery_enabled: bool,
    discovery_interval: Duration,
    discovery_service_name: String,
}

impl AgentEnvConfig {
    fn from_env() -> Self {
        let agent_id = std::env::var("INTERMIND_AGENT_ID")
            .unwrap_or_else(|_| "agent-local-01".to_string());
        let workspace_id = std::env::var("INTERMIND_WORKSPACE_ID")
            .unwrap_or_else(|_| "ws_default".to_string());
        let spiffe_id = std::env::var("INTERMIND_SPIFFE_ID").unwrap_or_else(|_| {
            format!("spiffe://intermind.local/ns/{workspace_id}/sa/{agent_id}")
        });
        let wal_dir = std::env::var("INTERMIND_WAL_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./intermind-agent-wal"));
        let server_addr = std::env::var("INTERMIND_SERVER_ADDR")
            .ok()
            .and_then(|s| s.parse::<SocketAddr>().ok());
        let server_name = std::env::var("INTERMIND_SERVER_NAME")
            .unwrap_or_else(|_| "localhost".to_string());
        let ca_cert_path = std::env::var("INTERMIND_CA_CERT").ok().map(PathBuf::from);
        let client_cert_path = std::env::var("INTERMIND_CLIENT_CERT").ok().map(PathBuf::from);
        let client_key_path = std::env::var("INTERMIND_CLIENT_KEY").ok().map(PathBuf::from);
        let discovery_enabled = parse_env_bool("INTERMIND_DISCOVERY_ENABLED");
        let discovery_interval_secs = std::env::var("INTERMIND_DISCOVERY_INTERVAL_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(30);
        let discovery_service_name = std::env::var("INTERMIND_DISCOVERY_SERVICE_NAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| agent_id.clone());

        Self {
            agent_id,
            workspace_id,
            spiffe_id,
            wal_dir,
            server_addr,
            server_name,
            ca_cert_path,
            client_cert_path,
            client_key_path,
            discovery_enabled,
            discovery_interval: Duration::from_secs(discovery_interval_secs),
            discovery_service_name,
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = AgentEnvConfig::from_env();
    info!(
        agent_id = %cfg.agent_id,
        workspace_id = %cfg.workspace_id,
        spiffe_id = %cfg.spiffe_id,
        wal_dir = %cfg.wal_dir.display(),
        "starting intermind-agent"
    );

    let codec = DictCodec::train_default()?;
    info!(
        dict_bytes = codec.dict_bytes().len(),
        dict_id = codec.dictionary_id(),
        "initialized 64KB static zstd telemetry dictionary"
    );

    let mut wal = DiskWal::open(WalConfig::new(&cfg.wal_dir))?;
    let mut sampler = AdaptiveSampler::new(SamplerThresholds::default());

    let inventory = sampler.collect_inventory(&cfg.agent_id, &cfg.workspace_id, &cfg.spiffe_id);
    info!(hostname = %inventory.hostname, os = %inventory.os, cores = inventory.cpu_cores, "collected host inventory");

    let transport = match (
        cfg.server_addr,
        &cfg.ca_cert_path,
        &cfg.client_cert_path,
        &cfg.client_key_path,
    ) {
        (Some(addr), Some(ca_path), Some(cert_path), Some(key_path)) => {
            let tunnel_cfg = TunnelConfig::new(
                addr,
                &cfg.server_name,
                std::fs::read(ca_path)?,
                std::fs::read(cert_path)?,
                std::fs::read(key_path)?,
            );
            let t = TunnelTransport::connect(&tunnel_cfg).await?;
            let hello = WireEnvelope::ControlHello(ControlHello {
                agent_id: cfg.agent_id.clone(),
                workspace_id: cfg.workspace_id.clone(),
                spiffe_id: cfg.spiffe_id.clone(),
                agent_version: env!("CARGO_PKG_VERSION").to_string(),
                zstd_dict_id: codec.dictionary_id(),
                transport_mode: t.active_transport().as_str().to_string(),
                timestamp_ms: intermind_agent::probe::now_unix_ms(),
            });
            t.send_control(&hello).await?;
            let _ = t
                .send_batch_on_new_stream(
                    &WireEnvelope::InventorySnapshot(inventory),
                    Some(&codec),
                    false,
                )
                .await?;
            Some(t)
        }
        _ => {
            warn!("INTERMIND_SERVER_ADDR or mTLS cert paths not configured; running in local WAL-only mode");
            None
        }
    };

    let labels = vec![KeyValue {
        key: "telemetry.schema".to_string(),
        value: "intermind.telemetry.delta.v1".to_string(),
    }];

    let mut discovery_runtime: Option<(ProcNetTcpFallbackProbe, TopologyDiscoveryEmitter, Option<Instant>)> =
        if cfg.discovery_enabled {
            #[cfg(target_os = "linux")]
            {
                let probe = ProcNetTcpFallbackProbe::from_proc_dual_stack(&cfg.discovery_service_name);
                let emitter = TopologyDiscoveryEmitter::new(&cfg.workspace_id, &cfg.agent_id);
                info!(
                    backend = probe.backend_name(),
                    service = %cfg.discovery_service_name,
                    interval_secs = cfg.discovery_interval.as_secs(),
                    "enabled live dual-stack /proc/net/tcp{{,6}} topology discovery"
                );
                Some((probe, emitter, None))
            }
            #[cfg(not(target_os = "linux"))]
            {
                warn!(
                    "INTERMIND_DISCOVERY_ENABLED=true, but /proc/net/tcp{{,6}} discovery is only available on Linux"
                );
                None
            }
        } else {
            None
        };

    loop {
        let sleep_dur = sampler.current_interval();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("shutdown signal received");
                break;
            }
            _ = tokio::time::sleep(sleep_dur) => {
                let metrics = sampler.sample_host_metrics();
                let now_ms = intermind_agent::probe::now_unix_ms();
                let mode = sampler.observe_at(&metrics, now_ms).clone();

                let frame = sampler.build_telemetry_frame(
                    wal.next_seq(),
                    &cfg.agent_id,
                    &cfg.workspace_id,
                    &metrics,
                    labels.clone(),
                );
                let envelope = WireEnvelope::TelemetryDelta(frame);
                let encoded = envelope.encode_framed(Some(&codec))?;
                let seq = wal.append(&encoded)?;

                if let Some(t) = &transport {
                    const ACK_READ_TIMEOUT: Duration = Duration::from_secs(5);
                    match tokio::time::timeout(
                        ACK_READ_TIMEOUT,
                        t.send_batch_on_new_stream(&envelope, Some(&codec), true),
                    )
                    .await
                    {
                        Ok(Ok(Some(WireEnvelope::Ack(ack)))) if ack.ok => {
                            if ack.ack_seq == 0 || ack.ack_seq > seq {
                                warn!(
                                    ack_seq = ack.ack_seq,
                                    sent_seq = seq,
                                    "ignoring out-of-range ACK sequence; retaining frame in WAL"
                                );
                            } else if let Err(err) = wal.ack_through(ack.ack_seq) {
                                warn!(error = %err, ack_seq = ack.ack_seq, "failed to persist WAL ACK cursor");
                            }
                        }
                        Ok(Ok(Some(WireEnvelope::Ack(ack)))) => {
                            warn!(
                                ack_seq = ack.ack_seq,
                                sent_seq = seq,
                                "received negative ACK from gateway; retaining frame in WAL"
                            );
                        }
                        Ok(Ok(other)) => {
                            warn!(
                                seq,
                                got_reply = other.is_some(),
                                "unexpected non-ACK response from gateway; retaining frame in WAL"
                            );
                        }
                        Ok(Err(err)) => {
                            error!(error = %err, seq, "telemetry delivery failed; retained in local WAL");
                        }
                        Err(_) => {
                            error!(
                                seq,
                                timeout_ms = ACK_READ_TIMEOUT.as_millis() as u64,
                                "telemetry ACK timed out; retained in local WAL"
                            );
                        }
                    }

                    let hb = WireEnvelope::ControlHeartbeat(ControlHeartbeat {
                        agent_id: cfg.agent_id.clone(),
                        timestamp_ms: now_ms,
                        last_wal_seq: wal.acked_seq(),
                        sampling_mode: mode.as_wire_str().to_string(),
                        transport_mode: t.active_transport().as_str().to_string(),
                    });
                    if let Err(err) = t.send_control(&hb).await {
                        warn!(error = %err, "control heartbeat failed");
                    }
                }

                if let Some((probe, emitter, last_run)) = discovery_runtime.as_mut() {
                    let due = last_run
                        .map(|t| t.elapsed() >= cfg.discovery_interval)
                        .unwrap_or(true);
                    if due {
                        *last_run = Some(Instant::now());
                        match probe.collect_edges(now_ms) {
                            Ok(edges) => {
                                let discovered = emitter.ingest(edges);
                                if !discovered.is_empty() {
                                    for ev in &discovered {
                                        if let Ok(json) = ev.to_json() {
                                            info!(
                                                event_type = %ev.event_type,
                                                event_id = %ev.id,
                                                dst_ip = %ev.data.dst_ip,
                                                dst_port = ev.data.dst_port,
                                                tracked_edges = emitter.tracked_edge_count(),
                                                cloudevent_json = %json,
                                                "topology dependency discovered"
                                            );
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "topology discovery snapshot failed");
                            }
                        }
                    }
                }
            }
        }

        // Keep shutdown responsive even if sampler was in burst mode.
        if sleep_dur > Duration::from_secs(0) {
            continue;
        }
    }

    if let Some(t) = transport {
        t.close().await;
    }
    Ok(())
}
