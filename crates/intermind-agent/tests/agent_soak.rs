use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use intermind_agent::ebpf_probe::{
    AyaRingEvent, AyaRingEventDecoder, ProbeError, ProcNetTcpFallbackProbe,
    TopologyDiscoveryEmitter, MAX_DISCOVERED_EDGES, RING_EVENT_SIZE,
};
use intermind_agent::probe::{
    compute_counter_delta, parse_proc_diskstats, parse_proc_file_nr, parse_proc_net_dev,
    sanitize_finite_nonneg, sanitize_finite_pct, AdaptiveSampler, HostMetrics, SamplerThresholds,
};
use intermind_agent::tunnel::{validate_tunnel_config, TunnelConfig, TunnelError};

const THREADS: usize = 8;
const ITERATIONS_PER_THREAD: usize = 500;
const OVERSIZED_CAP_STRIDE: usize = 25;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

const SAMPLE_PROC_NET_TCP: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000   100        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0A00000A:C350 6401A8C0:1538 01 00000400:00000000 02:00000001 00000000   100        0 23456 2 0000000000000000 20 4 30 10 -1
   2: 0A00000A:C351 0100007F:01BB 01 00000020:00000010 00:00000000 00000000   100        0 34567 1 0000000000000000 20 4 30 10 -1
   3: 0A00000A:C352 04030201:0050 06 00000000:00000000 03:00000000 00000000     0        0 0 3 0000000000000000
";

const SAMPLE_PROC_NET_TCP_MALFORMED: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue
   0: 0A00000A:C350 ZZZZ0000:1538 01 00000400:00000000
";

const SAMPLE_PROC_NET_TCP6: &str = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00:00000000   100        0 11111 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000A00000A:C350 0000000000000000FFFF00006401A8C0:1538 01 00000100:00000000 02:00000001 00000000   100        0 22222 2 0000000000000000 20 4 30 10 -1
   2: 00000000000000000000000001000000:C351 00000000000000000000000001000000:01BB 01 00000040:00000000 00:00000000 00000000   100        0 33333 1 0000000000000000 20 4 30 10 -1
   3: B80D0120000000000000000002000000:C352 B80D0120000000000000000001000000:18EB 01 00000080:00000010 00:00000000 00000000   100        0 44444 1 0000000000000000 20 4 30 10 -1
   4: 000080FE000000000000000001000000:C353 000080FE000000000000000001000000:1F90 06 00000000:00000000 03:00000000 00000000     0        0 0 3 0000000000000000
";

const SAMPLE_PROC_NET_DEV: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 99999999  1000    0    0    0     0          0         0 88888888  1000    0    0    0     0       0          0
  eth0: 1000         5    0    0    0     0          0         0     2000     6    0    0    0     0       0          0
ens3f0:500           2    0    0    0     0          0         0      700     3    0    0    0     0       0          0
  bad1: no_colon_missing_fields
  bad2: 100 1 0
  bad3: notanumber 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0
      : 400 1 0 0 0 0 0 0 500 1 0 0 0 0 0 0
";

const SAMPLE_PROC_DISKSTATS: &str = "\
   8       0 sda 100 0 10 1 50 0 20 2 0 1 3
   8       1 sda1 90 0 999 1 40 0 999 2 0 1 3
 259       0 nvme0n1 10 0 4 1 10 0 6 2 0 1 3
 259       1 nvme0n1p1 10 0 999 1 10 0 999 2 0 1 3
   7       0 loop0 10 0 999 1 10 0 999 2 0 1 3
   1       0 ram0 10 0 999 1 10 0 999 2 0 1 3
 253       0 zram0 10 0 999 1 10 0 999 2 0 1 3
 252       0 dm-0 10 0 999 1 10 0 999 2 0 1 3
   9       0 md0 10 0 999 1 10 0 999 2 0 1 3
  11       0 sr0 10 0 999 1 10 0 999 2 0 1 3
   8      32 malformed
   8      33 sdb 1 0 bad 1 1 0 5 2 0 1 3
";

fn build_oversized_proc_net_tcp(extra: usize) -> String {
    let total = MAX_DISCOVERED_EDGES + extra;
    let mut out = String::with_capacity(total * 110 + 128);
    out.push_str(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
    );
    for i in 0..total {
        let port = ((i % 60_000) + 1) as u16;
        out.push_str(&format!(
            " {i:3}: 0A00000A:C350 6401A8C0:{port:04X} 01 00000010:00000000 00:00000000 00000000   100        0 {i} 1 0000000000000000 20 4 30 10 -1\n"
        ));
    }
    out
}

fn build_valid_ring_batch(count: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(count * RING_EVENT_SIZE);
    for i in 0..count {
        let ev = AyaRingEvent {
            src_pid: 1000 + i as u32,
            dst_ip: Ipv4Addr::new(10, 42, (i / 256) as u8, (i % 256) as u8),
            dst_port: 5000 + (i as u16),
            protocol: if i % 2 == 0 { PROTO_TCP } else { PROTO_UDP },
            event_kind: 2,
            cgroup_hash: 0xABCD_0000u32.wrapping_add(i as u32),
            tx_queue_bytes: (i as u64 + 1) * 64,
            observed_at_ms: 1_760_000_000_000 + (i as u64) * 10,
        };
        bytes.extend_from_slice(&ev.encode());
    }
    bytes
}

#[test]
fn multithreaded_agent_soak_proc_ebpf_and_tunnel_validation() {
    let oversized_tcp = Arc::new(build_oversized_proc_net_tcp(64));
    let valid_ring_batch = Arc::new(build_valid_ring_batch(16));
    let oversized_ring_batch = Arc::new(vec![0u8; (MAX_DISCOVERED_EDGES + 1) * RING_EVENT_SIZE]);
    let mut bad_proto_frame = AyaRingEvent {
        src_pid: 7,
        dst_ip: Ipv4Addr::new(127, 0, 0, 1),
        dst_port: 443,
        protocol: PROTO_TCP,
        event_kind: 1,
        cgroup_hash: 1,
        tx_queue_bytes: 0,
        observed_at_ms: 1_760_000_000_000,
    }
    .encode();
    bad_proto_frame[10] = 250;
    let bad_proto_frame = Arc::new(bad_proto_frame);

    let server_addr: SocketAddr = "127.0.0.1:4433".parse().expect("valid SocketAddr");
    let valid_tunnel_cfg = Arc::new(TunnelConfig::new(
        server_addr,
        "agent.intermind.local",
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ));

    let bad_server_names: Arc<Vec<&'static str>> = Arc::new(vec![
        "",
        " ",
        "agent intermind.local",
        "agent.intermind.local\n",
        "agent.intermind.local\0",
        "agent.intermind.local\t",
        "bad/name.local",
        "bad..host",
    ]);

    let mut handles = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let oversized_tcp = Arc::clone(&oversized_tcp);
        let valid_ring_batch = Arc::clone(&valid_ring_batch);
        let oversized_ring_batch = Arc::clone(&oversized_ring_batch);
        let bad_proto_frame = Arc::clone(&bad_proto_frame);
        let valid_tunnel_cfg = Arc::clone(&valid_tunnel_cfg);
        let bad_server_names = Arc::clone(&bad_server_names);

        handles.push(thread::spawn(move || {
            let mut sampler = AdaptiveSampler::new(SamplerThresholds::default());
            let mut counter_state: Option<(u64, u64)> = None;
            let mut capped_tcp_runs = 0usize;

            for iter in 0..ITERATIONS_PER_THREAD {
                let ts = 1_760_000_000_000 + ((tid * ITERATIONS_PER_THREAD + iter) as u64) * 1000;

                // 1. /proc/net/tcp + /proc/net/tcp6 parsing, dedup, malformed rejection, and >4096 capping.
                let mut v4_edges = ProcNetTcpFallbackProbe::parse_proc_net_tcp(
                    SAMPLE_PROC_NET_TCP,
                    1000 + tid as u32,
                    "api-gateway",
                    ts,
                )
                .expect("valid /proc/net/tcp must parse");
                assert_eq!(v4_edges.len(), 2);

                let v6_edges = ProcNetTcpFallbackProbe::parse_proc_net_tcp6(
                    SAMPLE_PROC_NET_TCP6,
                    1000 + tid as u32,
                    "api-gateway",
                    ts,
                )
                .expect("valid /proc/net/tcp6 must parse");
                assert_eq!(v6_edges.len(), 3);

                v4_edges.extend(v6_edges);
                let mut emitter =
                    TopologyDiscoveryEmitter::new("ws-soak", format!("agent-{tid}"));
                let emitted = emitter.ingest(v4_edges);
                // ::ffff:192.168.1.100:5432 deduplicates with IPv4 192.168.1.100:5432.
                assert_eq!(emitted.len(), 4);
                assert_eq!(emitter.tracked_edge_count(), 4);

                assert!(matches!(
                    ProcNetTcpFallbackProbe::parse_proc_net_tcp(
                        SAMPLE_PROC_NET_TCP_MALFORMED,
                        1,
                        "bad",
                        ts,
                    ),
                    Err(ProbeError::Parse(_))
                ));
                assert!(matches!(
                    ProcNetTcpFallbackProbe::decode_hex_addr_v6("6401A8C0:1538"),
                    Err(ProbeError::Parse(_))
                ));

                if iter % OVERSIZED_CAP_STRIDE == 0 {
                    let capped = ProcNetTcpFallbackProbe::parse_proc_net_tcp(
                        &oversized_tcp,
                        2000 + tid as u32,
                        "cap-svc",
                        ts,
                    )
                    .expect("oversized /proc/net/tcp must cap cleanly");
                    assert_eq!(capped.len(), MAX_DISCOVERED_EDGES);
                    capped_tcp_runs += 1;
                }

                // 2. /proc/net/dev, /proc/diskstats, /proc/sys/fs/file-nr parsing & counter deltas.
                assert_eq!(parse_proc_net_dev(SAMPLE_PROC_NET_DEV), (1500, 2700));
                assert_eq!(parse_proc_diskstats(SAMPLE_PROC_DISKSTATS), (14 * 512, 26 * 512));
                assert_eq!(parse_proc_file_nr("1472\t0\t9223372036854775807\n"), 1472);
                assert_eq!(parse_proc_file_nr("100 250 65536\n"), 0);
                assert_eq!(parse_proc_file_nr("5000000000 0 9999999999\n"), u32::MAX);
                assert_eq!(parse_proc_file_nr("malformed"), 0);

                let (delta, next_state) =
                    compute_counter_delta(counter_state, Some(((iter as u64) * 100, (iter as u64) * 200)));
                if counter_state.is_some() {
                    assert_eq!(delta, (100, 200));
                } else {
                    assert_eq!(delta, (0, 0));
                }
                counter_state = next_state;

                // 3. NaN/Inf/negative metric sanitization and burst guardrails.
                let bad_val = match iter % 3 {
                    0 => f64::NAN,
                    1 => f64::INFINITY,
                    _ => f64::NEG_INFINITY,
                };
                assert_eq!(sanitize_finite_pct(bad_val), 0.0);
                assert_eq!(sanitize_finite_nonneg(bad_val), 0.0);
                assert_eq!(sanitize_finite_pct(145.0), 100.0);
                assert_eq!(sanitize_finite_nonneg(-3.25), 0.0);

                let bad_metrics = HostMetrics {
                    cpu_usage_pct: bad_val,
                    load_avg_1m: bad_val,
                    error_rate_pct: bad_val,
                    memory_used_bytes: 100,
                    memory_total_bytes: 1000,
                    ..HostMetrics::default()
                };
                let frame = sampler.build_telemetry_frame(
                    iter as u64,
                    "agent-soak",
                    "ws-soak",
                    &bad_metrics,
                    Vec::new(),
                );
                assert_eq!(frame.cpu_usage_pct, 0.0);
                assert_eq!(frame.load_avg_1m, 0.0);
                assert_eq!(frame.error_rate_pct, 0.0);
                sampler.observe_at(&bad_metrics, ts);
                assert!(!sampler.is_burst());

                // 4. eBPF ring batch decoding (valid, truncated, unaligned, bad proto, oversized).
                let decoded = AyaRingEventDecoder::decode_batch(&valid_ring_batch)
                    .expect("valid ring batch must decode");
                assert_eq!(decoded.len(), 16);
                assert_eq!(decoded[0].src_pid, 1000);
                assert_eq!(decoded[15].dst_port, 5015);
                let edge = decoded[0]
                    .clone()
                    .into_dependency_edge("ring-svc")
                    .expect("ring event converts to DependencyEdge");
                assert_eq!(edge.protocol, "tcp");

                assert!(matches!(
                    AyaRingEventDecoder::decode(&valid_ring_batch[..16]),
                    Err(ProbeError::TruncatedFrame {
                        expected: 32,
                        actual: 16
                    })
                ));
                assert!(matches!(
                    AyaRingEventDecoder::decode_batch(&valid_ring_batch[..40]),
                    Err(ProbeError::UnalignedBatch {
                        actual: 40,
                        frame_size: 32
                    })
                ));
                assert!(matches!(
                    AyaRingEventDecoder::decode(&*bad_proto_frame),
                    Err(ProbeError::InvalidProtocol(250))
                ));
                if iter % OVERSIZED_CAP_STRIDE == 0 {
                    assert!(matches!(
                        AyaRingEventDecoder::decode_batch(&oversized_ring_batch),
                        Err(ProbeError::BatchTooLarge {
                            count,
                            max
                        }) if count == MAX_DISCOVERED_EDGES + 1 && max == MAX_DISCOVERED_EDGES
                    ));
                }

                // 5. TunnelConfig validation (valid + invalid SNI / control chars / timeouts).
                assert!(validate_tunnel_config(&valid_tunnel_cfg).is_ok());

                let mut bad_sni_cfg = (*valid_tunnel_cfg).clone();
                bad_sni_cfg.server_name = bad_server_names[(iter + tid) % bad_server_names.len()].to_string();
                assert!(matches!(
                    validate_tunnel_config(&bad_sni_cfg),
                    Err(TunnelError::InvalidServerName(_))
                ));

                let mut bad_timeout_cfg = (*valid_tunnel_cfg).clone();
                match iter % 3 {
                    0 => bad_timeout_cfg.quic_connect_timeout = Duration::ZERO,
                    1 => bad_timeout_cfg.max_idle_timeout = Duration::ZERO,
                    _ => bad_timeout_cfg.keep_alive_interval = bad_timeout_cfg.max_idle_timeout,
                }
                assert!(matches!(
                    validate_tunnel_config(&bad_timeout_cfg),
                    Err(TunnelError::TlsConfig(_))
                ));
            }

            capped_tcp_runs
        }));
    }

    let mut total_capped_runs = 0usize;
    for (tid, h) in handles.into_iter().enumerate() {
        total_capped_runs += h
            .join()
            .unwrap_or_else(|_| panic!("agent soak thread {tid} panicked"));
    }

    let expected_capped_runs = THREADS * (ITERATIONS_PER_THREAD / OVERSIZED_CAP_STRIDE);
    assert_eq!(total_capped_runs, expected_capped_runs);
    println!(
        "[Agent MT Soak] PASSED: {THREADS} threads x {ITERATIONS_PER_THREAD} iterations ({} total cycles, {total_capped_runs} oversized >4,096 socket-cap checks) — zero panics, 100% deterministic",
        THREADS * ITERATIONS_PER_THREAD
    );
}
