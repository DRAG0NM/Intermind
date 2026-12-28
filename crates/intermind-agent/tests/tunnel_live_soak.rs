use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::future::poll_fn;
use futures_util::AsyncWriteExt;
use intermind_agent::compression::{
    CompressionError, DictCodec, DEFAULT_COMPRESSION_LEVEL, DEFAULT_DICT_SIZE_BYTES,
};
use intermind_agent::protocol::{
    read_envelope_futures, read_envelope_tokio, write_envelope_futures, write_envelope_tokio,
    ControlHello, FrameAck, KeyValue, ProtocolError, TelemetryDeltaFrame, WireEnvelope,
    ALPN_PROTOCOL, FRAME_HEADER_LEN,
};
use intermind_agent::tunnel::{
    build_rustls_client_config, ensure_crypto_provider, load_certs_pem, load_private_key_pem,
    validate_tunnel_config, ActiveTransport, TunnelConfig, TunnelError, TunnelTransport,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};
use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt as TokioAsyncWriteExt;
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinSet;
use tokio_util::compat::TokioAsyncReadCompatExt;

const LOGHUB_FILES: &[&str] = &[
    "Linux_2k.log",
    "Apache_2k.log",
    "OpenStack_2k.log",
    "HDFS_2k.log",
    "OpenSSH_2k.log",
    "Zookeeper_2k.log",
    "BGL_2k.log",
    "Spark_2k.log",
    "Hadoop_2k.log",
    "Proxifier_2k.log",
    "Thunderbird_2k.log",
    "HPC_2k.log",
];

const LINES_PER_BATCH: usize = 50;
const CONCURRENT_TASKS: usize = 8;

struct TestPki {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

fn generate_test_pki() -> TestPki {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().expect("generate CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");

    let server_params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("server cert params");
    let server_key = KeyPair::generate().expect("generate server key");
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .expect("sign server cert");

    let mut client_params = CertificateParams::default();
    client_params.subject_alt_names = vec![SanType::URI(
        "spiffe://intermind.local/ns/prod/sa/agent-live-soak-01"
            .try_into()
            .expect("SPIFFE URI"),
    )];
    let client_key = KeyPair::generate().expect("generate client key");
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .expect("sign client cert");

    TestPki {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem: server_cert.pem().into_bytes(),
        server_key_pem: server_key.serialize_pem().into_bytes(),
        client_cert_pem: client_cert.pem().into_bytes(),
        client_key_pem: client_key.serialize_pem().into_bytes(),
    }
}

#[allow(deprecated)]
fn build_mtls_server_tls(pki: &TestPki) -> rustls::ServerConfig {
    ensure_crypto_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for c in load_certs_pem(&pki.ca_pem).expect("load CA PEM") {
        roots.add(c).expect("add CA cert");
    }
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .expect("build client verifier");
    let server_certs = load_certs_pem(&pki.server_cert_pem).expect("load server certs");
    let server_key = load_private_key_pem(&pki.server_key_pem).expect("load server key");

    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe TLS versions")
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .expect("server cert/key");
    tls_cfg.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    tls_cfg
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn load_loghub_batches_and_codec() -> (Vec<(&'static str, String)>, Arc<DictCodec>) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/benchmarks/datasets/loghub");
    let mut train_samples = Vec::with_capacity(96);
    let mut eval_batches = Vec::with_capacity(96);

    for &name in LOGHUB_FILES {
        let path = base.join(name);
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2000, "expected 2000 lines in {name}");
        let batches: Vec<String> = lines
            .chunks(LINES_PER_BATCH)
            .map(|chunk| chunk.join("\n"))
            .collect();
        assert_eq!(batches.len(), 40);

        for b in &batches[..8] {
            train_samples.push(b.as_bytes().to_vec());
        }
        for b in &batches[8..16] {
            eval_batches.push((name, b.clone()));
        }
    }

    assert_eq!(train_samples.len(), 96);
    assert_eq!(eval_batches.len(), 96);

    let trained = DictCodec::train_from_samples(
        &train_samples,
        DEFAULT_DICT_SIZE_BYTES,
        DEFAULT_COMPRESSION_LEVEL,
    )
    .expect("train 64KB zstd dictionary on Loghub-2k");
    let reloaded = DictCodec::from_dict_bytes(
        trained.dict_bytes().to_vec(),
        DEFAULT_COMPRESSION_LEVEL,
    )
    .expect("reload zstd dictionary");
    assert_eq!(trained.dictionary_id(), reloaded.dictionary_id());

    (eval_batches, Arc::new(reloaded))
}

fn build_loghub_envelope(seq: u64, corpus: &str, batch: &str) -> WireEnvelope {
    WireEnvelope::TelemetryDelta(TelemetryDeltaFrame {
        seq,
        agent_id: "agent-live-soak-01".to_string(),
        workspace_id: "ws_production_soak_01".to_string(),
        timestamp_ms: 1_766_390_000_000 + seq * 100,
        sampling_mode: "burst".to_string(),
        cpu_usage_pct: 64.5,
        memory_used_bytes: 4_294_967_296,
        memory_total_bytes: 17_179_869_184,
        load_avg_1m: 2.4,
        net_rx_bytes_delta: batch.len() as u64,
        net_tx_bytes_delta: 0,
        disk_read_bytes_delta: 0,
        disk_write_bytes_delta: 0,
        error_rate_pct: 0.4,
        open_fds: 256,
        labels: vec![
            KeyValue {
                key: "loghub.corpus".to_string(),
                value: corpus.to_string(),
            },
            KeyValue {
                key: "loghub.batch".to_string(),
                value: batch.to_string(),
            },
            KeyValue {
                key: "loghub.sha256".to_string(),
                value: sha256_hex(batch.as_bytes()),
            },
        ],
    })
}

fn extract_loghub_batch(env: &WireEnvelope) -> (&str, &str) {
    match env {
        WireEnvelope::TelemetryDelta(t) => {
            let corpus = t
                .labels
                .iter()
                .find(|kv| kv.key == "loghub.corpus")
                .map(|kv| kv.value.as_str())
                .expect("missing loghub.corpus label");
            let batch = t
                .labels
                .iter()
                .find(|kv| kv.key == "loghub.batch")
                .map(|kv| kv.value.as_str())
                .expect("missing loghub.batch label");
            (corpus, batch)
        }
        other => panic!("expected TelemetryDelta, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_localhost_quic_and_yamux_loghub_soak_and_security_checks() {
    let started = Instant::now();
    let pki = generate_test_pki();
    let (batches, codec) = load_loghub_batches_and_codec();
    let total_batches = batches.len();
    assert_eq!(total_batches, 96);

    // -------------------------------------------------------------------------
    // 1. Live localhost QUIC mTLS soak across 8 concurrent Tokio tasks (96 batches)
    // -------------------------------------------------------------------------
    let quic_tls = build_mtls_server_tls(&pki);
    let quic_server_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(quic_tls).expect("QUIC server crypto");
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));
    let quic_endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap())
        .expect("bind QUIC server");
    let quic_addr = quic_endpoint.local_addr().expect("QUIC addr");

    let quic_received: Arc<Mutex<HashMap<u64, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let quic_rx_count = Arc::new(AtomicUsize::new(0));
    let quic_received_srv = Arc::clone(&quic_received);
    let quic_rx_count_srv = Arc::clone(&quic_rx_count);
    let codec_quic_srv = Arc::clone(&codec);

    let quic_srv = tokio::spawn(async move {
        let incoming = quic_endpoint.accept().await.expect("accept QUIC client");
        let conn = incoming.await.expect("QUIC handshake");

        let handshake = conn
            .handshake_data()
            .expect("handshake data")
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .expect("HandshakeData");
        assert_eq!(handshake.protocol.as_deref(), Some(ALPN_PROTOCOL));

        // Stream 0 control handshake.
        let (mut ctrl_send, mut ctrl_recv) = conn.accept_bi().await.expect("accept ctrl");
        let hello = read_envelope_tokio(&mut ctrl_recv, None)
            .await
            .expect("read hello");
        assert!(matches!(hello, WireEnvelope::ControlHello(_)));
        write_envelope_tokio(
            &mut ctrl_send,
            &WireEnvelope::Ack(FrameAck {
                ack_seq: 0,
                ok: true,
                message: "quic-hello-ok".to_string(),
            }),
            None,
        )
        .await
        .expect("write hello ack");

        // Concurrent telemetry batch streams.
        let mut workers = JoinSet::new();
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let codec_inner = Arc::clone(&codec_quic_srv);
            let map = Arc::clone(&quic_received_srv);
            let cnt = Arc::clone(&quic_rx_count_srv);
            workers.spawn(async move {
                let env = read_envelope_tokio(&mut recv, Some(&codec_inner))
                    .await
                    .expect("read compressed Loghub frame");
                let seq = env.sequence().expect("seq");
                let (_corpus, batch) = extract_loghub_batch(&env);
                let digest = sha256_hex(batch.as_bytes());
                map.lock().await.insert(seq, batch.as_bytes().to_vec());
                cnt.fetch_add(1, Ordering::SeqCst);

                let ack = WireEnvelope::Ack(FrameAck {
                    ack_seq: seq,
                    ok: true,
                    message: digest,
                });
                write_envelope_tokio(&mut send, &ack, Some(&codec_inner))
                    .await
                    .expect("write ack");
                let _ = send.finish();
            });
        }
        while let Some(res) = workers.join_next().await {
            res.expect("QUIC stream worker panicked");
        }
        quic_endpoint.wait_idle().await;
    });

    let quic_client_cfg = TunnelConfig::new(
        quic_addr,
        "localhost",
        pki.ca_pem.clone(),
        pki.client_cert_pem.clone(),
        pki.client_key_pem.clone(),
    );
    let quic_transport = Arc::new(
        TunnelTransport::connect_quic(&quic_client_cfg)
            .await
            .expect("connect QUIC mTLS"),
    );
    assert_eq!(quic_transport.active_transport(), ActiveTransport::Quic);

    quic_transport
        .send_control(&WireEnvelope::ControlHello(ControlHello {
            agent_id: "agent-live-soak-01".to_string(),
            workspace_id: "ws_production_soak_01".to_string(),
            spiffe_id: "spiffe://intermind.local/ns/prod/sa/agent-live-soak-01".to_string(),
            agent_version: "1.36.0".to_string(),
            zstd_dict_id: codec.dictionary_id(),
            transport_mode: "quic".to_string(),
            timestamp_ms: 1_766_390_000_000,
        }))
        .await
        .expect("send QUIC hello");
    assert!(matches!(
        quic_transport.recv_control().await.expect("recv hello ack"),
        WireEnvelope::Ack(FrameAck { ok: true, .. })
    ));

    let batches_arc = Arc::new(batches);
    let mut quic_tasks = JoinSet::new();
    for worker_id in 0..CONCURRENT_TASKS {
        let t = Arc::clone(&quic_transport);
        let c = Arc::clone(&codec);
        let data = Arc::clone(&batches_arc);
        quic_tasks.spawn(async move {
            let mut sent = 0usize;
            for idx in (worker_id..data.len()).step_by(CONCURRENT_TASKS) {
                let seq = (idx + 1) as u64;
                let (corpus, batch) = &data[idx];
                let expected_digest = sha256_hex(batch.as_bytes());
                let env = build_loghub_envelope(seq, corpus, batch);
                let reply = t
                    .send_batch_on_new_stream(&env, Some(&c), true)
                    .await
                    .expect("QUIC send_batch_on_new_stream")
                    .expect("ACK reply");
                match reply {
                    WireEnvelope::Ack(ack) => {
                        assert!(ack.ok, "ACK not ok for seq {seq}");
                        assert_eq!(ack.ack_seq, seq);
                        assert_eq!(ack.message, expected_digest, "SHA-256 mismatch for seq {seq}");
                    }
                    other => panic!("expected Ack, got {other:?}"),
                }
                sent += 1;
            }
            sent
        });
    }

    let mut quic_sent_total = 0usize;
    while let Some(res) = quic_tasks.join_next().await {
        quic_sent_total += res.expect("QUIC client task panicked");
    }
    assert_eq!(quic_sent_total, total_batches);
    quic_transport.close().await;
    tokio::time::timeout(Duration::from_secs(5), quic_srv)
        .await
        .expect("QUIC server timed out (possible task leak)")
        .expect("QUIC server task panicked");

    // Verify 100% byte-for-byte roundtrip integrity on QUIC.
    {
        let map = quic_received.lock().await;
        assert_eq!(map.len(), total_batches);
        assert_eq!(quic_rx_count.load(Ordering::SeqCst), total_batches);
        for (idx, (_corpus, batch)) in batches_arc.iter().enumerate() {
            let seq = (idx + 1) as u64;
            let got = map.get(&seq).expect("missing seq on QUIC server");
            assert_eq!(got.as_slice(), batch.as_bytes(), "byte mismatch at seq {seq}");
        }
    }
    let quic_stats = codec.stats();

    // -------------------------------------------------------------------------
    // 2. Live localhost TCP + TLS 1.3 + Yamux soak across 8 concurrent tasks (48 batches)
    // -------------------------------------------------------------------------
    let yamux_batches = 48usize;
    let yamux_tls = Arc::new(build_mtls_server_tls(&pki));
    let yamux_acceptor = tokio_rustls::TlsAcceptor::from(yamux_tls);
    let yamux_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind yamux TCP");
    let yamux_addr = yamux_listener.local_addr().expect("yamux addr");

    let yamux_received: Arc<Mutex<HashMap<u64, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let yamux_received_srv = Arc::clone(&yamux_received);
    let codec_yamux_srv = Arc::clone(&codec);

    let yamux_srv = tokio::spawn(async move {
        let (tcp, _) = yamux_listener.accept().await.expect("accept TCP");
        let tls = yamux_acceptor.accept(tcp).await.expect("TLS accept");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(ALPN_PROTOCOL));
        let mut conn = yamux::Connection::new(
            tls.compat(),
            yamux::Config::default(),
            yamux::Mode::Server,
        );

        let mut workers = JoinSet::new();
        let mut first = true;
        loop {
            match poll_fn(|cx| conn.poll_next_inbound(cx)).await {
                Some(Ok(mut stream)) => {
                    if first {
                        first = false;
                        // Stream 0 control stream.
                        workers.spawn(async move {
                            let hello = read_envelope_futures(&mut stream, None)
                                .await
                                .expect("read yamux hello");
                            assert!(matches!(hello, WireEnvelope::ControlHello(_)));
                            write_envelope_futures(
                                &mut stream,
                                &WireEnvelope::Ack(FrameAck {
                                    ack_seq: 0,
                                    ok: true,
                                    message: "yamux-hello-ok".to_string(),
                                }),
                                None,
                            )
                            .await
                            .expect("write yamux hello ack");
                            let _ = stream.close().await;
                        });
                    } else {
                        let codec_inner = Arc::clone(&codec_yamux_srv);
                        let map = Arc::clone(&yamux_received_srv);
                        workers.spawn(async move {
                            let env = read_envelope_futures(&mut stream, Some(&codec_inner))
                                .await
                                .expect("read yamux compressed batch");
                            let seq = env.sequence().expect("seq");
                            let (_corpus, batch) = extract_loghub_batch(&env);
                            let digest = sha256_hex(batch.as_bytes());
                            map.lock().await.insert(seq, batch.as_bytes().to_vec());

                            let ack = WireEnvelope::Ack(FrameAck {
                                ack_seq: seq,
                                ok: true,
                                message: digest,
                            });
                            write_envelope_futures(&mut stream, &ack, Some(&codec_inner))
                                .await
                                .expect("write yamux ack");
                            let _ = stream.close().await;
                        });
                    }
                }
                Some(Err(_)) | None => break,
            }
        }
        while let Some(res) = workers.join_next().await {
            res.expect("yamux worker panicked");
        }
    });

    let yamux_client_cfg = TunnelConfig::new(
        yamux_addr,
        "localhost",
        pki.ca_pem.clone(),
        pki.client_cert_pem.clone(),
        pki.client_key_pem.clone(),
    );
    let yamux_transport = Arc::new(
        TunnelTransport::connect_tcp_yamux(&yamux_client_cfg)
            .await
            .expect("connect TCP-Yamux mTLS"),
    );
    assert_eq!(yamux_transport.active_transport(), ActiveTransport::TcpYamux);

    yamux_transport
        .send_control(&WireEnvelope::ControlHello(ControlHello {
            agent_id: "agent-live-soak-01".to_string(),
            workspace_id: "ws_production_soak_01".to_string(),
            spiffe_id: "spiffe://intermind.local/ns/prod/sa/agent-live-soak-01".to_string(),
            agent_version: "1.36.0".to_string(),
            zstd_dict_id: codec.dictionary_id(),
            transport_mode: "tcp-yamux".to_string(),
            timestamp_ms: 1_766_390_000_000,
        }))
        .await
        .expect("send yamux hello");
    assert!(matches!(
        yamux_transport.recv_control().await.expect("recv yamux ack"),
        WireEnvelope::Ack(FrameAck { ok: true, .. })
    ));

    let mut yamux_tasks = JoinSet::new();
    for worker_id in 0..CONCURRENT_TASKS {
        let t = Arc::clone(&yamux_transport);
        let c = Arc::clone(&codec);
        let data = Arc::clone(&batches_arc);
        yamux_tasks.spawn(async move {
            let mut sent = 0usize;
            for idx in (worker_id..yamux_batches).step_by(CONCURRENT_TASKS) {
                let seq = 1_000 + (idx + 1) as u64;
                let (corpus, batch) = &data[idx];
                let expected_digest = sha256_hex(batch.as_bytes());
                let env = build_loghub_envelope(seq, corpus, batch);
                let reply = t
                    .send_batch_on_new_stream(&env, Some(&c), true)
                    .await
                    .expect("yamux send_batch_on_new_stream")
                    .expect("yamux ACK");
                match reply {
                    WireEnvelope::Ack(ack) => {
                        assert!(ack.ok);
                        assert_eq!(ack.ack_seq, seq);
                        assert_eq!(ack.message, expected_digest);
                    }
                    other => panic!("expected Ack, got {other:?}"),
                }
                sent += 1;
            }
            sent
        });
    }

    let mut yamux_sent_total = 0usize;
    while let Some(res) = yamux_tasks.join_next().await {
        yamux_sent_total += res.expect("yamux client task panicked");
    }
    assert_eq!(yamux_sent_total, yamux_batches);
    yamux_transport.close().await;
    drop(yamux_transport);
    tokio::time::timeout(Duration::from_secs(5), yamux_srv)
        .await
        .expect("yamux server timed out (possible task leak)")
        .expect("yamux server panicked");

    {
        let map = yamux_received.lock().await;
        assert_eq!(map.len(), yamux_batches);
        for (idx, (_corpus, batch)) in batches_arc.iter().take(yamux_batches).enumerate() {
            let seq = 1_000 + (idx + 1) as u64;
            let got = map.get(&seq).expect("missing seq on yamux server");
            assert_eq!(got.as_slice(), batch.as_bytes(), "yamux byte mismatch at seq {seq}");
        }
    }

    // -------------------------------------------------------------------------
    // 3. Bit-flipped frames over a live localhost mTLS stream rejected by XXH64
    // -------------------------------------------------------------------------
    let bitflip_cases: Vec<(&str, usize)> = {
        let sample = build_loghub_envelope(999, batches_arc[0].0, &batches_arc[0].1);
        let framed = sample.encode_framed(Some(&codec)).expect("encode sample frame");
        let len = framed.len();
        vec![
            ("xxh64_trailer_lsb", len - 1),
            ("xxh64_trailer_msb", len - 4),
            ("zstd_payload_mid", FRAME_HEADER_LEN + (len - FRAME_HEADER_LEN) / 2),
        ]
    };

    let mut bitflips_rejected = 0usize;
    for (label, flip_idx) in bitflip_cases {
        let tls_srv_cfg = Arc::new(build_mtls_server_tls(&pki));
        let acceptor = tokio_rustls::TlsAcceptor::from(tls_srv_cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind bitflip listener");
        let addr = listener.local_addr().unwrap();
        let codec_srv = Arc::clone(&codec);

        let (result_tx, result_rx) = oneshot::channel();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept bitflip tcp");
            let mut tls = acceptor.accept(tcp).await.expect("accept bitflip tls");
            let res = read_envelope_tokio(&mut tls, Some(&codec_srv)).await;
            let _ = result_tx.send(res);
        });

        let client_cfg = TunnelConfig::new(
            addr,
            "localhost",
            pki.ca_pem.clone(),
            pki.client_cert_pem.clone(),
            pki.client_key_pem.clone(),
        );
        let tls_cli = build_rustls_client_config(&client_cfg).expect("build client tls");
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cli));
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect tcp");
        let server_name = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
        let mut tls_stream = connector
            .connect(server_name, tcp)
            .await
            .expect("connect tls");

        let sample = build_loghub_envelope(999, batches_arc[0].0, &batches_arc[0].1);
        let mut framed = sample.encode_framed(Some(&codec)).expect("encode frame");
        framed[flip_idx] ^= 0x01;
        tls_stream
            .write_all(&framed)
            .await
            .expect("send bit-flipped frame over live TLS");
        tls_stream.flush().await.expect("flush TLS");
        let _ = tls_stream.shutdown().await;

        let recv_res = tokio::time::timeout(Duration::from_secs(5), result_rx)
            .await
            .expect("server read timed out")
            .expect("result channel dropped");
        match recv_res {
            Err(ProtocolError::Compression(CompressionError::Decompress(_))) => {
                bitflips_rejected += 1;
            }
            other => panic!("bitflip case `{label}` must be rejected by XXH64/zstd, got {other:?}"),
        }
        tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .expect("bitflip srv timed out")
            .expect("bitflip srv panicked");
    }
    assert_eq!(bitflips_rejected, 3);

    // -------------------------------------------------------------------------
    // 4. Reject invalid SNI, malformed configs, untrusted CA, and wrong hostname
    // -------------------------------------------------------------------------
    let mut security_rejections = 0usize;

    let base_cfg = TunnelConfig::new(
        "127.0.0.1:4433".parse().unwrap(),
        "localhost",
        pki.ca_pem.clone(),
        pki.client_cert_pem.clone(),
        pki.client_key_pem.clone(),
    );
    for bad_sni in ["", "bad host", "bad\nhost", "bad..host", "bad/host"] {
        let mut cfg = base_cfg.clone();
        cfg.server_name = bad_sni.to_string();
        assert!(matches!(
            validate_tunnel_config(&cfg),
            Err(TunnelError::InvalidServerName(_))
        ));
        assert!(matches!(
            build_rustls_client_config(&cfg),
            Err(TunnelError::InvalidServerName(_))
        ));
        security_rejections += 1;
    }

    // Malformed timeout invariants.
    let mut bad_timeouts = base_cfg.clone();
    bad_timeouts.quic_connect_timeout = Duration::ZERO;
    assert!(matches!(
        validate_tunnel_config(&bad_timeouts),
        Err(TunnelError::TlsConfig(_))
    ));
    security_rejections += 1;

    let mut bad_idle = base_cfg.clone();
    bad_idle.max_idle_timeout = Duration::ZERO;
    assert!(matches!(
        validate_tunnel_config(&bad_idle),
        Err(TunnelError::TlsConfig(_))
    ));
    security_rejections += 1;

    let mut bad_keepalive = base_cfg.clone();
    bad_keepalive.keep_alive_interval = bad_keepalive.max_idle_timeout;
    assert!(matches!(
        validate_tunnel_config(&bad_keepalive),
        Err(TunnelError::TlsConfig(_))
    ));
    security_rejections += 1;

    // Empty / corrupt PEM material.
    let mut bad_ca = base_cfg.clone();
    bad_ca.ca_cert_pem.clear();
    assert!(matches!(
        build_rustls_client_config(&bad_ca),
        Err(TunnelError::TlsConfig(_))
    ));
    security_rejections += 1;

    let mut bad_key = base_cfg;
    bad_key.client_key_pem = b"NOT-A-VALID-PEM-KEY".to_vec();
    assert!(matches!(
        build_rustls_client_config(&bad_key),
        Err(TunnelError::TlsConfig(_))
    ));
    security_rejections += 1;

    // Live untrusted CA rejection on BOTH TCP-Yamux and QUIC.
    let rogue_pki = generate_test_pki();
    {
        let rogue_tls = Arc::new(build_mtls_server_tls(&rogue_pki));
        let rogue_acceptor = tokio_rustls::TlsAcceptor::from(rogue_tls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((s, _)) = listener.accept().await {
                let _ = rogue_acceptor.accept(s).await;
            }
        });
        let cfg = TunnelConfig::new(
            addr,
            "localhost",
            pki.ca_pem.clone(),
            pki.client_cert_pem.clone(),
            pki.client_key_pem.clone(),
        );
        assert!(TunnelTransport::connect_tcp_yamux(&cfg).await.is_err());
        let _ = tokio::time::timeout(Duration::from_secs(5), srv).await;
        security_rejections += 1;

        let rogue_quic_crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from((*rogue_tls).clone()).unwrap();
        let rogue_ep = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(rogue_quic_crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let qaddr = rogue_ep.local_addr().unwrap();
        let qsrv = tokio::spawn(async move {
            if let Some(inc) = rogue_ep.accept().await {
                let _ = inc.await;
            }
            rogue_ep.wait_idle().await;
        });
        let mut qcfg = TunnelConfig::new(
            qaddr,
            "localhost",
            pki.ca_pem.clone(),
            pki.client_cert_pem.clone(),
            pki.client_key_pem.clone(),
        );
        qcfg.quic_connect_timeout = Duration::from_secs(2);
        assert!(TunnelTransport::connect_quic(&qcfg).await.is_err());
        let _ = tokio::time::timeout(Duration::from_secs(5), qsrv).await;
        security_rejections += 1;
    }

    // Live wrong SNI hostname rejection.
    {
        let srv_tls = Arc::new(build_mtls_server_tls(&pki));
        let acceptor = tokio_rustls::TlsAcceptor::from(srv_tls);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((s, _)) = listener.accept().await {
                let _ = acceptor.accept(s).await;
            }
        });
        let wrong_sni_cfg = TunnelConfig::new(
            addr,
            "wrong-hostname.invalid",
            pki.ca_pem,
            pki.client_cert_pem,
            pki.client_key_pem,
        );
        assert!(TunnelTransport::connect_tcp_yamux(&wrong_sni_cfg)
            .await
            .is_err());
        let _ = tokio::time::timeout(Duration::from_secs(5), srv).await;
        security_rejections += 1;
    }

    let final_stats = codec.stats();
    println!(
        "[tunnel_live_soak] PASSED in {:.2} ms | tasks={CONCURRENT_TASKS} | quic_batches={quic_sent_total}/96 (ratio={:.2}x) | yamux_batches={yamux_sent_total}/48 | total_raw={} B compressed={} B overall_ratio={:.2}x | dict_id={:#010x} | wire_xxh64_bitflips_rejected={bitflips_rejected}/3 | security_rejections={security_rejections}/13 | 0 panics, 0 task leaks",
        started.elapsed().as_secs_f64() * 1000.0,
        quic_stats.compression_ratio(),
        final_stats.raw_bytes,
        final_stats.compressed_bytes,
        final_stats.compression_ratio(),
        codec.dictionary_id(),
    );
}
