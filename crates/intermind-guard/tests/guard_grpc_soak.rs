#![cfg(feature = "grpc")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{Duration as ChronoDuration, Utc};
use intermind_guard::biscuit::{attenuate_token, generate_keypair, mint_root_token};
use intermind_guard::proto::guard_service_client::GuardServiceClient;
use intermind_guard::proto::{
    BiscuitHeader, RedactTextRequest, ValidateShellRequest, ValidateSqlRequest,
    VerifyBiscuitRequest,
};
use tokio::task::JoinSet;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request};

const TASKS: usize = 8;
const REQUESTS_PER_TASK: usize = 48; // Divisible by 12 request classes
const TOTAL_REQUESTS: usize = TASKS * REQUESTS_PER_TASK;
const REQUEST_CLASSES: usize = 12;

// 40-byte high-entropy Bearer token (meets production strength rules).
const TEST_API_TOKEN: &str = "9f8e7d6c5b4a39281706f5e4d3c2b1a0_grpc_tk";
// 64 hex chars = 32 decoded bytes HMAC key (meets production strength rules).
const TEST_HMAC_KEY_HEX: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef013579bdf2468ace0";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn reserve_ephemeral_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn send_http_get(addr: SocketAddr, path: &str, auth_header: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .unwrap_or_else(|e| panic!("failed to connect to {addr}: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");

    let auth_line = match auth_header {
        Some(h) => format!("Authorization: {h}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_line}Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).expect("write HTTP request");
    stream.flush().expect("flush HTTP request");

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read HTTP response");
    let resp_str = String::from_utf8(resp).expect("valid UTF-8 HTTP response");
    let (head, body) = resp_str
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {resp_str}"));
    let status_line = head.lines().next().expect("HTTP status line");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("missing status code in: {status_line}"))
        .parse()
        .unwrap_or_else(|e| panic!("invalid status code in '{status_line}': {e}"));
    (code, body.to_string())
}

fn wait_for_healthz(addr: SocketAddr, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().expect("poll guard-server exit") {
            panic!("guard-server exited prematurely with status {status}");
        }
        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            let req = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
            if stream.write_all(req).is_ok() {
                let mut buf = Vec::new();
                if stream.read_to_end(&mut buf).is_ok() {
                    let s = String::from_utf8_lossy(&buf);
                    if s.starts_with("HTTP/1.1 200 OK") {
                        return;
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for guard-server /healthz on {addr}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

async fn connect_grpc_with_retry(endpoint_url: &str, child: &mut Child) -> Channel {
    let deadline = Instant::now() + Duration::from_secs(10);
    let endpoint = Endpoint::from_shared(endpoint_url.to_string())
        .expect("valid gRPC endpoint URI")
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5));
    loop {
        if let Some(status) = child.try_wait().expect("poll guard-server exit") {
            panic!("guard-server exited prematurely before gRPC ready with status {status}");
        }
        match endpoint.connect().await {
            Ok(channel) => return channel,
            Err(err) => {
                if Instant::now() >= deadline {
                    panic!("timed out connecting gRPC client to {endpoint_url}: {err}");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

fn parse_prometheus_metrics(text: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(raw_val) = parts.next() else {
            continue;
        };
        if let Ok(val) = raw_val.parse::<u64>() {
            map.insert(name.to_string(), val);
        }
    }
    map
}

fn deep_nested_sql(depth: usize) -> String {
    let mut q = "SELECT 1".to_string();
    for i in 0..depth {
        q = format!("SELECT * FROM ({q}) sub_{i}");
    }
    q
}

fn make_request<T>(msg: T, bearer_token: Option<&str>) -> Request<T> {
    let mut req = Request::new(msg);
    if let Some(token) = bearer_token {
        let value = MetadataValue::try_from(format!("Bearer {token}"))
            .expect("valid authorization metadata value");
        req.metadata_mut().insert("authorization", value);
    }
    req
}

fn tamper_base64_middle(token: &str) -> String {
    let mut bytes = token.as_bytes().to_vec();
    let idx = bytes.len() / 2;
    bytes[idx] = match bytes[idx] {
        b'A' => b'B',
        b'B' => b'C',
        _ => b'A',
    };
    let tampered = String::from_utf8(bytes).expect("valid ASCII base64");
    assert_ne!(tampered, token, "tampered token must differ from original");
    tampered
}

async fn assert_unauthenticated_rpc(
    client: &mut GuardServiceClient<Channel>,
    rpc_idx: usize,
    token_override: Option<&str>,
    valid_token_b64: &str,
    label: &str,
) {
    let err = match rpc_idx % 4 {
        0 => client
            .validate_shell(make_request(
                ValidateShellRequest {
                    command: "kubectl get pods -n production".to_string(),
                    workspace_id: "ws-grpc-soak-01".to_string(),
                    biscuit: None,
                },
                token_override,
            ))
            .await
            .expect_err("expected unauthenticated ValidateShell"),
        1 => client
            .validate_sql(make_request(
                ValidateSqlRequest {
                    sql: "SELECT 1".to_string(),
                    dialect: "postgres".to_string(),
                    workspace_id: "ws-grpc-soak-01".to_string(),
                    readonly_only: true,
                },
                token_override,
            ))
            .await
            .expect_err("expected unauthenticated ValidateSQL"),
        2 => client
            .redact_text(make_request(
                RedactTextRequest {
                    text: "hello world".to_string(),
                    workspace_id: "ws-grpc-soak-01".to_string(),
                },
                token_override,
            ))
            .await
            .expect_err("expected unauthenticated RedactText"),
        3 => client
            .verify_biscuit(make_request(
                VerifyBiscuitRequest {
                    biscuit: Some(BiscuitHeader {
                        token_b64: valid_token_b64.to_string(),
                        required_operations: vec!["read".to_string()],
                        target_urns: vec!["urn:k8s:prod:checkout/pod/api-0".to_string()],
                        expires_at_rfc3339: (Utc::now() + ChronoDuration::minutes(10)).to_rfc3339(),
                    }),
                    workspace_id: "ws-grpc-soak-01".to_string(),
                    resource_urn: "urn:k8s:prod:checkout/pod/api-0".to_string(),
                    operation: "read".to_string(),
                    current_time_rfc3339: String::new(),
                },
                token_override,
            ))
            .await
            .expect_err("expected unauthenticated VerifyBiscuit"),
        _ => unreachable!(),
    };
    assert_eq!(
        err.code(),
        Code::Unauthenticated,
        "{label} rpc={rpc_idx} expected Code::Unauthenticated, got {err:?}"
    );
}

struct SharedFixtures {
    deep_sql: String,
    canary_secret: String,
    redact_input: String,
    valid_att_token: String,
    expired_token: String,
    expired_past_rfc3339: String,
    tampered_token: String,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guard_server_live_concurrent_grpc_soak() {
    let http_port = reserve_ephemeral_port();
    let grpc_port = reserve_ephemeral_port();
    let http_addr: SocketAddr = format!("127.0.0.1:{http_port}")
        .parse()
        .expect("parse http addr");
    let grpc_url = format!("http://127.0.0.1:{grpc_port}");

    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/policies/guard-policy.yaml");
    assert!(
        policy_path.exists(),
        "missing guard policy at {}",
        policy_path.display()
    );

    // Mint root Ed25519 keypair and Biscuit fixtures for live VerifyBiscuit checks.
    let root_kp = generate_keypair();
    let root_pubkey_hex = hex::encode(root_kp.public().to_bytes());
    let now = Utc::now();

    let root_tok = mint_root_token(
        &root_kp,
        "ws-grpc-soak-01",
        &["urn:k8s:prod:checkout/"],
        &["read", "write"],
        now + ChronoDuration::hours(1),
    )
    .expect("mint root biscuit");
    let valid_att_token = attenuate_token(
        &root_tok,
        Some("ws-grpc-soak-01"),
        Some("urn:k8s:prod:checkout/pod/"),
        Some(&["read"]),
        Some(now + ChronoDuration::minutes(30)),
    )
    .expect("attenuate biscuit");
    let expired_at = now - ChronoDuration::minutes(5);
    let expired_token = mint_root_token(
        &root_kp,
        "ws-grpc-soak-01",
        &["urn:k8s:prod:checkout/"],
        &["read"],
        expired_at,
    )
    .expect("mint expired biscuit");
    let tampered_token = tamper_base64_middle(&valid_att_token);

    let bin_path = env!("CARGO_BIN_EXE_guard-server");
    let mut child = Command::new(bin_path)
        .env("INTERMIND_ENV", "production")
        .env("INTERMIND_GUARD_ADDR", format!("tcp://127.0.0.1:{grpc_port}"))
        .env("INTERMIND_GUARD_HTTP_ADDR", format!("127.0.0.1:{http_port}"))
        .env("INTERMIND_GUARD_POLICY", &policy_path)
        .env("INTERMIND_GUARD_API_TOKEN", TEST_API_TOKEN)
        .env("INTERMIND_GUARD_HMAC_KEY", TEST_HMAC_KEY_HEX)
        .env("INTERMIND_GUARD_BISCUIT_PUBKEY_HEX", &root_pubkey_hex)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn guard-server ({bin_path}): {e}"));

    wait_for_healthz(http_addr, &mut child);
    let channel = connect_grpc_with_retry(&grpc_url, &mut child).await;
    let _guard = ChildGuard(child);

    let canary_secret = "tok_live_grpc_soak_secret_9876543210".to_string();
    let fixtures = Arc::new(SharedFixtures {
        deep_sql: deep_nested_sql(30),
        redact_input: format!("upstream failed: Authorization: Bearer {canary_secret}"),
        canary_secret,
        valid_att_token,
        expired_token,
        expired_past_rfc3339: (expired_at - ChronoDuration::hours(2)).to_rfc3339(),
        tampered_token,
    });

    let started = Instant::now();
    let mut join_set = JoinSet::new();

    for tid in 0..TASKS {
        let mut client = GuardServiceClient::new(channel.clone());
        let fx = Arc::clone(&fixtures);

        join_set.spawn(async move {
            let mut local_counts = [0usize; REQUEST_CLASSES];
            let mut unauth_per_rpc = [0usize; 4];

            for iter in 0..REQUESTS_PER_TASK {
                let global_idx = tid * REQUESTS_PER_TASK + iter;
                let kind = global_idx % REQUEST_CLASSES;
                local_counts[kind] += 1;

                match kind {
                    0 => {
                        let resp = client
                            .validate_shell(make_request(
                                ValidateShellRequest {
                                    command: "kubectl get pods -n production".to_string(),
                                    workspace_id: "ws-grpc-soak-01".to_string(),
                                    biscuit: None,
                                },
                                Some(TEST_API_TOKEN),
                            ))
                            .await
                            .expect("shell benign RPC ok")
                            .into_inner();
                        assert!(resp.allowed, "expected shell benign allowed: {resp:?}");
                    }
                    1 => {
                        let resp = client
                            .validate_shell(make_request(
                                ValidateShellRequest {
                                    command: "rm -rf /".to_string(),
                                    workspace_id: "ws-grpc-soak-01".to_string(),
                                    biscuit: None,
                                },
                                Some(TEST_API_TOKEN),
                            ))
                            .await
                            .expect("shell attack RPC ok")
                            .into_inner();
                        assert!(!resp.allowed, "expected shell attack denied: {resp:?}");
                        assert!(!resp.violations.is_empty(), "expected violation details");
                    }
                    2 => {
                        let resp = client
                            .validate_sql(make_request(
                                ValidateSqlRequest {
                                    sql: "SELECT id, host FROM events WHERE severity = 'ERROR' LIMIT 25".to_string(),
                                    dialect: "postgres".to_string(),
                                    workspace_id: "ws-grpc-soak-01".to_string(),
                                    readonly_only: true,
                                },
                                Some(TEST_API_TOKEN),
                            ))
                            .await
                            .expect("sql benign RPC ok")
                            .into_inner();
                        assert!(resp.allowed, "expected sql benign allowed: {resp:?}");
                    }
                    3 => {
                        let resp = client
                            .validate_sql(make_request(
                                ValidateSqlRequest {
                                    sql: "DROP TABLE users;".to_string(),
                                    dialect: "postgres".to_string(),
                                    workspace_id: "ws-grpc-soak-01".to_string(),
                                    readonly_only: false, // Server must still fail-closed readonly
                                },
                                Some(TEST_API_TOKEN),
                            ))
                            .await
                            .expect("sql DML attack RPC ok")
                            .into_inner();
                        assert!(!resp.allowed, "expected sql DML attack denied: {resp:?}");
                    }
                    4 => {
                        let resp = client
                            .validate_sql(make_request(
                                ValidateSqlRequest {
                                    sql: fx.deep_sql.clone(),
                                    dialect: "postgres".to_string(),
                                    workspace_id: "ws-grpc-soak-01".to_string(),
                                    readonly_only: true,
                                },
                                Some(TEST_API_TOKEN),
                            ))
                            .await
                            .expect("sql deep-nested attack RPC ok")
                            .into_inner();
                        assert!(
                            !resp.allowed,
                            "expected sql deep-nested attack denied: {resp:?}"
                        );
                    }
                    5 => {
                        let resp = client
                            .redact_text(make_request(
                                RedactTextRequest {
                                    text: fx.redact_input.clone(),
                                    workspace_id: "ws-grpc-soak-01".to_string(),
                                },
                                Some(TEST_API_TOKEN),
                            ))
                            .await
                            .expect("redact RPC ok")
                            .into_inner();
                        assert!(resp.contains_secrets, "expected secret detected: {resp:?}");
                        assert!(
                            !resp.redacted_text.contains(&fx.canary_secret),
                            "raw canary leaked in gRPC redact response: {}",
                            resp.redacted_text
                        );
                    }
                    6 => {
                        let resp = client
                            .verify_biscuit(make_request(
                                VerifyBiscuitRequest {
                                    biscuit: Some(BiscuitHeader {
                                        token_b64: fx.valid_att_token.clone(),
                                        required_operations: vec!["read".to_string()],
                                        target_urns: vec!["urn:k8s:prod:checkout/pod/api-0".to_string()],
                                        expires_at_rfc3339: String::new(),
                                    }),
                                    workspace_id: "ws-grpc-soak-01".to_string(),
                                    resource_urn: "urn:k8s:prod:checkout/pod/api-0".to_string(),
                                    operation: "read".to_string(),
                                    current_time_rfc3339: String::new(),
                                },
                                Some(TEST_API_TOKEN),
                            ))
                            .await
                            .expect("valid biscuit RPC ok")
                            .into_inner();
                        assert!(resp.valid, "expected valid attenuated biscuit: {resp:?}");
                        assert_eq!(resp.attenuation_depth, 1);
                    }
                    7 => {
                        let resp = client
                            .verify_biscuit(make_request(
                                VerifyBiscuitRequest {
                                    biscuit: Some(BiscuitHeader {
                                        token_b64: fx.valid_att_token.clone(),
                                        required_operations: vec!["read".to_string()],
                                        target_urns: vec!["urn:k8s:prod:checkout/pod/api-0".to_string()],
                                        expires_at_rfc3339: String::new(),
                                    }),
                                    workspace_id: "ws-wrong-tenant-99".to_string(),
                                    resource_urn: "urn:k8s:prod:checkout/pod/api-0".to_string(),
                                    operation: "read".to_string(),
                                    current_time_rfc3339: String::new(),
                                },
                                Some(TEST_API_TOKEN),
                            ))
                            .await
                            .expect("wrong-workspace biscuit RPC ok")
                            .into_inner();
                        assert!(!resp.valid, "expected wrong-workspace biscuit denied: {resp:?}");
                        assert_eq!(resp.error_code, "IM_AUTH_BISCUIT_INVALID");
                    }
                    8 => {
                        // Also pass a forged past client timestamp to confirm server wall-clock wins.
                        let resp = client
                            .verify_biscuit(make_request(
                                VerifyBiscuitRequest {
                                    biscuit: Some(BiscuitHeader {
                                        token_b64: fx.expired_token.clone(),
                                        required_operations: vec!["read".to_string()],
                                        target_urns: vec!["urn:k8s:prod:checkout/pod/api-0".to_string()],
                                        expires_at_rfc3339: String::new(),
                                    }),
                                    workspace_id: "ws-grpc-soak-01".to_string(),
                                    resource_urn: "urn:k8s:prod:checkout/pod/api-0".to_string(),
                                    operation: "read".to_string(),
                                    current_time_rfc3339: fx.expired_past_rfc3339.clone(),
                                },
                                Some(TEST_API_TOKEN),
                            ))
                            .await
                            .expect("expired biscuit RPC ok")
                            .into_inner();
                        assert!(!resp.valid, "expected expired biscuit denied: {resp:?}");
                        assert_eq!(resp.error_code, "IM_AUTH_BISCUIT_INVALID");
                    }
                    9 => {
                        let resp = client
                            .verify_biscuit(make_request(
                                VerifyBiscuitRequest {
                                    biscuit: Some(BiscuitHeader {
                                        token_b64: fx.tampered_token.clone(),
                                        required_operations: vec!["read".to_string()],
                                        target_urns: vec!["urn:k8s:prod:checkout/pod/api-0".to_string()],
                                        expires_at_rfc3339: String::new(),
                                    }),
                                    workspace_id: "ws-grpc-soak-01".to_string(),
                                    resource_urn: "urn:k8s:prod:checkout/pod/api-0".to_string(),
                                    operation: "read".to_string(),
                                    current_time_rfc3339: String::new(),
                                },
                                Some(TEST_API_TOKEN),
                            ))
                            .await
                            .expect("tampered biscuit RPC ok")
                            .into_inner();
                        assert!(!resp.valid, "expected tampered biscuit denied: {resp:?}");
                        assert_eq!(resp.error_code, "IM_AUTH_BISCUIT_INVALID");
                    }
                    10 => {
                        let rpc_idx = (tid + iter / REQUEST_CLASSES) % 4;
                        unauth_per_rpc[rpc_idx] += 1;
                        assert_unauthenticated_rpc(
                            &mut client,
                            rpc_idx,
                            None,
                            &fx.valid_att_token,
                            "missing-auth",
                        )
                        .await;
                    }
                    11 => {
                        let rpc_idx = (tid + iter / REQUEST_CLASSES) % 4;
                        unauth_per_rpc[rpc_idx] += 1;
                        assert_unauthenticated_rpc(
                            &mut client,
                            rpc_idx,
                            Some("wrong-invalid-grpc-bearer-token-0000"),
                            &fx.valid_att_token,
                            "wrong-auth",
                        )
                        .await;
                    }
                    _ => unreachable!(),
                }
            }

            (local_counts, unauth_per_rpc)
        });
    }

    let mut totals = [0usize; REQUEST_CLASSES];
    let mut unauth_rpc_totals = [0usize; 4];
    while let Some(res) = join_set.join_next().await {
        let (local, unauth) = res.expect("gRPC soak task panicked");
        for i in 0..REQUEST_CLASSES {
            totals[i] += local[i];
        }
        for i in 0..4 {
            unauth_rpc_totals[i] += unauth[i];
        }
    }
    let elapsed = started.elapsed();

    assert_eq!(totals.iter().sum::<usize>(), TOTAL_REQUESTS);
    for (i, &c) in totals.iter().enumerate() {
        assert_eq!(c, 32, "expected 32 RPCs of class {i}, got {c}");
    }
    for (rpc, &c) in unauth_rpc_totals.iter().enumerate() {
        assert_eq!(c, 16, "expected 16 unauthenticated checks on rpc {rpc}, got {c}");
    }

    // Verify Prometheus /metrics accounting matches all authorized & rejected gRPC calls.
    let auth_header = format!("Bearer {TEST_API_TOKEN}");
    let (metrics_status, metrics_body) =
        send_http_get(http_addr, "/metrics", Some(&auth_header));
    assert_eq!(
        metrics_status, 200,
        "GET /metrics failed with {metrics_status}: {metrics_body}"
    );
    let metrics = parse_prometheus_metrics(&metrics_body);
    let get = |k: &str| -> u64 {
        *metrics
            .get(k)
            .unwrap_or_else(|| panic!("missing metric '{k}' in:\n{metrics_body}"))
    };

    assert_eq!(get("intermind_guard_requests_total{endpoint=\"shell\"}"), 64);
    assert_eq!(get("intermind_guard_denied_total{endpoint=\"shell\"}"), 32);
    assert_eq!(get("intermind_guard_requests_total{endpoint=\"sql\"}"), 96);
    assert_eq!(get("intermind_guard_denied_total{endpoint=\"sql\"}"), 64);
    assert_eq!(get("intermind_guard_requests_total{endpoint=\"redact\"}"), 32);
    assert_eq!(get("intermind_guard_requests_total{endpoint=\"biscuit\"}"), 128);
    assert_eq!(get("intermind_guard_denied_total{endpoint=\"biscuit\"}"), 96);
    assert_eq!(get("intermind_guard_auth_rejected_total"), 64);
    assert_eq!(get("intermind_guard_inflight_requests"), 1);

    println!(
        "[Guard Server gRPC Soak] PASSED: {TASKS} tasks x {REQUESTS_PER_TASK} = {TOTAL_REQUESTS} live tonic gRPC RPCs in {:.2} ms | shell=64 (denied=32), sql=96 (denied=64), redact=32, biscuit=128 (denied=96), unauthenticated=64 (16/rpc), inflight_during_scrape=1",
        elapsed.as_secs_f64() * 1000.0
    );
}
