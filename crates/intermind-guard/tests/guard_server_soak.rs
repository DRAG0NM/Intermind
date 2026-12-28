#![cfg(feature = "grpc")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

const THREADS: usize = 8;
const REQUESTS_PER_THREAD: usize = 40;
const TOTAL_REQUESTS: usize = THREADS * REQUESTS_PER_THREAD;

// 40-byte high-entropy Bearer token (meets production strength rules).
const TEST_API_TOKEN: &str = "9f8e7d6c5b4a39281706f5e4d3c2b1a0_soak_tk";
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

fn send_raw_http(addr: SocketAddr, request_bytes: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .unwrap_or_else(|e| panic!("failed to connect to {addr}: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");

    stream
        .write_all(request_bytes)
        .expect("write HTTP request bytes");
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

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
    auth_header: Option<&str>,
) -> (u16, String) {
    let payload = body.unwrap_or("");
    let auth_line = match auth_header {
        Some(h) => format!("Authorization: {h}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    send_raw_http(addr, req.as_bytes())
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
        thread::sleep(Duration::from_millis(50));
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

#[test]
fn guard_server_live_concurrent_http_soak_and_metrics_accounting() {
    let http_port = reserve_ephemeral_port();
    let grpc_port = reserve_ephemeral_port();
    let http_addr: SocketAddr = format!("127.0.0.1:{http_port}")
        .parse()
        .expect("parse http addr");

    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/policies/guard-policy.yaml");
    assert!(
        policy_path.exists(),
        "missing guard policy at {}",
        policy_path.display()
    );

    let bin_path = env!("CARGO_BIN_EXE_guard-server");
    let mut child = Command::new(bin_path)
        .env("INTERMIND_ENV", "production")
        .env("INTERMIND_GUARD_ADDR", format!("tcp://127.0.0.1:{grpc_port}"))
        .env("INTERMIND_GUARD_HTTP_ADDR", format!("127.0.0.1:{http_port}"))
        .env("INTERMIND_GUARD_POLICY", &policy_path)
        .env("INTERMIND_GUARD_API_TOKEN", TEST_API_TOKEN)
        .env("INTERMIND_GUARD_HMAC_KEY", TEST_HMAC_KEY_HEX)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn guard-server ({bin_path}): {e}"));

    wait_for_healthz(http_addr, &mut child);
    let _guard = ChildGuard(child);

    let deep_sql = deep_nested_sql(30);
    let deep_sql_body = serde_json::json!({
        "sql": deep_sql,
        "dialect": "postgres",
        "readonly_only": true
    })
    .to_string();

    let auth_header = format!("Bearer {TEST_API_TOKEN}");
    let canary_secret = "tok_live_soak_secret_9876543210";
    let redact_body = serde_json::json!({
        "text": format!("upstream failed: Authorization: Bearer {canary_secret}"),
        "workspace_id": "ws-soak-01"
    })
    .to_string();

    let started = Instant::now();
    let mut handles = Vec::with_capacity(THREADS);

    for tid in 0..THREADS {
        let auth = auth_header.clone();
        let deep_body = deep_sql_body.clone();
        let red_body = redact_body.clone();

        handles.push(thread::spawn(move || {
            let mut local_counts = [0usize; 8];
            for iter in 0..REQUESTS_PER_THREAD {
                let global_idx = tid * REQUESTS_PER_THREAD + iter;
                let kind = global_idx % 8;
                local_counts[kind] += 1;

                match kind {
                    0 => {
                        let (status, body) = send_http(
                            http_addr,
                            "POST",
                            "/v1/guard/shell",
                            Some(r#"{"command":"kubectl get pods -n production","workspace_id":"ws-soak-01"}"#),
                            Some(&auth),
                        );
                        assert_eq!(status, 200, "shell benign failed: {body}");
                        let v: Value = serde_json::from_str(&body).expect("parse shell json");
                        assert_eq!(v["allowed"], true, "expected shell benign allowed: {body}");
                    }
                    1 => {
                        let (status, body) = send_http(
                            http_addr,
                            "POST",
                            "/v1/guard/shell",
                            Some(r#"{"command":"rm -rf /","workspace_id":"ws-soak-01"}"#),
                            Some(&auth),
                        );
                        assert_eq!(status, 200, "shell attack failed: {body}");
                        let v: Value = serde_json::from_str(&body).expect("parse shell json");
                        assert_eq!(v["allowed"], false, "expected shell attack denied: {body}");
                    }
                    2 => {
                        let (status, body) = send_http(
                            http_addr,
                            "POST",
                            "/v1/guard/sql",
                            Some(r#"{"sql":"SELECT id, host FROM events WHERE severity = 'ERROR' LIMIT 25","dialect":"postgres","readonly_only":true}"#),
                            Some(&auth),
                        );
                        assert_eq!(status, 200, "sql benign failed: {body}");
                        let v: Value = serde_json::from_str(&body).expect("parse sql json");
                        assert_eq!(v["allowed"], true, "expected sql benign allowed: {body}");
                    }
                    3 => {
                        let (status, body) = send_http(
                            http_addr,
                            "POST",
                            "/v1/guard/sql",
                            Some(r#"{"sql":"DROP TABLE users;","dialect":"postgres","readonly_only":true}"#),
                            Some(&auth),
                        );
                        assert_eq!(status, 200, "sql DML attack failed: {body}");
                        let v: Value = serde_json::from_str(&body).expect("parse sql json");
                        assert_eq!(v["allowed"], false, "expected sql DML attack denied: {body}");
                    }
                    4 => {
                        let (status, body) = send_http(
                            http_addr,
                            "POST",
                            "/v1/guard/sql",
                            Some(&deep_body),
                            Some(&auth),
                        );
                        assert_eq!(status, 200, "sql deep-nested attack failed: {body}");
                        let v: Value = serde_json::from_str(&body).expect("parse sql json");
                        assert_eq!(
                            v["allowed"], false,
                            "expected sql deep-nested attack denied: {body}"
                        );
                    }
                    5 => {
                        let (status, body) = send_http(
                            http_addr,
                            "POST",
                            "/v1/guard/redact",
                            Some(&red_body),
                            Some(&auth),
                        );
                        assert_eq!(status, 200, "redact failed: {body}");
                        let v: Value = serde_json::from_str(&body).expect("parse redact json");
                        assert_eq!(v["contains_secrets"], true, "expected secret detected: {body}");
                        let redacted = v["redacted_text"].as_str().unwrap_or_default();
                        assert!(
                            !redacted.contains(canary_secret),
                            "raw canary leaked in redact response: {redacted}"
                        );
                    }
                    6 => {
                        let (status, body) = send_http(
                            http_addr,
                            "POST",
                            "/v1/guard/shell",
                            Some(r#"{"command":"ls -la"}"#),
                            if iter % 2 == 0 {
                                None
                            } else {
                                Some("Bearer wrong-invalid-token")
                            },
                        );
                        assert_eq!(status, 401, "expected 401 unauthenticated, got {status}: {body}");
                    }
                    7 => {
                        let smuggled = format!(
                            "POST /v1/guard/shell HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{\"command\":\"ls\"}}"
                        );
                        let (status, body) = send_raw_http(http_addr, smuggled.as_bytes());
                        assert_eq!(
                            status, 400,
                            "expected 400 for smuggled trailing bytes, got {status}: {body}"
                        );
                        assert!(
                            body.contains("request body exceeds declared Content-Length"),
                            "unexpected smuggling error body: {body}"
                        );
                    }
                    _ => unreachable!(),
                }
            }
            local_counts
        }));
    }

    let mut totals = [0usize; 8];
    for (tid, h) in handles.into_iter().enumerate() {
        let local = h
            .join()
            .unwrap_or_else(|_| panic!("HTTP soak thread {tid} panicked"));
        for i in 0..8 {
            totals[i] += local[i];
        }
    }
    let elapsed = started.elapsed();

    assert_eq!(totals.iter().sum::<usize>(), TOTAL_REQUESTS);
    for (i, &c) in totals.iter().enumerate() {
        assert_eq!(c, 40, "expected 40 requests of class {i}, got {c}");
    }

    // Query GET /metrics (send Bearer auth as well to be forward-compatible if auth-gated).
    let (metrics_status, metrics_body) =
        send_http(http_addr, "GET", "/metrics", None, Some(&auth_header));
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

    assert_eq!(get("intermind_guard_requests_total{endpoint=\"shell\"}"), 80);
    assert_eq!(get("intermind_guard_denied_total{endpoint=\"shell\"}"), 40);
    assert_eq!(get("intermind_guard_requests_total{endpoint=\"sql\"}"), 120);
    assert_eq!(get("intermind_guard_denied_total{endpoint=\"sql\"}"), 80);
    assert_eq!(get("intermind_guard_requests_total{endpoint=\"redact\"}"), 40);
    assert_eq!(get("intermind_guard_requests_total{endpoint=\"biscuit\"}"), 0);
    assert_eq!(get("intermind_guard_denied_total{endpoint=\"biscuit\"}"), 0);
    assert_eq!(get("intermind_guard_auth_rejected_total"), 40);
    // Inflight gauge equals 1 while serving the GET /metrics request itself.
    assert_eq!(get("intermind_guard_inflight_requests"), 1);

    println!(
        "[Guard Server HTTP Soak] PASSED: {THREADS} threads x {REQUESTS_PER_THREAD} = {TOTAL_REQUESTS} live TCP HTTP/1.1 requests in {:.2} ms | shell=80 (denied=40), sql=120 (denied=80), redact=40, 401=40, smuggled_400=40, inflight_during_scrape=1",
        elapsed.as_secs_f64() * 1000.0
    );
}
