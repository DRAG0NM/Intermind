use std::sync::Arc;
use std::thread;
use std::time::Instant;

use biscuit_auth::builder::BlockBuilder;
use biscuit_auth::UnverifiedBiscuit;
use chrono::{DateTime, Duration, Utc};
use intermind_guard::biscuit::{
    verify_biscuit_at, ERROR_CODE_BISCUIT_INVALID, MAX_ATTENUATION_DEPTH,
};
use intermind_guard::{
    attenuate_token, generate_keypair, mint_root_token, verify_biscuit,
};

const NUM_THREADS: usize = 8;
const CYCLES_PER_THREAD: usize = 250;
const NUM_WORKSPACES: usize = 4;

struct WorkspaceFixture {
    workspace_id: &'static str,
    root_prefix: &'static str,
    pod_prefix: &'static str,
    pod_resource: &'static str,
    keypair: biscuit_auth::KeyPair,
    public_key: biscuit_auth::PublicKey,
    root_token: String,
    depth_16_token: String,
    raw_depth_17_token: String,
}

#[derive(Default)]
struct ThreadStats {
    total_ops: usize,
    valid_root_allowed: usize,
    valid_multihop_allowed: usize,
    wrong_workspace_denied: usize,
    expired_denied: usize,
    tampered_sig_denied: usize,
    wrong_pubkey_denied: usize,
    wildcard_prefix_rejected: usize,
    depth_gt_16_rejected: usize,
}

impl ThreadStats {
    fn merge(&mut self, other: &ThreadStats) {
        self.total_ops += other.total_ops;
        self.valid_root_allowed += other.valid_root_allowed;
        self.valid_multihop_allowed += other.valid_multihop_allowed;
        self.wrong_workspace_denied += other.wrong_workspace_denied;
        self.expired_denied += other.expired_denied;
        self.tampered_sig_denied += other.tampered_sig_denied;
        self.wrong_pubkey_denied += other.wrong_pubkey_denied;
        self.wildcard_prefix_rejected += other.wildcard_prefix_rejected;
        self.depth_gt_16_rejected += other.depth_gt_16_rejected;
    }
}

#[test]
fn biscuit_concurrency_soak_8_threads_250_cycles_2000_ops() {
    let started = Instant::now();
    let now = DateTime::parse_from_rfc3339("2026-12-28T09:00:00Z")
        .expect("parse base timestamp")
        .with_timezone(&Utc);
    let root_exp = now + Duration::hours(2);

    let ws_defs: [(&'static str, &'static str, &'static str, &'static str); NUM_WORKSPACES] = [
        (
            "ws_prod_us_east",
            "urn:k8s:prod-us-east/",
            "urn:k8s:prod-us-east/checkout/",
            "urn:k8s:prod-us-east/checkout/pod-01",
        ),
        (
            "ws_prod_eu_central",
            "urn:k8s:prod-eu-central/",
            "urn:k8s:prod-eu-central/payments/",
            "urn:k8s:prod-eu-central/payments/pod-02",
        ),
        (
            "ws_staging_ap_south",
            "urn:k8s:staging-ap-south/",
            "urn:k8s:staging-ap-south/inventory/",
            "urn:k8s:staging-ap-south/inventory/pod-03",
        ),
        (
            "ws_canary_us_west",
            "urn:k8s:canary-us-west/",
            "urn:k8s:canary-us-west/gateway/",
            "urn:k8s:canary-us-west/gateway/pod-04",
        ),
    ];

    let fixtures: Vec<WorkspaceFixture> = ws_defs
        .iter()
        .map(|&(ws_id, root_prefix, pod_prefix, pod_resource)| {
            let keypair = generate_keypair();
            let public_key = keypair.public();
            let root_token = mint_root_token(
                &keypair,
                ws_id,
                &[root_prefix],
                &["read", "write", "list"],
                root_exp,
            )
            .expect("mint workspace root token");

            let mut depth_16 = root_token.clone();
            for _ in 0..MAX_ATTENUATION_DEPTH {
                depth_16 = attenuate_token(&depth_16, Some(ws_id), None, None, None)
                    .expect("attenuate up to max depth");
            }
            let mut raw = UnverifiedBiscuit::from_base64(&depth_16).expect("decode depth 16 token");
            raw = raw.append(BlockBuilder::new()).expect("append block 17");
            let raw_depth_17_token = raw.to_base64().expect("encode depth 17 token");

            WorkspaceFixture {
                workspace_id: ws_id,
                root_prefix,
                pod_prefix,
                pod_resource,
                keypair,
                public_key,
                root_token,
                depth_16_token: depth_16,
                raw_depth_17_token,
            }
        })
        .collect();

    let fixtures = Arc::new(fixtures);
    let rogue_pk = Arc::new(generate_keypair().public());

    let mut handles = Vec::with_capacity(NUM_THREADS);
    for thread_id in 0..NUM_THREADS {
        let fixtures = Arc::clone(&fixtures);
        let rogue_pk = Arc::clone(&rogue_pk);
        let handle = thread::Builder::new()
            .name(format!("biscuit-soak-{thread_id}"))
            .spawn(move || -> ThreadStats {
                let mut stats = ThreadStats::default();
                for cycle in 0..CYCLES_PER_THREAD {
                    let op_index = thread_id * CYCLES_PER_THREAD + cycle;
                    let ws_idx = (thread_id + cycle) % NUM_WORKSPACES;
                    let other_ws_idx = (ws_idx + 1) % NUM_WORKSPACES;
                    let ws = &fixtures[ws_idx];
                    let other_ws = &fixtures[other_ws_idx];
                    let scenario = op_index % 8;
                    let thread_tag = format!("t{thread_id}-c{cycle}");

                    stats.total_ops += 1;

                    match scenario {
                        0 => {
                            // Fresh valid minted root token verified against its own workspace.
                            let tok = mint_root_token(
                                &ws.keypair,
                                ws.workspace_id,
                                &[ws.root_prefix],
                                &["read", "list"],
                                root_exp,
                            )
                            .expect("mint valid root token");
                            let res = verify_biscuit_at(
                                &tok,
                                &ws.public_key,
                                ws.workspace_id,
                                ws.pod_resource,
                                "read",
                                now,
                            );
                            assert!(
                                res.valid && res.attenuation_depth == 0,
                                "{thread_tag}: valid root token must verify for {}: {:?}",
                                ws.workspace_id,
                                res
                            );
                            // Ensure zero cross-workspace bleed on the exact same freshly minted token.
                            let cross = verify_biscuit_at(
                                &tok,
                                &ws.public_key,
                                other_ws.workspace_id,
                                ws.pod_resource,
                                "read",
                                now,
                            );
                            assert!(
                                !cross.valid && cross.error_code == ERROR_CODE_BISCUIT_INVALID,
                                "{thread_tag}: cross-workspace bleed for {} -> {}",
                                ws.workspace_id,
                                other_ws.workspace_id
                            );
                            stats.valid_root_allowed += 1;
                        }
                        1 => {
                            // Multi-hop attenuated token (3 hops) with narrowed prefix, ops, and expiry.
                            let hop1 = attenuate_token(
                                &ws.root_token,
                                Some(ws.workspace_id),
                                Some(ws.pod_prefix),
                                None,
                                None,
                            )
                            .expect("hop 1 attenuate");
                            let hop2 = attenuate_token(
                                &hop1,
                                None,
                                None,
                                Some(&["read", "list"]),
                                None,
                            )
                            .expect("hop 2 attenuate");
                            let hop3_exp = now + Duration::minutes(15);
                            let hop3 = attenuate_token(
                                &hop2,
                                None,
                                None,
                                Some(&["read"]),
                                Some(hop3_exp),
                            )
                            .expect("hop 3 attenuate");

                            let ok = verify_biscuit_at(
                                &hop3,
                                &ws.public_key,
                                ws.workspace_id,
                                ws.pod_resource,
                                "read",
                                now,
                            );
                            assert!(
                                ok.valid && ok.attenuation_depth == 3,
                                "{thread_tag}: 3-hop attenuated token must verify: {:?}",
                                ok
                            );
                            // Narrowed operation ("write") must be denied on the attenuated token.
                            let escalated = verify_biscuit_at(
                                &hop3,
                                &ws.public_key,
                                ws.workspace_id,
                                ws.pod_resource,
                                "write",
                                now,
                            );
                            assert!(
                                !escalated.valid
                                    && escalated.error_code == ERROR_CODE_BISCUIT_INVALID
                                    && escalated.attenuation_depth == 3,
                                "{thread_tag}: attenuated token must deny escalated write op: {:?}",
                                escalated
                            );
                            stats.valid_multihop_allowed += 1;
                        }
                        2 => {
                            // Wrong-workspace verification attempt.
                            let res = verify_biscuit_at(
                                &ws.root_token,
                                &ws.public_key,
                                other_ws.workspace_id,
                                ws.pod_resource,
                                "read",
                                now,
                            );
                            assert!(
                                !res.valid && res.error_code == ERROR_CODE_BISCUIT_INVALID,
                                "{thread_tag}: wrong workspace must be denied: {:?}",
                                res
                            );
                            stats.wrong_workspace_denied += 1;
                        }
                        3 => {
                            // Expired token (verified both via verify_biscuit_at and RFC3339 verify_biscuit).
                            let expired_at = now - Duration::seconds(1 + (cycle % 300) as i64);
                            let tok = attenuate_token(
                                &ws.root_token,
                                Some(ws.workspace_id),
                                Some(ws.pod_prefix),
                                Some(&["read"]),
                                Some(expired_at),
                            )
                            .expect("attenuate expired token");
                            let res_at = verify_biscuit_at(
                                &tok,
                                &ws.public_key,
                                ws.workspace_id,
                                ws.pod_resource,
                                "read",
                                now,
                            );
                            assert!(
                                !res_at.valid && res_at.error_code == ERROR_CODE_BISCUIT_INVALID,
                                "{thread_tag}: expired token must be denied (verify_biscuit_at): {:?}",
                                res_at
                            );
                            let res_rfc = verify_biscuit(
                                &tok,
                                &ws.public_key,
                                ws.workspace_id,
                                ws.pod_resource,
                                "read",
                                &now.to_rfc3339(),
                            );
                            assert!(
                                !res_rfc.valid && res_rfc.error_code == ERROR_CODE_BISCUIT_INVALID,
                                "{thread_tag}: expired token must be denied (verify_biscuit): {:?}",
                                res_rfc
                            );
                            stats.expired_denied += 1;
                        }
                        4 => {
                            // Tampered signature / token byte corruption.
                            let mut bytes = ws.root_token.as_bytes().to_vec();
                            let pos = (op_index * 7) % bytes.len();
                            bytes[pos] = if bytes[pos] == b'A' { b'B' } else { b'A' };
                            let tampered = String::from_utf8(bytes).expect("utf8 base64");
                            let res = verify_biscuit_at(
                                &tampered,
                                &ws.public_key,
                                ws.workspace_id,
                                ws.pod_resource,
                                "read",
                                now,
                            );
                            assert!(
                                !res.valid && res.error_code == ERROR_CODE_BISCUIT_INVALID,
                                "{thread_tag}: tampered byte at {pos} must be denied: {:?}",
                                res
                            );
                            stats.tampered_sig_denied += 1;
                        }
                        5 => {
                            // Wrong root public key (both sibling workspace key and rogue key).
                            let check_pk = if cycle % 2 == 0 {
                                &other_ws.public_key
                            } else {
                                rogue_pk.as_ref()
                            };
                            let res = verify_biscuit_at(
                                &ws.root_token,
                                check_pk,
                                ws.workspace_id,
                                ws.pod_resource,
                                "read",
                                now,
                            );
                            assert!(
                                !res.valid && res.error_code == ERROR_CODE_BISCUIT_INVALID,
                                "{thread_tag}: wrong root public key must be denied: {:?}",
                                res
                            );
                            stats.wrong_pubkey_denied += 1;
                        }
                        6 => {
                            // Wildcard "" resource prefix attacks on mint, attenuate, and verify.
                            assert!(
                                mint_root_token(
                                    &ws.keypair,
                                    ws.workspace_id,
                                    &[""],
                                    &["read"],
                                    root_exp,
                                )
                                .is_err(),
                                "{thread_tag}: mint must reject wildcard empty resource prefix"
                            );
                            assert!(
                                attenuate_token(&ws.root_token, None, Some(""), None, None)
                                    .is_err(),
                                "{thread_tag}: attenuate must reject wildcard empty resource prefix"
                            );
                            let res = verify_biscuit_at(
                                &ws.root_token,
                                &ws.public_key,
                                ws.workspace_id,
                                "",
                                "read",
                                now,
                            );
                            assert!(
                                !res.valid && res.error_code == ERROR_CODE_BISCUIT_INVALID,
                                "{thread_tag}: verify must reject empty resource_urn: {:?}",
                                res
                            );
                            stats.wildcard_prefix_rejected += 1;
                        }
                        _ => {
                            // Depth > 16 attenuation attacks (both attenuate_token and raw verify_biscuit_at).
                            let att_err = attenuate_token(
                                &ws.depth_16_token,
                                Some(ws.workspace_id),
                                None,
                                None,
                                None,
                            );
                            assert!(
                                att_err.is_err(),
                                "{thread_tag}: attenuate past depth {MAX_ATTENUATION_DEPTH} must fail"
                            );
                            let deep_res = verify_biscuit_at(
                                &ws.raw_depth_17_token,
                                &ws.public_key,
                                ws.workspace_id,
                                ws.pod_resource,
                                "read",
                                now,
                            );
                            assert!(
                                !deep_res.valid
                                    && deep_res.error_code == ERROR_CODE_BISCUIT_INVALID
                                    && deep_res.attenuation_depth == MAX_ATTENUATION_DEPTH + 1,
                                "{thread_tag}: depth > {MAX_ATTENUATION_DEPTH} token must be denied: {:?}",
                                deep_res
                            );
                            stats.depth_gt_16_rejected += 1;
                        }
                    }
                }
                stats
            })
            .expect("spawn biscuit soak thread");
        handles.push(handle);
    }

    let mut total = ThreadStats::default();
    for (idx, handle) in handles.into_iter().enumerate() {
        let stats = handle
            .join()
            .unwrap_or_else(|_| panic!("biscuit soak thread {idx} panicked"));
        assert_eq!(stats.total_ops, CYCLES_PER_THREAD);
        total.merge(&stats);
    }

    let expected_total = NUM_THREADS * CYCLES_PER_THREAD;
    assert_eq!(total.total_ops, expected_total);
    assert_eq!(total.valid_root_allowed, expected_total / 8);
    assert_eq!(total.valid_multihop_allowed, expected_total / 8);
    assert_eq!(total.wrong_workspace_denied, expected_total / 8);
    assert_eq!(total.expired_denied, expected_total / 8);
    assert_eq!(total.tampered_sig_denied, expected_total / 8);
    assert_eq!(total.wrong_pubkey_denied, expected_total / 8);
    assert_eq!(total.wildcard_prefix_rejected, expected_total / 8);
    assert_eq!(total.depth_gt_16_rejected, expected_total / 8);

    println!(
        "[Biscuit Concurrency Soak] PASSED: {NUM_THREADS} threads x {CYCLES_PER_THREAD} cycles = {expected_total} concurrent Ed25519 ops across {NUM_WORKSPACES} workspaces (100.0% accuracy, 0 panics, 0 cross-thread contamination) in {:.2} ms | valid_root={}, valid_multihop={}, wrong_ws={}, expired={}, tampered_sig={}, wrong_pk={}, wildcard={}, depth_gt_16={}",
        started.elapsed().as_secs_f64() * 1000.0,
        total.valid_root_allowed,
        total.valid_multihop_allowed,
        total.wrong_workspace_denied,
        total.expired_denied,
        total.tampered_sig_denied,
        total.wrong_pubkey_denied,
        total.wildcard_prefix_rejected,
        total.depth_gt_16_rejected,
    );
}
