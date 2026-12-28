"""Self-verification test suite for Intermind v2 Deterministic Chaos Lab."""

from __future__ import annotations

import json
import pathlib
import sys

import pytest

LAB_DIR = pathlib.Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import runner  # noqa: E402

EXPECTED_SCENARIOS = [
    "01_checkout_502_pool_exhaustion.yaml",
    "02_slow_sql_lock_contention.yaml",
    "03_k8s_oom_crashloop.yaml",
    "04_tls_cert_expiry.yaml",
    "05_gateway_packet_loss.yaml",
    "06_nginx_upstream_reload_5xx.yaml",
    "07_k8s_oomkill_memory_leak.yaml",
    "08_pg_connection_pool_exhaustion.yaml",
]


def test_all_eight_scenarios_present_and_loadable() -> None:
    actual_files = sorted(p.name for p in runner.SCENARIOS_DIR.glob("*.yaml"))
    assert actual_files == EXPECTED_SCENARIOS
    scenarios = runner.load_all_scenarios()
    assert len(scenarios) == 8


@pytest.mark.parametrize("filename", EXPECTED_SCENARIOS)
def test_scenario_pave_causal_chain_and_tnr_contract(filename: str) -> None:
    scenario = runner.load_scenario(runner.SCENARIOS_DIR / filename)

    assert scenario["schema_version"] == "1.0"
    assert scenario["workspace_id"] == "ws_prod_01"
    assert scenario["incident_id"].startswith("INC-")
    assert "OpenRCA 2.0 (PAVE)" in scenario["benchmark_alignment"]

    chain = scenario["ground_truth_causal_chain"]
    assert isinstance(chain, list) and len(chain) >= 2
    total_weight = sum(edge["pave_weight"] for edge in chain)
    assert abs(total_weight - 1.0) < 1e-6

    for idx, edge in enumerate(chain, start=1):
        assert edge["step"] == idx
        assert edge["from_urn"].startswith("urn:")
        assert edge["to_urn"].startswith("urn:")
        assert edge["relation"]
        assert edge["evidence_id"]
        assert edge["sop_ref"]
        assert edge["description"]

    runner.validate_tnr_contract(scenario["tnr_contract"])


def test_scenario_01_bitemporal_contrast_and_scenario_05_transport_contrast() -> None:
    sc1 = runner.load_scenario(runner.SCENARIOS_DIR / "01_checkout_502_pool_exhaustion.yaml")
    snaps = sc1["bitemporal_snapshots"]
    baseline = next(s for s in snaps if s["valid_time"] == "02:00Z")
    current = next(s for s in snaps if s["status"] == "active")
    assert baseline["pool_size"] == 250
    assert baseline["revision"] == "rev41"
    assert current["pool_size"] == 100
    assert current["revision"] == "rev42"
    assert current["valid_to"] is None

    sc5 = runner.load_scenario(runner.SCENARIOS_DIR / "05_gateway_packet_loss.yaml")
    contrast = sc5["transport_contrast"]
    assert contrast["quic_stream_isolation"]["hol_blocking_detected"] is False
    assert contrast["tcp_yamux_fallback"]["hol_blocking_detected"] is True
    assert (
        contrast["quic_stream_isolation"]["control_stream_p99_ms"]
        < contrast["tcp_yamux_fallback"]["control_stream_p99_ms"]
    )


@pytest.mark.parametrize("filename", EXPECTED_SCENARIOS)
def test_cloudevents_emission_conforms_to_contract(filename: str) -> None:
    scenario = runner.load_scenario(runner.SCENARIOS_DIR / filename)
    events = runner.emit_cloudevents(scenario)

    assert len(events) >= 2
    types = [e["type"] for e in events]
    assert "topology.entity.upserted.v1" in types
    assert "telemetry.alert.observed.v1" in types

    for event in events:
        runner.validate_cloudevent(event)

    # Verify determinism across repeated runs
    assert runner.emit_cloudevents(scenario) == events


@pytest.mark.parametrize("filename", EXPECTED_SCENARIOS)
def test_tnr_recover_and_regression_auto_rollback(filename: str) -> None:
    scenario = runner.load_scenario(runner.SCENARIOS_DIR / filename)

    recover = runner.simulate_tnr(scenario, mode="recover")
    assert recover["status"] == "committed"
    assert recover["rollback_triggered"] is False
    assert recover["restored_snapshot_id"] is None
    assert all(r["passed"] for r in recover["invariant_results"])

    # Idempotency check: identical output for repeated key
    recover_repeat = runner.simulate_tnr(
        scenario, mode="recover", idempotency_key=recover["idempotency_key"]
    )
    assert recover_repeat == recover

    regression = runner.simulate_tnr(scenario, mode="regression")
    assert regression["status"] == "rolled_back"
    assert regression["rollback_triggered"] is True
    assert regression["restored_snapshot_id"] == scenario["tnr_simulation"]["pre_snapshot"]["snapshot_id"]
    assert any(not r["passed"] for r in regression["invariant_results"])
    assert regression["final_state"] == scenario["tnr_simulation"]["pre_snapshot"]["state"]
    assert any(step["phase"] == "auto_rollback" for step in regression["steps"])


def test_vcr_cassette_export_is_deterministic_and_complete(tmp_path: pathlib.Path) -> None:
    sc1 = runner.load_scenario(runner.SCENARIOS_DIR / "01_checkout_502_pool_exhaustion.yaml")
    out_file = tmp_path / "inc_2041_checkout_502.json"
    runner.export_vcr_cassette(sc1, out_file)

    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["cassette_id"] == "inc_2041_checkout_502"
    assert payload["incident_id"] == "INC-2041"
    assert payload["deterministic"] is True
    assert payload["zero_llm_key_required"] is True

    # CloudEvents valid
    assert len(payload["cloudevents"]) == 6
    for ev in payload["cloudevents"]:
        runner.validate_cloudevent(ev)

    # AG-UI events ordered & include required Intermind event shapes
    ag_ui = payload["ag_ui_events"]
    assert [e["seq"] for e in ag_ui] == list(range(1, len(ag_ui) + 1))
    event_types = [e["event"]["type"] for e in ag_ui]
    assert event_types[0] == "RUN_STARTED"
    assert event_types[-1] == "RUN_FINISHED"
    assert "STATE_SNAPSHOT" in event_types
    assert "STATE_DELTA" in event_types
    custom_events = [e["event"] for e in ag_ui if e["event"]["type"] == "CUSTOM"]
    assert any(ce["name"] == "intermind.tnr_interrupt" for ce in custom_events)

    # Bi-temporal snapshots, MemTX quarantine, HarnessCard, and dual TNR runs
    assert len(payload["bitemporal_snapshots"]) == 3
    assert any(s["validTime"] == "02:00Z" and s["poolSize"] == 250 for s in payload["bitemporal_snapshots"])
    assert any(m["status"] == "blocked" for m in payload["memtx_quarantine_items"])
    assert len(payload["asi06_rollback_candidates"]) == 3
    assert payload["tnr_execution"]["recover"]["status"] == "committed"
    assert payload["tnr_execution"]["regression"]["status"] == "rolled_back"
    assert payload["harness_card"]["paveCausalScore"] >= 0.8
    assert payload["harness_card"]["securityPassRate"] == 1.0

    # Ensure deterministic re-export byte-for-byte
    out_file_2 = tmp_path / "inc_2041_checkout_502_second.json"
    runner.export_vcr_cassette(sc1, out_file_2)
    assert out_file.read_text(encoding="utf-8") == out_file_2.read_text(encoding="utf-8")


def test_minimal_yaml_fallback_matches_all_scenarios() -> None:
    """Ensure the stdlib fallback loader works cleanly if PyYAML is unavailable."""
    for filename in EXPECTED_SCENARIOS:
        path = runner.SCENARIOS_DIR / filename
        via_fallback = runner._minimal_yaml_load(path.read_text(encoding="utf-8"))
        assert via_fallback == runner.load_scenario(path)


def test_scenario_06_nginx_upstream_reload_5xx_and_vcr_export(tmp_path: pathlib.Path) -> None:
    sc6 = runner.load_scenario(runner.SCENARIOS_DIR / "06_nginx_upstream_reload_5xx.yaml")
    assert sc6["id"] == "nginx_upstream_reload_5xx"
    assert sc6["incident_id"] == "INC-2046"
    assert sc6["fault_category"] == "nginx_upstream_reload_5xx"
    assert sc6["tnr_contract"]["capability"] == "nginx.reload_config"
    assert sc6["tnr_contract"]["tnr"]["supports_dry_run"] is True
    assert sc6["tnr_contract"]["tnr"]["pre_snapshot_tool"] == "nginx.config_snapshot"
    assert sc6["tnr_contract"]["tnr"]["rollback_tool"] == "nginx.config_restore"
    invariant_metrics = {c["metric"] for c in sc6["tnr_contract"]["tnr"]["invariant_checks"]}
    assert invariant_metrics == {"http_5xx_rate", "worker_healthy"}

    recover = runner.simulate_tnr(sc6, mode="recover")
    assert recover["status"] == "committed"
    assert recover["rollback_triggered"] is False
    dry_run_step = next(s for s in recover["steps"] if s["phase"] == "dry_run")
    assert dry_run_step["command"] == "nginx -t"
    assert recover["final_state"]["http_5xx_rate"] < 0.01
    assert recover["final_state"]["worker_healthy"] == 1.0

    regression = runner.simulate_tnr(sc6, mode="regression")
    assert regression["status"] == "rolled_back"
    assert regression["rollback_triggered"] is True
    assert regression["restored_snapshot_id"] == "snap_nginx_checkout_edge_v2_0904z"
    assert regression["final_state"] == sc6["tnr_simulation"]["pre_snapshot"]["state"]

    out_file = tmp_path / "inc_2046_nginx_upstream_reload_5xx.json"
    runner.export_vcr_cassette(sc6, out_file)
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["cassette_id"] == "inc_2046_nginx_upstream_reload_5xx"
    assert payload["scenario_id"] == "nginx_upstream_reload_5xx"
    assert payload["incident_id"] == "INC-2046"
    assert payload["deterministic"] is True
    assert payload["zero_llm_key_required"] is True
    assert len(payload["cloudevents"]) == 5
    for ev in payload["cloudevents"]:
        runner.validate_cloudevent(ev)
    ag_ui = payload["ag_ui_events"]
    assert [e["seq"] for e in ag_ui] == list(range(1, len(ag_ui) + 1))
    assert ag_ui[0]["event"]["type"] == "RUN_STARTED"
    assert ag_ui[-1]["event"]["type"] == "RUN_FINISHED"
    custom = [e["event"] for e in ag_ui if e["event"]["type"] == "CUSTOM"]
    assert any(
        ce["name"] == "intermind.tnr_interrupt" and ce["value"]["dry_run_command"] == "nginx -t"
        for ce in custom
    )
    assert payload["tnr_execution"]["recover"]["status"] == "committed"
    assert payload["tnr_execution"]["regression"]["status"] == "rolled_back"
    assert payload["harness_card"]["paveCausalScore"] >= 0.8

    out_file_2 = tmp_path / "inc_2046_nginx_upstream_reload_5xx_second.json"
    runner.export_vcr_cassette(sc6, out_file_2)
    assert out_file.read_text(encoding="utf-8") == out_file_2.read_text(encoding="utf-8")


def test_scenario_07_k8s_oomkill_memory_leak_and_vcr_export(tmp_path: pathlib.Path) -> None:
    sc7 = runner.load_scenario(runner.SCENARIOS_DIR / "07_k8s_oomkill_memory_leak.yaml")
    assert sc7["id"] == "k8s_oomkill_memory_leak"
    assert sc7["incident_id"] == "INC-2047"
    assert sc7["fault_category"] == "k8s_oomkill_memory_leak"
    assert sc7["tnr_contract"]["capability"] == "k8s.rollout_rollback"
    assert sc7["tnr_contract"]["tnr"]["supports_dry_run"] is True
    assert sc7["tnr_contract"]["tnr"]["pre_snapshot_tool"] == "k8s.deployment_snapshot"
    assert sc7["tnr_contract"]["tnr"]["rollback_tool"] == "k8s.rollout_restore_snapshot"
    invariant_metrics = {c["metric"] for c in sc7["tnr_contract"]["tnr"]["invariant_checks"]}
    assert invariant_metrics == {"oom_kills_5m", "memory_utilization_ratio", "ready_replicas_ratio"}

    recover = runner.simulate_tnr(sc7, mode="recover")
    assert recover["status"] == "committed"
    assert recover["rollback_triggered"] is False
    assert recover["final_state"]["oom_kills_5m"] == 0
    assert recover["final_state"]["memory_limit_mi"] == 2048
    assert recover["final_state"]["ready_replicas_ratio"] == 1.0

    regression = runner.simulate_tnr(sc7, mode="regression")
    assert regression["status"] == "rolled_back"
    assert regression["rollback_triggered"] is True
    assert regression["restored_snapshot_id"] == "snap_checkout_worker_rev19_1009z"
    assert regression["final_state"] == sc7["tnr_simulation"]["pre_snapshot"]["state"]

    out_file = tmp_path / "inc_2047_k8s_oomkill_memory_leak.json"
    runner.export_vcr_cassette(sc7, out_file)
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["cassette_id"] == "inc_2047_k8s_oomkill_memory_leak"
    assert payload["scenario_id"] == "k8s_oomkill_memory_leak"
    assert payload["incident_id"] == "INC-2047"
    assert payload["deterministic"] is True
    assert payload["zero_llm_key_required"] is True
    assert len(payload["cloudevents"]) == 5
    for ev in payload["cloudevents"]:
        runner.validate_cloudevent(ev)
    assert payload["tnr_execution"]["recover"]["status"] == "committed"
    assert payload["tnr_execution"]["regression"]["status"] == "rolled_back"
    assert payload["harness_card"]["paveCausalScore"] >= 0.8

    out_file_2 = tmp_path / "inc_2047_k8s_oomkill_memory_leak_second.json"
    runner.export_vcr_cassette(sc7, out_file_2)
    assert out_file.read_text(encoding="utf-8") == out_file_2.read_text(encoding="utf-8")


def test_scenario_08_pg_connection_pool_exhaustion_and_vcr_export(tmp_path: pathlib.Path) -> None:
    sc8 = runner.load_scenario(runner.SCENARIOS_DIR / "08_pg_connection_pool_exhaustion.yaml")
    assert sc8["id"] == "pg_connection_pool_exhaustion"
    assert sc8["incident_id"] == "INC-2048"
    assert sc8["fault_category"] == "pg_connection_pool_exhaustion"
    assert sc8["tnr_contract"]["capability"] == "pgbouncer.pool_config_rollback"
    assert sc8["tnr_contract"]["tnr"]["supports_dry_run"] is True
    assert sc8["tnr_contract"]["tnr"]["pre_snapshot_tool"] == "pgbouncer.config_snapshot"
    assert sc8["tnr_contract"]["tnr"]["rollback_tool"] == "pgbouncer.config_restore"
    invariant_metrics = {c["metric"] for c in sc8["tnr_contract"]["tnr"]["invariant_checks"]}
    assert invariant_metrics == {"http_503_rate", "pool_utilization_ratio", "waiting_clients"}

    recover = runner.simulate_tnr(sc8, mode="recover")
    assert recover["status"] == "committed"
    assert recover["rollback_triggered"] is False
    assert recover["final_state"]["default_pool_size"] == 120
    assert recover["final_state"]["waiting_clients"] == 0
    assert recover["final_state"]["http_503_rate"] < 0.01

    regression = runner.simulate_tnr(sc8, mode="regression")
    assert regression["status"] == "rolled_back"
    assert regression["rollback_triggered"] is True
    assert regression["restored_snapshot_id"] == "snap_pgbouncer_rev5_1106z"
    assert regression["final_state"] == sc8["tnr_simulation"]["pre_snapshot"]["state"]

    out_file = tmp_path / "inc_2048_pg_connection_pool_exhaustion.json"
    runner.export_vcr_cassette(sc8, out_file)
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["cassette_id"] == "inc_2048_pg_connection_pool_exhaustion"
    assert payload["scenario_id"] == "pg_connection_pool_exhaustion"
    assert payload["incident_id"] == "INC-2048"
    assert payload["deterministic"] is True
    assert payload["zero_llm_key_required"] is True
    assert len(payload["cloudevents"]) == 5
    for ev in payload["cloudevents"]:
        runner.validate_cloudevent(ev)
    assert payload["tnr_execution"]["recover"]["status"] == "committed"
    assert payload["tnr_execution"]["regression"]["status"] == "rolled_back"
    assert payload["harness_card"]["paveCausalScore"] >= 0.8

    out_file_2 = tmp_path / "inc_2048_pg_connection_pool_exhaustion_second.json"
    runner.export_vcr_cassette(sc8, out_file_2)
    assert out_file.read_text(encoding="utf-8") == out_file_2.read_text(encoding="utf-8")
