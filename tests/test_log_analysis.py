# Tests for graphify.log_analysis: parsers, path-semantics, timestamp
# normalisation, format sniffing, and cross-file temporal correlation.
from __future__ import annotations

import json

import pytest

from graphify.log_analysis import (
    correlate_temporal,
    extract_log,
    infer_severity,
    is_log_file,
    normalize_severity,
    normalize_timestamp,
    parse_jsonl,
    parse_status_log,
    parse_syslog,
    sniff_log_format,
    tag_path_semantics,
)
from graphify.validate import validate_extraction


# --------------------------------------------------------------------------- #
# Path semantics
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("path,expected", [
    ("/proc/meminfo", "system_state"),
    ("/proc/12/status", "system_state"),
    ("/etc/edgeips/app.conf", "configuration"),
    ("/opt/cfg/limits", "configuration"),
    ("/var/log/syslog", "historical_log"),
    ("/sys/class/net/eth0/statistics/rx_bytes", "hardware_interface"),
    ("/dp_debugfs/dataplane/counters", "dataplane_debug"),
    ("/sys/kernel/debug/foo", "dataplane_debug"),
    ("relative/unknown.dat", "unknown"),
])
def test_tag_path_semantics(path, expected):
    assert tag_path_semantics(path) == expected


def test_path_semantics_windows_separators():
    assert tag_path_semantics(r"\proc\meminfo") == "system_state"


def test_path_semantics_name_fallback():
    # No telltale directory, but the basename is a known /proc node.
    assert tag_path_semantics("dump/meminfo") == "system_state"
    assert tag_path_semantics("dump/app.conf") == "configuration"


# --------------------------------------------------------------------------- #
# Timestamp normalisation
# --------------------------------------------------------------------------- #

def test_iso_utc_zulu():
    from datetime import datetime, timezone
    iso, ep = normalize_timestamp("2026-05-21T12:34:56.500Z")
    assert iso == "2026-05-21T12:34:56.500000Z"
    expected = datetime(2026, 5, 21, 12, 34, 56, 500000, tzinfo=timezone.utc).timestamp()
    assert ep == pytest.approx(expected, abs=0.001)


def test_iso_offset_converted_to_utc():
    iso, _ = normalize_timestamp("2026-05-21T20:34:56+08:00")
    assert iso == "2026-05-21T12:34:56Z"


def test_iso_space_and_comma_millis():
    iso, _ = normalize_timestamp("2026-05-21 12:34:56,123")
    assert iso == "2026-05-21T12:34:56.123000Z"


def test_bsd_syslog_year_injected():
    iso, _ = normalize_timestamp("May  1 00:00:01", default_year=2026)
    assert iso == "2026-05-01T00:00:01Z"


def test_epoch_seconds_and_millis():
    a = normalize_timestamp("1716290096")
    b = normalize_timestamp("1716290096000")
    assert a is not None and b is not None
    assert a[1] == pytest.approx(b[1], abs=0.001)


def test_unrecognised_timestamp_returns_none():
    assert normalize_timestamp("not a timestamp") is None


# --------------------------------------------------------------------------- #
# Severity
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("token,expected", [
    ("ERR", "error"), ("error", "error"), ("WARNING", "warning"),
    ("crit", "critical"), ("panic", "critical"), ("INFO", "info"),
    ("debug", "debug"), ("trace", "debug"), ("bogus", None),
])
def test_normalize_severity(token, expected):
    assert normalize_severity(token) == expected


def test_infer_severity_from_text():
    assert infer_severity("Out of memory: Killed process") == "error" or \
        infer_severity("kernel panic now") == "critical"
    assert infer_severity("everything is fine") == "info"


# --------------------------------------------------------------------------- #
# Format sniffing
# --------------------------------------------------------------------------- #

def test_sniff_jsonl(tmp_path):
    p = tmp_path / "x.log"
    p.write_text("\n".join(json.dumps({"level": "info", "msg": str(i)}) for i in range(5)))
    assert sniff_log_format(p) == "jsonl"


def test_sniff_syslog(tmp_path):
    p = tmp_path / "x.log"
    p.write_text("\n".join(f"May 21 12:00:0{i} host proc[{i}]: msg" for i in range(1, 6)))
    assert sniff_log_format(p) == "syslog"


def test_sniff_status_log(tmp_path):
    p = tmp_path / "status.log"
    p.write_text(json.dumps([{"type": "cpu", "usage": 5}]))
    assert sniff_log_format(p) == "status_log"


def test_sniff_csv(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("time,cpu,mem\n1,2,3\n4,5,6\n")
    assert sniff_log_format(p) == "csv"


# --------------------------------------------------------------------------- #
# Parsers — schema validity + structure
# --------------------------------------------------------------------------- #

def _assert_schema_ok(result):
    errors = [e for e in validate_extraction(result)
              if "does not match any node id" not in e]
    assert not errors, errors


def test_parse_syslog_structure(tmp_path):
    p = tmp_path / "sub" / "messages.log"
    p.parent.mkdir()
    p.write_text("\n".join([
        "May 21 12:00:01 host kernel: Out of memory: Killed process 123 (worker)",
        "<11>May 21 12:00:03 host sshd[456]: error: auth failure",
        "May 21 12:00:05 host cron[789]: INFO routine job",
    ]))
    r = parse_syslog(p, default_year=2026)
    _assert_schema_ok(r)
    by_type = {}
    for n in r["nodes"]:
        by_type.setdefault(n["entity_type"], []).append(n)
    assert len(by_type["log_file"]) == 1
    assert {n["label"] for n in by_type["process"]} == {"kernel", "sshd", "cron"}
    assert len(by_type["log_event"]) == 3
    # the sshd event has explicit priority <11> -> severity 3 -> error
    sshd_ev = [n for n in by_type["log_event"] if n.get("pid") == 456]
    assert sshd_ev and sshd_ev[0]["severity"] == "error"
    # every event from a timestamped line carries epoch + iso timestamp
    assert all("epoch" in n and "timestamp" in n for n in by_type["log_event"])
    # file node carries a timestamp_range
    assert "timestamp_range" in by_type["log_file"][0]


def test_parse_syslog_path_semantics(tmp_path):
    p = tmp_path / "var" / "log" / "messages"
    p.parent.mkdir(parents=True)
    p.write_text("May 21 12:00:01 host kernel: boot complete\n")
    r = parse_syslog(p, default_year=2026)
    assert r["nodes"][0]["path_semantics"] == "historical_log"


def test_parse_jsonl_service_entities(tmp_path):
    p = tmp_path / "app.log"
    p.write_text("\n".join([
        json.dumps({"ts": "2026-05-21T12:00:02Z", "level": "error",
                    "service": "api", "msg": "db timeout"}),
        json.dumps({"timestamp": "2026-05-21T12:00:03Z", "severity": "warn",
                    "service": "api", "msg": "retry"}),
    ]))
    r = parse_jsonl(p)
    _assert_schema_ok(r)
    services = [n for n in r["nodes"] if n["entity_type"] == "service"]
    # one shared "api" service node, not one per line
    assert len(services) == 1 and services[0]["label"] == "api"
    events = [n for n in r["nodes"] if n["entity_type"] == "log_event"]
    assert {e["severity"] for e in events} == {"error", "warning"}


def test_parse_status_log_telemetry_and_metrics(tmp_path):
    p = tmp_path / "status.log"
    p.write_text(json.dumps([
        {"type": "cpu", "timestamp": "2026-05-21T12:00:02Z", "usage": 91.0, "temp": 48},
        {"type": "mem", "timestamp": "2026-05-21T12:00:30Z", "used": 1024, "free": 512},
    ]))
    r = parse_status_log(p)
    _assert_schema_ok(r)
    tel = [n for n in r["nodes"] if n["entity_type"] == "telemetry"]
    metrics = {n["label"] for n in r["nodes"] if n["entity_type"] == "metric"}
    assert len(tel) == 2
    assert {"usage", "temp", "used", "free"} <= metrics
    # metric edges carry the numeric value
    val_edges = [e for e in r["edges"] if e["relation"] == "reports"]
    assert any(e.get("value") == 91.0 for e in val_edges)


def test_status_log_tolerates_header_line(tmp_path):
    p = tmp_path / "status.log"
    p.write_text("# device telemetry dump\n" + json.dumps([{"type": "cpu", "usage": 1}]))
    r = parse_status_log(p)
    assert any(n["entity_type"] == "telemetry" for n in r["nodes"])


def test_extract_log_dispatch_by_extension(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("time,cpu\n2026-05-21T12:00:00Z,5\n")
    r = extract_log(p)
    assert r["nodes"][0]["log_format"] == "csv"


def test_extract_log_unknown_still_yields_file_node(tmp_path):
    p = tmp_path / "weird.log"
    p.write_text("\x00\x01 binary-ish nonsense with no structure")
    r = extract_log(p)
    assert len(r["nodes"]) >= 1
    assert r["nodes"][0]["entity_type"] == "log_file"


# --------------------------------------------------------------------------- #
# Temporal correlation
# --------------------------------------------------------------------------- #

def test_correlate_temporal_cross_file_only():
    nodes = [
        {"id": "a_ev1", "entity_type": "log_event", "epoch": 100.0, "source_file": "a.log"},
        {"id": "a_ev2", "entity_type": "log_event", "epoch": 101.0, "source_file": "a.log"},
        {"id": "b_ev1", "entity_type": "log_event", "epoch": 102.0, "source_file": "b.log"},
        {"id": "c_tel", "entity_type": "telemetry", "epoch": 130.0, "source_file": "c.log"},
    ]
    edges = correlate_temporal(nodes, window_seconds=5.0)
    pairs = {(e["source"], e["target"]) for e in edges}
    # a_ev1<->b_ev1 and a_ev2<->b_ev1 correlate (cross-file, within 5s)
    assert ("a_ev1", "b_ev1") in pairs
    assert ("a_ev2", "b_ev1") in pairs
    # same-file a_ev1<->a_ev2 must NOT correlate
    assert ("a_ev1", "a_ev2") not in pairs
    # c_tel is 28s away from everything -> no edge
    assert all("c_tel" not in p for p in pairs)
    # all correlation edges are INFERRED and weighted
    assert all(e["confidence"] == "INFERRED" for e in edges)
    assert all(0.0 <= e["weight"] <= 1.0 for e in edges)


def test_correlate_temporal_weight_decreases_with_distance():
    nodes = [
        {"id": "a", "entity_type": "log_event", "epoch": 0.0, "source_file": "a.log"},
        {"id": "b", "entity_type": "log_event", "epoch": 1.0, "source_file": "b.log"},
        {"id": "c", "entity_type": "log_event", "epoch": 4.0, "source_file": "c.log"},
    ]
    edges = correlate_temporal(nodes, window_seconds=5.0)
    w = {(e["source"], e["target"]): e["weight"] for e in edges}
    assert w[("a", "b")] > w[("a", "c")]


def test_correlate_temporal_ignores_untimed_nodes():
    nodes = [
        {"id": "a", "entity_type": "log_event", "epoch": 0.0, "source_file": "a.log"},
        {"id": "x", "entity_type": "process", "source_file": "a.log"},  # no epoch
        {"id": "b", "entity_type": "log_event", "epoch": 1.0, "source_file": "b.log"},
    ]
    edges = correlate_temporal(nodes, window_seconds=5.0)
    assert {(e["source"], e["target"]) for e in edges} == {("a", "b")}


# --------------------------------------------------------------------------- #
# is_log_file routing
# --------------------------------------------------------------------------- #

def test_is_log_file_by_extension(tmp_path):
    for name in ("a.log", "b.conf", "c.cfg", "d.status", "e.csv"):
        assert is_log_file(tmp_path / name)


def test_is_log_file_extensionless_proc(tmp_path):
    # path-semantics signal: an extensionless file under a /proc-like path
    p = tmp_path / "proc" / "meminfo"
    p.parent.mkdir()
    p.write_text("MemTotal: 100 kB\n")
    assert is_log_file(p)


def test_is_log_file_rejects_plain_code(tmp_path):
    p = tmp_path / "main.py"
    p.write_text("print('hi')\n")
    assert not is_log_file(p)
