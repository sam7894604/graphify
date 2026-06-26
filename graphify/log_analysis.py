# Log-aware analysis: deterministic parsers, path-semantics tagging, and
# temporal correlation for .log / .conf / .status / telemetry files.
#
# graphify's normal extractors are AST-based (tree-sitter). Logs have no AST,
# so this module ships hand-written line/record parsers instead. Every node it
# emits follows the standard graphify extraction schema
# ({id, label, file_type, source_file, source_location}) plus a few log-specific
# attributes that build_from_json preserves verbatim:
#
#   entity_type      : log_file | process | log_event | severity | telemetry
#                      | metric | service | path_domain
#   timestamp        : ISO-8601 UTC string for a single-instant node
#   timestamp_range  : "<iso_start>..<iso_end>" for a file/aggregate node
#   epoch            : float unix seconds (used by temporal correlation)
#   severity         : critical|error|warning|notice|info|debug
#   path_semantics   : system_state | configuration | historical_log |
#                      hardware_interface | dataplane_debug | unknown
#   line_range       : "L<start>-L<end>"
#
# The module is intentionally free of graphify-internal imports so it can be
# unit-tested in isolation and reused by other tools.
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------- #
# Node-id helpers (kept local so this module has no graphify deps)
# --------------------------------------------------------------------------- #

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(*parts: str) -> str:
    """Collapse parts into a stable lowercase id token."""
    joined = "_".join(str(p) for p in parts if p is not None and str(p) != "")
    return _SLUG_RE.sub("_", joined.lower()).strip("_")


def _file_node_id(path: str | Path) -> str:
    p = Path(path)
    return _slug(p.parent.name, p.stem) or _slug(p.name)


# --------------------------------------------------------------------------- #
# Linux path-semantics tagger
# --------------------------------------------------------------------------- #
#
# A file's location on a Linux box tells you what *kind* of truth it holds: a
# value under /proc is an instantaneous snapshot, the same-named value under
# /etc is intended configuration, and under /var/log it is history. Encoding
# that as node metadata lets queries distinguish "what was configured" from
# "what was actually happening".

# Ordered longest-prefix-first so /var/log beats /var and /dp_debugfs beats /.
_PATH_SEMANTICS_RULES: list[tuple[str, str]] = [
    ("/dp_debugfs/", "dataplane_debug"),
    ("/sys/kernel/debug/", "dataplane_debug"),
    ("/proc/", "system_state"),
    ("/sys/", "hardware_interface"),
    ("/var/log/", "historical_log"),
    ("/etc/", "configuration"),
    ("/cfg/", "configuration"),
    ("/config/", "configuration"),
]

# Fallback by basename / suffix when the path has no telltale directory
# (common when an archive flattens /proc/meminfo to "meminfo").
_PATH_SEMANTICS_NAME_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\.(conf|cfg|ini|toml|config)$", re.I), "configuration"),
    (re.compile(r"\.(log|status)$", re.I), "historical_log"),
    (re.compile(r"^(meminfo|cpuinfo|loadavg|stat|uptime|mounts)$", re.I), "system_state"),
]


def tag_path_semantics(path: str | Path) -> str:
    """Classify *path* into a Linux path-semantics domain.

    Uses forward-slash normalisation so Windows-style paths from archives
    (``\\proc\\meminfo``) are handled identically.
    """
    norm = "/" + str(path).replace("\\", "/").lstrip("/")
    low = norm.lower()
    for prefix, domain in _PATH_SEMANTICS_RULES:
        if prefix in low:
            return domain
    name = Path(norm).name
    for pat, domain in _PATH_SEMANTICS_NAME_RULES:
        if pat.search(name):
            return domain
    return "unknown"


# --------------------------------------------------------------------------- #
# Timestamp normalisation -> UTC
# --------------------------------------------------------------------------- #

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

# BSD/syslog: "May 21 12:34:56" or "May  1 12:34:56" (no year)
_BSD_TS = re.compile(
    r"^(?P<mon>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
)
# ISO-ish: 2026-05-21T12:34:56(.fff)(Z|+08:00)  or with space, or comma millis
_ISO_TS = re.compile(
    r"^(?P<y>\d{4})-(?P<mon>\d{2})-(?P<day>\d{2})[T ]"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
    r"(?P<frac>[.,]\d+)?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?"
)
# bare epoch (seconds or millis)
_EPOCH_TS = re.compile(r"^(?P<epoch>\d{10}(?:\.\d+)?|\d{13})\b")


def normalize_timestamp(
    raw: str, *, default_year: int | None = None
) -> tuple[str, float] | None:
    """Parse a timestamp at the start of *raw* and normalise it to UTC.

    Returns ``(iso_utc, epoch_seconds)`` or ``None`` when no timestamp is
    recognised. Naive timestamps (no offset) are assumed to already be UTC,
    which is the only stable choice without external tz context; callers that
    know the device tz can shift afterwards.

    ``default_year`` supplies the year for BSD syslog stamps, which omit it.
    Defaults to 1900 sentinel-free behaviour: when not given, the current UTC
    year is used (matched by tests via the explicit argument).
    """
    raw = raw.strip()

    m = _ISO_TS.match(raw)
    if m:
        frac = m.group("frac")
        micro = 0
        if frac:
            digits = frac[1:][:6].ljust(6, "0")
            micro = int(digits)
        tz = m.group("tz")
        dt = datetime(
            int(m["y"]), int(m["mon"]), int(m["day"]),
            int(m["h"]), int(m["m"]), int(m["s"]), micro,
        )
        if tz and tz != "Z":
            sign = 1 if tz[0] == "+" else -1
            tzc = tz[1:].replace(":", "")
            offset_min = sign * (int(tzc[:2]) * 60 + int(tzc[2:]))
            from datetime import timedelta
            dt = dt.replace(tzinfo=timezone(timedelta(minutes=offset_min)))
        else:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        return dt.isoformat().replace("+00:00", "Z"), dt.timestamp()

    m = _EPOCH_TS.match(raw)
    if m:
        val = float(m["epoch"])
        if len(m["epoch"].split(".")[0]) == 13:  # millis
            val /= 1000.0
        dt = datetime.fromtimestamp(val, tz=timezone.utc)
        return dt.isoformat().replace("+00:00", "Z"), val

    m = _BSD_TS.match(raw)
    if m:
        mon = _MONTHS.get(m["mon"].lower())
        if mon:
            year = default_year or datetime.now(timezone.utc).year
            dt = datetime(
                year, mon, int(m["day"]),
                int(m["h"]), int(m["m"]), int(m["s"]),
                tzinfo=timezone.utc,
            )
            return dt.isoformat().replace("+00:00", "Z"), dt.timestamp()

    return None


# --------------------------------------------------------------------------- #
# Severity normalisation
# --------------------------------------------------------------------------- #

_SEVERITY_CANON = {
    "emerg": "critical", "emergency": "critical", "panic": "critical",
    "alert": "critical", "crit": "critical", "critical": "critical",
    "fatal": "critical",
    "err": "error", "error": "error", "fail": "error", "failed": "error",
    "warn": "warning", "warning": "warning",
    "notice": "notice",
    "info": "info", "information": "info", "informational": "info",
    "debug": "debug", "trace": "debug", "verbose": "debug",
}

# RFC5424 numeric severity (0-7) -> canonical
_SYSLOG_NUM_SEVERITY = {
    0: "critical", 1: "critical", 2: "critical", 3: "error",
    4: "warning", 5: "notice", 6: "info", 7: "debug",
}

_SEVERITY_KEYWORD_RE = re.compile(
    r"\b(emerg(?:ency)?|panic|alert|crit(?:ical)?|fatal|err(?:or)?|fail(?:ed)?|"
    r"warn(?:ing)?|notice|info(?:rmation(?:al)?)?|debug|trace)\b",
    re.I,
)


def normalize_severity(token: str | None) -> str | None:
    if token is None:
        return None
    return _SEVERITY_CANON.get(str(token).strip().lower())


def infer_severity(text: str) -> str:
    """Best-effort severity from a free-text log line. Defaults to ``info``."""
    m = _SEVERITY_KEYWORD_RE.search(text)
    if m:
        return _SEVERITY_CANON.get(m.group(1).lower(), "info")
    return "info"


# --------------------------------------------------------------------------- #
# Format sniffing
# --------------------------------------------------------------------------- #

# <30>May 21 ...  OR  May 21 12:34:56 host proc[1]: msg  OR  2026-05-21T..
_SYSLOG_LINE = re.compile(
    r"^(<\d{1,3}>)?\s*"
    r"([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
)


def _read_head(path: Path, max_bytes: int = 64 * 1024) -> str:
    try:
        with path.open("rb") as f:
            return f.read(max_bytes).decode("utf-8", errors="replace")
    except OSError:
        return ""


def sniff_log_format(path: Path, head: str | None = None) -> str | None:
    """Return ``jsonl`` | ``status_log`` | ``syslog`` | ``csv`` | ``None``.

    Content-based fallback for files whose extension does not pin the format
    (e.g. a ``.log`` that is actually JSON-per-line, or an extensionless
    ``/proc`` dump).
    """
    if head is None:
        head = _read_head(path)
    if not head.strip():
        return None

    stripped = head.lstrip()
    # status.log telemetry: a JSON array of records (EdgeIPS Pro), possibly
    # preceded by a timestamp/header line.
    first_nonspace = stripped[0]
    if first_nonspace == "[":
        return "status_log"

    lines = [ln for ln in head.splitlines() if ln.strip()][:20]
    if not lines:
        return None

    # JSON-per-line: most non-empty lines parse as standalone JSON objects.
    json_hits = 0
    for ln in lines:
        s = ln.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                json.loads(s)
                json_hits += 1
            except ValueError:
                pass
    if json_hits >= max(2, len(lines) // 2):
        return "jsonl"

    # syslog: timestamp + severity-ish prefix on most lines.
    syslog_hits = sum(1 for ln in lines if _SYSLOG_LINE.match(ln))
    if syslog_hits >= max(2, len(lines) // 2):
        return "syslog"

    # CSV: a header row of comma-separated identifiers + consistent column count.
    if "," in lines[0]:
        header_cols = lines[0].count(",")
        if header_cols >= 1 and all(
            abs(ln.count(",") - header_cols) <= 1 for ln in lines[1:6]
        ):
            return "csv"

    return None


# --------------------------------------------------------------------------- #
# Parsers — each returns {"nodes": [...], "edges": [...]}
# --------------------------------------------------------------------------- #

# Hard caps keep a single multi-GB log from exploding the graph. Beyond the
# cap we still record the file node with its timestamp_range so the file stays
# discoverable; we just stop minting per-line event nodes.
_MAX_EVENT_NODES = 2000
_MAX_LINE_SCAN = 200_000


def _base_file_node(path: Path, fmt: str) -> dict:
    return {
        "id": _file_node_id(path),
        "label": path.name,
        "file_type": "log",
        "source_file": str(path),
        "source_location": "L1",
        "entity_type": "log_file",
        "log_format": fmt,
        "path_semantics": tag_path_semantics(path),
    }


def _mk_node(**kw) -> dict:
    kw.setdefault("file_type", "log")
    return kw


def _mk_edge(src, tgt, relation, source_file, *, confidence="EXTRACTED", **extra) -> dict:
    e = {
        "source": src, "target": tgt, "relation": relation,
        "confidence": confidence, "source_file": source_file, "weight": 1.0,
    }
    e.update(extra)
    return e


_SYSLOG_FULL = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?\s*"
    r"(?P<ts>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?:(?P<host>\S+)\s+)?"
    r"(?P<proc>[A-Za-z0-9_./\-]+?)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)


def parse_syslog(path: Path, *, default_year: int | None = None) -> dict:
    """Parse an RFC3164 / BusyBox-style syslog into file/process/event nodes.

    Entity model:
      log_file --emits--> process(program) --logged--> log_event
      log_event --has_severity--> severity
    Only the first ``_MAX_EVENT_NODES`` lines mint event nodes; processes and
    the file node always reflect the full scan.
    """
    file_node = _base_file_node(path, "syslog")
    fid = file_node["id"]
    str_path = str(path)
    nodes: list[dict] = [file_node]
    edges: list[dict] = []

    seen_proc: dict[str, str] = {}
    seen_sev: set[str] = set()
    epochs: list[float] = []
    event_count = 0

    try:
        fh = path.open("r", encoding="utf-8", errors="replace")
    except OSError as e:
        file_node["error"] = str(e)
        return {"nodes": nodes, "edges": edges}

    with fh:
        for lineno, line in enumerate(fh, 1):
            if lineno > _MAX_LINE_SCAN:
                break
            line = line.rstrip("\n")
            if not line.strip():
                continue
            m = _SYSLOG_FULL.match(line)
            if not m:
                continue

            ts_norm = normalize_timestamp(m["ts"], default_year=default_year)
            if ts_norm:
                epochs.append(ts_norm[1])

            # severity: prefer RFC5424 numeric priority, else keyword scan
            sev = None
            if m["pri"] is not None:
                sev = _SYSLOG_NUM_SEVERITY.get(int(m["pri"]) % 8)
            if sev is None:
                sev = infer_severity(m["msg"] or "")

            proc = m["proc"] or "unknown"
            pid = m["pid"]
            proc_id = seen_proc.get(proc)
            if proc_id is None:
                proc_id = _slug(fid, "proc", proc)
                seen_proc[proc] = proc_id
                nodes.append(_mk_node(
                    id=proc_id, label=proc, entity_type="process",
                    source_file=str_path, source_location=f"L{lineno}",
                    path_semantics=file_node["path_semantics"],
                ))
                edges.append(_mk_edge(fid, proc_id, "contains", str_path))

            if event_count < _MAX_EVENT_NODES:
                event_count += 1
                ev_id = _slug(fid, "ev", str(lineno))
                ev_node = _mk_node(
                    id=ev_id,
                    label=(m["msg"] or "")[:80] or f"line {lineno}",
                    entity_type="log_event",
                    source_file=str_path, source_location=f"L{lineno}",
                    severity=sev,
                    path_semantics=file_node["path_semantics"],
                )
                if pid:
                    ev_node["pid"] = int(pid)
                if ts_norm:
                    ev_node["timestamp"] = ts_norm[0]
                    ev_node["epoch"] = ts_norm[1]
                nodes.append(ev_node)
                edges.append(_mk_edge(proc_id, ev_id, "logged", str_path,
                                      confidence="EXTRACTED"))

                if sev and sev not in ("info", "debug"):
                    sev_id = _slug(fid, "sev", sev)
                    if sev not in seen_sev:
                        seen_sev.add(sev)
                        nodes.append(_mk_node(
                            id=sev_id, label=f"severity:{sev}",
                            entity_type="severity", severity=sev,
                            source_file=str_path, source_location="L1",
                        ))
                    edges.append(_mk_edge(ev_id, sev_id, "has_severity", str_path,
                                          confidence="EXTRACTED"))

    _stamp_range(file_node, epochs)
    return {"nodes": nodes, "edges": edges}


def parse_jsonl(path: Path) -> dict:
    """Parse a JSON-object-per-line log.

    Each line becomes a log_event node. Common timestamp keys
    (ts/time/timestamp/@timestamp) and level keys (level/severity/lvl) are
    promoted to node attributes; ``service``/``logger``/``component`` string
    values become shared entity nodes so events from the same service cluster.
    """
    file_node = _base_file_node(path, "jsonl")
    fid = file_node["id"]
    str_path = str(path)
    nodes: list[dict] = [file_node]
    edges: list[dict] = []
    seen_entity: dict[str, str] = {}
    epochs: list[float] = []
    event_count = 0

    _TS_KEYS = ("timestamp", "ts", "time", "@timestamp", "datetime", "eventTime")
    _LVL_KEYS = ("level", "severity", "lvl", "loglevel", "log_level")
    _ENTITY_KEYS = ("service", "logger", "component", "module", "unit", "source")

    try:
        fh = path.open("r", encoding="utf-8", errors="replace")
    except OSError as e:
        file_node["error"] = str(e)
        return {"nodes": nodes, "edges": edges}

    with fh:
        for lineno, line in enumerate(fh, 1):
            if lineno > _MAX_LINE_SCAN or event_count >= _MAX_EVENT_NODES:
                break
            s = line.strip()
            if not (s.startswith("{") and s.endswith("}")):
                continue
            try:
                rec = json.loads(s)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue

            ts_norm = None
            for k in _TS_KEYS:
                if k in rec and rec[k] is not None:
                    ts_norm = normalize_timestamp(str(rec[k]))
                    if ts_norm:
                        epochs.append(ts_norm[1])
                        break

            sev = None
            for k in _LVL_KEYS:
                if k in rec:
                    sev = normalize_severity(rec[k])
                    break
            if sev is None:
                sev = infer_severity(json.dumps(rec))

            event_count += 1
            ev_id = _slug(fid, "ev", str(lineno))
            label = str(rec.get("msg") or rec.get("message") or rec.get("event")
                        or f"line {lineno}")[:80]
            ev = _mk_node(
                id=ev_id, label=label, entity_type="log_event",
                source_file=str_path, source_location=f"L{lineno}",
                severity=sev, path_semantics=file_node["path_semantics"],
            )
            if ts_norm:
                ev["timestamp"] = ts_norm[0]
                ev["epoch"] = ts_norm[1]
            nodes.append(ev)
            edges.append(_mk_edge(fid, ev_id, "contains", str_path))

            for k in _ENTITY_KEYS:
                val = rec.get(k)
                if isinstance(val, str) and val:
                    ent_id = seen_entity.get(f"{k}:{val}")
                    if ent_id is None:
                        ent_id = _slug(fid, k, val)
                        seen_entity[f"{k}:{val}"] = ent_id
                        nodes.append(_mk_node(
                            id=ent_id, label=val, entity_type="service",
                            source_file=str_path, source_location=f"L{lineno}",
                            service_key=k,
                        ))
                    edges.append(_mk_edge(ent_id, ev_id, "logged", str_path,
                                          confidence="EXTRACTED"))

    _stamp_range(file_node, epochs)
    return {"nodes": nodes, "edges": edges}


def parse_status_log(path: Path) -> dict:
    """Parse an EdgeIPS Pro ``status.log``: a JSON array of telemetry records.

    graphify's role here is structural triage (the RDQA Rust parser does the
    precise field-level extraction). Each record becomes a telemetry node; its
    timestamp and top-level numeric metric keys are surfaced as metric nodes so
    the graph can reason about which subsystems a snapshot touched.
    """
    file_node = _base_file_node(path, "status_log")
    fid = file_node["id"]
    str_path = str(path)
    nodes: list[dict] = [file_node]
    edges: list[dict] = []
    epochs: list[float] = []
    seen_metric: dict[str, str] = {}

    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        file_node["error"] = str(e)
        return {"nodes": nodes, "edges": edges}

    records = _extract_json_arrays(raw)
    _TS_KEYS = ("timestamp", "ts", "time", "datetime", "uptime", "bootTime")

    for idx, rec in enumerate(records[:_MAX_EVENT_NODES]):
        if not isinstance(rec, dict):
            continue
        ts_norm = None
        for k in _TS_KEYS:
            if k in rec and rec[k] is not None:
                ts_norm = normalize_timestamp(str(rec[k]))
                if ts_norm:
                    epochs.append(ts_norm[1])
                    break

        rec_type = str(rec.get("type") or rec.get("category")
                       or rec.get("name") or f"record_{idx}")
        rid = _slug(fid, "rec", str(idx))
        rnode = _mk_node(
            id=rid, label=rec_type[:80], entity_type="telemetry",
            source_file=str_path, source_location=f"record[{idx}]",
            path_semantics=file_node["path_semantics"],
        )
        if ts_norm:
            rnode["timestamp"] = ts_norm[0]
            rnode["epoch"] = ts_norm[1]
        nodes.append(rnode)
        edges.append(_mk_edge(fid, rid, "contains", str_path))

        for k, v in rec.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                mid = seen_metric.get(k)
                if mid is None:
                    mid = _slug(fid, "metric", k)
                    seen_metric[k] = mid
                    nodes.append(_mk_node(
                        id=mid, label=k, entity_type="metric",
                        source_file=str_path, source_location="L1",
                    ))
                edges.append(_mk_edge(rid, mid, "reports", str_path,
                                      confidence="EXTRACTED", value=float(v)))

    _stamp_range(file_node, epochs)
    return {"nodes": nodes, "edges": edges}


def parse_csv(path: Path) -> dict:
    """Parse a CSV: header columns -> column nodes, optional timestamp range."""
    import csv as _csv

    file_node = _base_file_node(path, "csv")
    fid = file_node["id"]
    str_path = str(path)
    nodes: list[dict] = [file_node]
    edges: list[dict] = []
    epochs: list[float] = []

    try:
        fh = path.open("r", encoding="utf-8", errors="replace", newline="")
    except OSError as e:
        file_node["error"] = str(e)
        return {"nodes": nodes, "edges": edges}

    with fh:
        reader = _csv.reader(fh)
        try:
            header = next(reader)
        except StopIteration:
            return {"nodes": nodes, "edges": edges}
        ts_col = None
        for i, col in enumerate(header):
            col_id = _slug(fid, "col", col or f"c{i}")
            nodes.append(_mk_node(
                id=col_id, label=col or f"column {i}", entity_type="metric",
                source_file=str_path, source_location="L1",
            ))
            edges.append(_mk_edge(fid, col_id, "contains", str_path))
            if ts_col is None and re.search(r"time|date|ts", col or "", re.I):
                ts_col = i
        for n, row in enumerate(reader, 2):
            if n > _MAX_LINE_SCAN:
                break
            if ts_col is not None and ts_col < len(row):
                tn = normalize_timestamp(row[ts_col])
                if tn:
                    epochs.append(tn[1])

    _stamp_range(file_node, epochs)
    return {"nodes": nodes, "edges": edges}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _stamp_range(file_node: dict, epochs: list[float]) -> None:
    if not epochs:
        return
    lo, hi = min(epochs), max(epochs)
    a = datetime.fromtimestamp(lo, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    b = datetime.fromtimestamp(hi, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    file_node["timestamp_range"] = f"{a}..{b}"
    file_node["epoch_min"] = lo
    file_node["epoch_max"] = hi
    file_node["event_count"] = len(epochs)


def _extract_json_arrays(raw: str) -> list:
    """Pull telemetry records out of a status.log body.

    Tolerates: a single top-level JSON array; multiple concatenated arrays;
    or a leading non-JSON header line before the array. Falls back to an empty
    list on irrecoverable input rather than raising.
    """
    records: list = []
    # Fast path: the whole body is valid JSON.
    s = raw.strip()
    try:
        val = json.loads(s)
        if isinstance(val, list):
            return val
        if isinstance(val, dict):
            return [val]
    except ValueError:
        pass
    # Slow path: scan for balanced [...] arrays with a decoder.
    decoder = json.JSONDecoder()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch in "[{":
            try:
                val, end = decoder.raw_decode(raw, i)
                if isinstance(val, list):
                    records.extend(val)
                elif isinstance(val, dict):
                    records.append(val)
                i = end
                continue
            except ValueError:
                pass
        i += 1
    return records


_PARSERS = {
    "syslog": parse_syslog,
    "jsonl": parse_jsonl,
    "status_log": parse_status_log,
    "csv": parse_csv,
}

# Suffixes that always route to the log extractor. Kept here (not in detect.py)
# so log_analysis stays the single source of truth and extract.py can import it
# without a detect <-> extract import cycle.
LOG_EXTENSIONS_DEFAULT = frozenset({".log", ".conf", ".cfg", ".status", ".csv"})


def is_log_file(path: Path) -> bool:
    """True if *path* should be handled by the log extractor.

    Extension match first (cheap); otherwise an extensionless file that sits on
    a known Linux path domain or sniffs as a log format.
    """
    path = Path(path)
    if path.suffix.lower() in LOG_EXTENSIONS_DEFAULT:
        return True
    if path.name.lower() == "status.log":
        return True
    if path.suffix == "":
        if tag_path_semantics(path) != "unknown":
            return True
        return sniff_log_format(path) is not None
    return False


def extract_log(path: Path) -> dict:
    """Top-level log extractor used by graphify's dispatch.

    Sniffs the format (extension hints first, then content) and routes to the
    matching parser. Returns a graphify extraction dict; on an unrecognised
    format returns just the file node so the file still appears in the graph
    with its path-semantics tag.
    """
    path = Path(path)
    name = path.name.lower()
    head = _read_head(path)

    fmt = None
    if name.endswith(".status") or name == "status.log":
        # .status / status.log are EdgeIPS telemetry unless the body says otherwise
        fmt = "status_log" if head.lstrip()[:1] in ("[", "{") else sniff_log_format(path, head)
    elif name.endswith(".csv"):
        fmt = "csv"
    if fmt is None:
        fmt = sniff_log_format(path, head)
    if fmt is None and name.endswith((".log", ".conf", ".cfg")):
        # extension says log but content is unrecognised -> treat as syslog-ish
        fmt = "syslog"

    parser = _PARSERS.get(fmt)
    if parser is None:
        return {"nodes": [_base_file_node(path, fmt or "unknown")], "edges": []}
    return parser(path)


# --------------------------------------------------------------------------- #
# Temporal correlation (cross-file, ±window seconds)
# --------------------------------------------------------------------------- #

_DEFAULT_WINDOW_SECONDS = 5.0
_MAX_CORRELATIONS = 5000
_MAX_PER_NODE = 8


def correlate_temporal(
    nodes: list[dict],
    *,
    window_seconds: float = _DEFAULT_WINDOW_SECONDS,
    max_edges: int = _MAX_CORRELATIONS,
) -> list[dict]:
    """Build ``temporal_correlation`` edges between events in different files
    that occur within ``window_seconds`` of each other.

    This is graphify's brand-new time dimension: same-instant activity across
    independent logs (a syslog OOM-kill and a sensor over-temp 2s apart) is
    surfaced as a first-class edge so community detection and path queries can
    follow causality across files. Correlations are:

      * cross-file only (intra-file ordering is already the line sequence),
      * capped per node (``_MAX_PER_NODE``) and globally (``max_edges``) so a
        dense burst can't produce a quadratic edge blow-up,
      * weighted by closeness: ``weight = 1 - (dt / window)``.
    """
    timed = [
        n for n in nodes
        if isinstance(n, dict)
        and isinstance(n.get("epoch"), (int, float))
        and n.get("entity_type") in ("log_event", "telemetry")
    ]
    timed.sort(key=lambda n: n["epoch"])

    edges: list[dict] = []
    per_node: dict[str, int] = {}
    n = len(timed)
    for i in range(n):
        if len(edges) >= max_edges:
            break
        a = timed[i]
        a_epoch = a["epoch"]
        a_file = a.get("source_file")
        a_id = a["id"]
        for j in range(i + 1, n):
            b = timed[j]
            dt = b["epoch"] - a_epoch
            if dt > window_seconds:
                break
            if b.get("source_file") == a_file:
                continue
            if per_node.get(a_id, 0) >= _MAX_PER_NODE:
                break
            b_id = b["id"]
            if per_node.get(b_id, 0) >= _MAX_PER_NODE:
                continue
            weight = round(1.0 - (dt / window_seconds), 3) if window_seconds else 1.0
            edges.append({
                "source": a_id, "target": b_id,
                "relation": "temporal_correlation",
                "confidence": "INFERRED",
                "source_file": a_file or "",
                "weight": max(weight, 0.0),
                "delta_seconds": round(dt, 3),
            })
            per_node[a_id] = per_node.get(a_id, 0) + 1
            per_node[b_id] = per_node.get(b_id, 0) + 1
            if len(edges) >= max_edges:
                break
    return edges
