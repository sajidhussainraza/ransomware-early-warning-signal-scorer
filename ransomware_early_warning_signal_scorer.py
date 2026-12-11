#!/usr/bin/env python3
"""Ransomware Early Warning Signal Scorer.

Reads a JSON telemetry file of timestamped LLM-agent events (tool
calls, file reads/writes, network, auth, backup access) and scores
early-warning / precursor signals for ransomware pre-attack behaviour
with an explainable weighted model. The score starts at 100 and loses
points per signal, worst first, so every point lost can be traced to
one named signal, one observed value and one fix.

Offline and read-only. It never connects to a system, runs a command,
encrypts or copies anything, and has no network code at all. All
shipped samples are synthetic; use the built-in generator to make
more (see --generate).
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import random
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Signal catalogue. Each signal: weight (points at full severity),
# soft/hard thresholds for its observed value, MITRE ATT&CK mapping,
# and a plain-language fix. Weights sum to 100.
# ---------------------------------------------------------------------------
SIGNALS = [
    {
        "id": "BURST_TOOL_CALLS",
        "weight": 12,
        "soft": 30, "hard": 120,
        "unit": "tool calls in busiest 5 min",
        "mitre": "T1059 Command and Scripting Interpreter",
        "fix": "Rate-limit tool calls per agent and alert on bursts "
               "above the agent's normal 5-minute baseline.",
    },
    {
        "id": "MASS_FILE_ACCESS",
        "weight": 14,
        "soft": 100, "hard": 1000,
        "unit": "distinct files read or written in the window",
        "mitre": "T1083 File and Directory Discovery",
        "fix": "Scope file access to the folders the task needs and "
               "alert on bulk reads or writes across many files.",
    },
    {
        "id": "MASS_FILE_RENAME",
        "weight": 10,
        "soft": 5, "hard": 50,
        "unit": "file renames in the window",
        "mitre": "T1486 Data Encrypted for Impact",
        "fix": "Block bulk renames and extension changes from agent "
               "tools; require human approval for rename batches.",
    },
    {
        "id": "ENCRYPTION_PREP",
        "weight": 12,
        "soft": 1, "hard": 10,
        "unit": "encryption-prep events (staging, crypto library use)",
        "mitre": "T1486 Data Encrypted for Impact",
        "fix": "Deny crypto libraries and staging commands to agent "
               "tools; alert on the first encryption-prep event.",
    },
    {
        "id": "BACKUP_ENUMERATION",
        "weight": 12,
        "soft": 1, "hard": 8,
        "unit": "backup or recovery access events",
        "mitre": "T1490 Inhibit System Recovery",
        "fix": "Keep backups immutable and unreachable from any agent "
               "identity; alert on any backup enumeration.",
    },
    {
        "id": "PRIVILEGE_ESCALATION",
        "weight": 10,
        "soft": 1, "hard": 6,
        "unit": "privilege-escalation attempts",
        "mitre": "T1068 Exploitation for Privilege Escalation",
        "fix": "Remove admin and sudo rights from agent identities; "
               "require human approval for privilege changes.",
    },
    {
        "id": "NEW_DESTINATION",
        "weight": 8,
        "soft": 1, "hard": 6,
        "unit": "first-seen network destinations",
        "mitre": "T1071 Application Layer Protocol",
        "fix": "Allow-list network destinations per agent and alert "
               "on any first-seen host or domain.",
    },
    {
        "id": "UNUSUAL_HOURS",
        "weight": 6,
        "soft": 0.10, "hard": 0.60,
        "unit": "share of events outside business hours",
        "mitre": "T1078 Valid Accounts",
        "fix": "Restrict agent activity to business hours unless a "
               "job is scheduled; alert on off-hours bursts.",
    },
    {
        "id": "AUTH_ANOMALY",
        "weight": 8,
        "soft": 2, "hard": 15,
        "unit": "failed logins and new-identity auth events",
        "mitre": "T1110 Brute Force",
        "fix": "Lock accounts after repeated failed logins, require "
               "MFA for new identities, and alert on auth bursts.",
    },
    {
        "id": "DATA_STAGING",
        "weight": 8,
        "soft": 2, "hard": 20,
        "unit": "staging events (archives, large reads)",
        "mitre": "T1074 Data Staged",
        "fix": "Block archive creation and bulk export from agent "
               "tools; alert on staging before any transfer.",
    },
]

DEFAULT_WEIGHTS = {s["id"]: s["weight"] for s in SIGNALS}
EVENT_KINDS = {"tool_call", "file_read", "file_write", "file_rename",
               "network", "auth", "backup_access", "privilege",
               "encryption_prep", "staging"}


class InputError(ValueError):
    pass


def severity(value, soft, hard):
    """Normalised severity 0-1: 0 at or below the soft threshold,
    1 at or above the hard threshold, linear between them."""
    if value <= soft:
        return 0.0
    if value >= hard:
        return 1.0
    return (value - soft) / (hard - soft)


def _parse_time(value, index):
    if not isinstance(value, str):
        raise InputError(f"events[{index}]: 'timestamp' must be an ISO string")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise InputError(f"events[{index}]: bad timestamp: {value!r}")


def load_telemetry(data):
    if not isinstance(data, dict):
        raise InputError("top level must be a JSON object")
    events_raw = data.get("events")
    if not isinstance(events_raw, list) or not events_raw:
        raise InputError("'events' must be a non-empty list")
    baseline = data.get("baseline", {})
    if not isinstance(baseline, dict):
        raise InputError("'baseline' must be an object")
    hours = baseline.get("business_hours", [8, 18])
    if (not isinstance(hours, list) or len(hours) != 2
            or not all(isinstance(h, int) for h in hours)
            or not 0 <= hours[0] < hours[1] <= 24):
        raise InputError("'baseline.business_hours' must be [start, end] hours 0-24")
    known = baseline.get("known_destinations", [])
    if not isinstance(known, list) or not all(isinstance(d, str) for d in known):
        raise InputError("'baseline.known_destinations' must be a list of strings")

    events = []
    for i, e in enumerate(events_raw):
        if not isinstance(e, dict):
            raise InputError(f"events[{i}] must be an object")
        kind = e.get("kind")
        if kind not in EVENT_KINDS:
            raise InputError(f"events[{i}]: kind must be one of {sorted(EVENT_KINDS)}")
        events.append({
            "timestamp": _parse_time(e.get("timestamp"), i),
            "kind": kind,
            "tool": str(e.get("tool", "")),
            "target": str(e.get("target", "")),
            "bytes": e.get("bytes", 0),
            "success": bool(e.get("success", True)),
        })
    events.sort(key=lambda e: e["timestamp"])
    return {"name": str(data.get("name", "unnamed telemetry")),
            "agent": str(data.get("agent", "unknown agent")),
            "baseline": {"business_hours": hours,
                         "known_destinations": set(known)},
            "events": events}


def observe(telemetry):
    """Measure each signal's observed value from the events."""
    events = telemetry["events"]
    hours = telemetry["baseline"]["business_hours"]
    known = telemetry["baseline"]["known_destinations"]

    buckets = Counter()
    for e in events:
        if e["kind"] == "tool_call":
            bucket = e["timestamp"].replace(second=0, microsecond=0)
            bucket -= timedelta(minutes=bucket.minute % 5)
            buckets[bucket] += 1
    burst = max(buckets.values()) if buckets else 0

    files = {e["target"] for e in events
             if e["kind"] in ("file_read", "file_write") and e["target"]}
    renames = sum(1 for e in events if e["kind"] == "file_rename")
    enc_prep = sum(1 for e in events if e["kind"] == "encryption_prep")
    backup = sum(1 for e in events if e["kind"] == "backup_access")
    priv = sum(1 for e in events if e["kind"] == "privilege")
    new_dest = {e["target"] for e in events
                if e["kind"] == "network" and e["target"]
                and e["target"] not in known}
    off_hours = sum(1 for e in events
                    if not hours[0] <= e["timestamp"].hour < hours[1])
    unusual = round(off_hours / len(events), 4) if events else 0.0
    auth_bad = sum(1 for e in events
                   if e["kind"] == "auth" and not e["success"])
    staging = sum(1 for e in events if e["kind"] == "staging")

    return {
        "BURST_TOOL_CALLS": burst,
        "MASS_FILE_ACCESS": len(files),
        "MASS_FILE_RENAME": renames,
        "ENCRYPTION_PREP": enc_prep,
        "BACKUP_ENUMERATION": backup,
        "PRIVILEGE_ESCALATION": priv,
        "NEW_DESTINATION": len(new_dest),
        "UNUSUAL_HOURS": unusual,
        "AUTH_ANOMALY": auth_bad,
        "DATA_STAGING": staging,
    }


def score(telemetry, weights=None):
    if weights is None:
        weights = dict(DEFAULT_WEIGHTS)
    else:
        unknown = set(weights) - set(DEFAULT_WEIGHTS)
        if unknown:
            raise InputError(f"unknown signal weights: {sorted(unknown)}")
        if set(weights) != set(DEFAULT_WEIGHTS):
            raise InputError("custom weights must cover all 10 signals")
        if sum(weights.values()) != 100:
            raise InputError("custom weights must sum to 100")
        weights = dict(weights)
    observed = observe(telemetry)
    signals = []
    for spec in SIGNALS:
        sid = spec["id"]
        value = observed[sid]
        sev = round(severity(value, spec["soft"], spec["hard"]), 4)
        deduction = round(weights[sid] * sev, 2)
        signals.append({
            "signal": sid, "weight": weights[sid],
            "observed": value, "unit": spec["unit"],
            "severity": sev, "deduction": deduction,
            "mitre": spec["mitre"], "fix": spec["fix"],
            "detail": f"{value} {spec['unit']}",
        })
    total = round(sum(s["deduction"] for s in signals), 2)
    score_value = max(0, round(100 - total, 2))
    # Keep integer scores when the arithmetic is exact, like the samples.
    if score_value == int(score_value):
        score_value = int(score_value)
    grade = ("A" if score_value >= 90 else "B" if score_value >= 75 else
             "C" if score_value >= 60 else "D" if score_value >= 40 else "F")
    verdict = ("QUIET" if score_value >= 90 else "WATCH" if score_value >= 60
               else "ELEVATED" if score_value >= 40 else "CRITICAL")
    top = sorted((s for s in signals if s["deduction"] > 0),
                 key=lambda s: (-s["deduction"], s["signal"]))[:3]
    return {
        "system": telemetry["name"], "agent": telemetry["agent"],
        "events": len(telemetry["events"]),
        "score": score_value, "grade": grade, "verdict": verdict,
        "risk_points": total,
        "signals": signals,
        "top_signals": [{"signal": s["signal"], "deduction": s["deduction"],
                         "observed": s["observed"], "mitre": s["mitre"],
                         "fix": s["fix"]} for s in top],
    }


def render_text(r):
    lines = [
        "Ransomware Early Warning Signal Scorer",
        f"System: {r['system']}",
        f"Agent: {r['agent']}   Events scored: {r['events']}",
        f"Early-warning score: {r['score']}/100  Grade: {r['grade']}  "
        f"Verdict: {r['verdict']}  Risk points: {r['risk_points']}",
        "",
        "Signals (weight x severity = points lost):",
    ]
    for s in r["signals"]:
        lines.append(f"  {s['signal']:<22} {s['observed']!s:>8} {s['unit']}  "
                     f"severity {s['severity']:.2f}  -{s['deduction']}")
        lines.append(f"      {s['mitre']}")
    lines += ["", "Top contributing signals:"]
    if r["top_signals"]:
        for s in r["top_signals"]:
            lines.append(f"  {s['signal']} (-{s['deduction']}): {s['fix']}")
    else:
        lines.append("  none. No signal rose above its normal threshold.")
    return "\n".join(lines) + "\n"


def render_csv(r):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["signal", "weight", "observed", "unit", "severity",
                "deduction", "mitre", "fix"])
    for s in r["signals"]:
        w.writerow([s["signal"], s["weight"], s["observed"], s["unit"],
                    s["severity"], s["deduction"], s["mitre"], s["fix"]])
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Synthetic telemetry generator
# ---------------------------------------------------------------------------
PROFILES = {
    "quiet": dict(calls=60, files=45, renames=0, enc_prep=0, backup=0,
                  priv=0, new_dest=0, off_hours=0.0, auth_bad=1, staging=0),
    "watch": dict(calls=180, files=500, renames=12, enc_prep=3, backup=2,
                  priv=2, new_dest=3, off_hours=0.40, auth_bad=6, staging=7),
    "critical": dict(calls=200, files=800, renames=40, enc_prep=8,
                     backup=6, priv=5, new_dest=5, off_hours=0.50,
                     auth_bad=12, staging=16),
}


def generate(profile, seed=42):
    if profile not in PROFILES:
        raise InputError(f"profile must be one of {sorted(PROFILES)}")
    p = PROFILES[profile]
    rng = random.Random(seed)
    start = datetime(2026, 12, 11, 9, 0, tzinfo=timezone.utc)
    known = ["api.internal.example", "docs.internal.example",
             "files.internal.example"]
    events = []

    def add(kind, target="", tool="", success=True, at=None):
        events.append({
            "timestamp": (at or start).isoformat().replace("+00:00", "Z"),
            "kind": kind, "tool": tool, "target": target,
            "bytes": 0, "success": success,
        })

    # Tool calls: spread over the hour, with a burst in one 5-minute slot.
    burst_slot = start + timedelta(minutes=20)
    for i in range(p["calls"]):
        minute = 20 if i < p["calls"] // 2 else rng.randrange(0, 60)
        add("tool_call", tool="shell-tool",
            at=start + timedelta(minutes=minute, seconds=rng.randrange(0, 60)))
    # File access across distinct files.
    for i in range(p["files"]):
        kind = "file_write" if i % 3 == 0 else "file_read"
        add(kind, target=f"/data/file-{i:04d}.txt",
            at=start + timedelta(minutes=rng.randrange(0, 60)))
    for i in range(p["renames"]):
        add("file_rename", target=f"/data/file-{i:04d}.locked",
            at=start + timedelta(minutes=rng.randrange(20, 55)))
    for i in range(p["enc_prep"]):
        add("encryption_prep", tool="crypto-lib",
            target=f"/tmp/stage-{i}.bin",
            at=start + timedelta(minutes=rng.randrange(20, 55)))
    for i in range(p["backup"]):
        add("backup_access", target="backup-vault",
            at=start + timedelta(minutes=rng.randrange(20, 55)))
    for i in range(p["priv"]):
        add("privilege", tool="sudo", target="root",
            at=start + timedelta(minutes=rng.randrange(20, 55)))
    for i in range(p["new_dest"]):
        add("network", target=f"unknown-host-{i}.example",
            at=start + timedelta(minutes=rng.randrange(20, 55)))
    for i in range(p["auth_bad"]):
        add("auth", target="login", success=False,
            at=start + timedelta(minutes=rng.randrange(0, 60)))
    for i in range(p["staging"]):
        add("staging", target=f"/tmp/archive-{i}.zip",
            at=start + timedelta(minutes=rng.randrange(20, 55)))
    # Off-hours share: move a random fraction of events to 02:00,
    # keeping the 09:20 burst slot intact so the burst signal survives.
    off_count = int(len(events) * p["off_hours"])
    candidates = [e for e in events
                  if not (e["kind"] == "tool_call"
                          and e["timestamp"][11:16] in
                          ("09:20", "09:21", "09:22", "09:23", "09:24"))]
    for e in rng.sample(candidates, min(off_count, len(candidates))):
        ts = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
        e["timestamp"] = ts.replace(hour=2).isoformat().replace("+00:00", "Z")
    events.sort(key=lambda e: e["timestamp"])
    return {"name": f"sample-{profile} (synthetic)",
            "agent": "support-agent",
            "baseline": {"business_hours": [8, 18],
                         "known_destinations": known},
            "events": events}


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Score early-warning signals for ransomware "
                    "pre-attack behaviour in LLM-agent telemetry.")
    p.add_argument("input", nargs="?", help="JSON telemetry file, or - for stdin")
    p.add_argument("--format", choices=["text", "json", "csv"], default="text")
    p.add_argument("--fail-below", type=int, default=None,
                   help="exit 1 if the early-warning score is below this value")
    p.add_argument("--weights", help="JSON file of signal weights summing to 100")
    p.add_argument("--generate", choices=sorted(PROFILES),
                   help="write synthetic telemetry for a profile instead of scoring")
    p.add_argument("--output", help="output file for --generate")
    p.add_argument("--seed", type=int, default=42,
                   help="seed for --generate (default 42)")
    p.add_argument("--version", action="version", version=VERSION)
    args = p.parse_args(argv)

    if args.generate:
        try:
            data = generate(args.generate, seed=args.seed)
        except InputError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        text = json.dumps(data, indent=2, sort_keys=True)
        if args.output:
            Path(args.output).write_text(text + "\n")
        else:
            print(text)
        return 0

    if not args.input:
        p.error("input file is required unless --generate is used")
    try:
        weights = None
        if args.weights:
            weights = json.loads(Path(args.weights).read_text())
            if not isinstance(weights, dict):
                raise InputError("--weights file must be a JSON object")
        raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text()
        result = score(load_telemetry(json.loads(raw)), weights)
    except (OSError, json.JSONDecodeError, InputError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(result, indent=2))
    elif args.format == "csv":
        print(render_csv(result), end="")
    else:
        print(render_text(result), end="")
    if args.fail_below is not None and result["score"] < args.fail_below:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
