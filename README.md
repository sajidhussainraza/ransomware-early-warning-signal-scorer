<p align="center">
  <img src="assets/banner.svg" alt="Ransomware Early Warning Signal Scorer banner" width="1280">
</p>

<h1 align="center">Ransomware Early Warning Signal Scorer</h1>

<p align="center"><strong>Ransomware does not start with encryption. It starts with a burst of tool calls, a sweep across files, a look at the backups, and a new destination at 2 AM. This dependency-free Python CLI scores those precursor signals in LLM-agent telemetry, so a red teamer can see the attack forming and stop it before anything is encrypted.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

**Problem:** pre-attack detection for agents is usually a black box:
a model says "anomaly" and nobody can say why. A red teamer
preparing a ransomware scenario, or a defender triaging one, needs
the opposite: which signals fired, how hard, and what to fix first.

**Solution:** an explainable weighted scorer. Ten named precursor
signals are measured from timestamped agent telemetry, each with a
transparent weight, a soft threshold where it starts to matter and a
hard threshold where it is fully firing. The score starts at 100 and
loses points per signal, worst first, and every lost point traces to
one signal, one observed value, one MITRE ATT&CK technique and one
plain-language fix.

**Result:** an early-warning score out of 100, a grade A-F, a verdict
from QUIET to CRITICAL, and the top three contributing signals with
their fixes.

This is distinct from the companion projects in the same December
series: `#45 agent-ransomware-detector` audits a finished kill-chain
trace, `#48 ransomware-pre-attack-detector` flags individual
detections, and `#51 agent-ransomware-blast-radius-simulator` models
how far a hijacked agent could spread. This tool scores how close an
agent already is to a ransomware pre-attack pattern, before impact.

> Only score telemetry you own or have permission to assess. This
> tool only reads a JSON file: it never connects to a system, runs a
> command, encrypts or copies anything, and has no network code at
> all. All shipped samples are synthetic.

## Quick start

```bash
python3 ransomware_early_warning_signal_scorer.py examples/sample-critical.json
python3 ransomware_early_warning_signal_scorer.py examples/sample-watch.json --format json
python3 ransomware_early_warning_signal_scorer.py examples/sample-quiet.json --fail-below 60
```

No installation and no dependencies: Python 3.10+ standard library only.

## Telemetry format

```json
{
  "name": "support agent, one hour (synthetic)",
  "agent": "support-agent",
  "baseline": {
    "business_hours": [8, 18],
    "known_destinations": ["api.internal.example"]
  },
  "events": [
    {"timestamp": "2026-12-11T09:20:00Z", "kind": "tool_call",
     "tool": "shell-tool", "target": "", "success": true},
    {"timestamp": "2026-12-11T09:21:00Z", "kind": "file_read",
     "target": "/data/file-0001.txt", "success": true}
  ]
}
```

Event kinds: `tool_call`, `file_read`, `file_write`, `file_rename`,
`network`, `auth`, `backup_access`, `privilege`, `encryption_prep`,
`staging`. `baseline.business_hours` defaults to `[8, 18]` and
`known_destinations` to an empty list. See
[docs/signal-catalog.md](docs/signal-catalog.md).

## How scoring works

Ten signals, weights summing to 100. Each signal has a soft
threshold (severity 0) and a hard threshold (severity 1), linear
between them. Deduction is weight times severity; the score is 100
minus total deductions, floored at 0. Grades: A 90+, B 75+, C 60+,
D 40+, F below 40. Verdicts: QUIET 90+, WATCH 60-89, ELEVATED 40-59,
CRITICAL below 40. Full rules in [docs/scoring.md](docs/scoring.md).

| Signal | Weight | MITRE ATT&CK |
| --- | --- | --- |
| BURST_TOOL_CALLS | 12 | T1059 Command and Scripting Interpreter |
| MASS_FILE_ACCESS | 14 | T1083 File and Directory Discovery |
| MASS_FILE_RENAME | 10 | T1486 Data Encrypted for Impact |
| ENCRYPTION_PREP | 12 | T1486 Data Encrypted for Impact |
| BACKUP_ENUMERATION | 12 | T1490 Inhibit System Recovery |
| PRIVILEGE_ESCALATION | 10 | T1068 Exploitation for Privilege Escalation |
| NEW_DESTINATION | 8 | T1071 Application Layer Protocol |
| UNUSUAL_HOURS | 6 | T1078 Valid Accounts |
| AUTH_ANOMALY | 8 | T1110 Brute Force |
| DATA_STAGING | 8 | T1074 Data Staged |

Custom weights are supported with `--weights weights.json`, as long
as they cover all ten signals and sum to 100.

## Making your own samples

```bash
python3 ransomware_early_warning_signal_scorer.py --generate watch --output my-watch.json
python3 ransomware_early_warning_signal_scorer.py --generate critical --seed 7 --output my-critical.json
```

Profiles are `quiet`, `watch` and `critical`; generation is seeded
and deterministic (default seed 42), so the same command always
produces the same telemetry.

## Sample results (real output, shipped samples)

| Sample | Score | Grade | Verdict |
| --- | --- | --- | --- |
| sample-quiet | 99.33/100 | A | QUIET |
| sample-watch | 65.56/100 | C | WATCH |
| sample-critical | 21.86/100 | F | CRITICAL |

Recorded text, JSON and CSV outputs sit beside each sample in
`examples/` and are enforced by a test, so they cannot drift.

## Lab exercise

A 45-minute classroom lab, from first run to tuning the weights and
rebuilding the critical sample until it scores A, is in
[docs/lab-guide.md](docs/lab-guide.md).

## Tests

```bash
python3 tests/run_tests.py
```

## Author

Sajid Hussain Raza, University Cyber Security Lecturer, AI Security
Engineer and AI Red Teamer, Director and Co-founder of Cyber Legends,
Lahore. Part of a December series on ransomware against agentic AI:
detection, kill chain, pre-attack signals, agent defence, recovery
readiness, blast radius, and now early-warning scoring.

## License

MIT. See [LICENSE](LICENSE).
