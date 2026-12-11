import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ransomware_early_warning_signal_scorer import (  # noqa: E402
    DEFAULT_WEIGHTS, InputError, PROFILES, generate, load_telemetry,
    render_csv, render_text, score, severity)


def telemetry(events, name="t", baseline=None):
    data = {"name": name, "agent": "support-agent", "events": events}
    if baseline is not None:
        data["baseline"] = baseline
    return load_telemetry(data)


def event(kind, target="", minute=30, hour=10, success=True):
    return {"timestamp": f"2026-12-11T{hour:02d}:{minute:02d}:00Z",
            "kind": kind, "tool": "shell-tool", "target": target,
            "bytes": 0, "success": success}


def many(kind, n, target_prefix="/data/file", start_minute=30):
    return [event(kind, target=f"{target_prefix}-{i:04d}.txt",
                  minute=start_minute + (i % 20))
            for i in range(n)]


class SampleTests(unittest.TestCase):
    def load_sample(self, name):
        data = json.loads((ROOT / f"examples/sample-{name}.json").read_text())
        return score(load_telemetry(data))

    def test_quiet_sample_scores_99_33(self):
        r = self.load_sample("quiet")
        self.assertEqual((r["score"], r["grade"], r["verdict"]),
                         (99.33, "A", "QUIET"))

    def test_watch_sample_scores_65_56(self):
        r = self.load_sample("watch")
        self.assertEqual((r["score"], r["grade"], r["verdict"]),
                         (65.56, "C", "WATCH"))
        self.assertEqual(r["top_signals"][0]["signal"], "BURST_TOOL_CALLS")

    def test_critical_sample_scores_21_86(self):
        r = self.load_sample("critical")
        self.assertEqual((r["score"], r["grade"], r["verdict"]),
                         (21.86, "F", "CRITICAL"))
        self.assertEqual(len(r["top_signals"]), 3)

    def test_samples_are_clearly_distinct(self):
        scores = [self.load_sample(n)["score"]
                  for n in ("quiet", "watch", "critical")]
        self.assertGreater(scores[0] - scores[1], 20)
        self.assertGreater(scores[1] - scores[2], 20)

    def test_recorded_outputs_match_fresh_runs(self):
        for name in ("quiet", "watch", "critical"):
            data = json.loads((ROOT / f"examples/sample-{name}.json").read_text())
            r = score(load_telemetry(data))
            self.assertEqual(render_text(r),
                             (ROOT / f"examples/sample-{name}-output.txt").read_text())
            self.assertEqual(render_csv(r),
                             (ROOT / f"examples/sample-{name}-output.csv").read_text())
            self.assertEqual(r, json.loads(
                (ROOT / f"examples/sample-{name}-output.json").read_text()))


class ScoringTests(unittest.TestCase):
    def test_severity_is_zero_below_soft_and_one_above_hard(self):
        self.assertEqual(severity(30, 30, 120), 0.0)
        self.assertEqual(severity(120, 30, 120), 1.0)
        self.assertAlmostEqual(severity(75, 30, 120), 0.5)

    def test_weights_sum_to_100(self):
        self.assertEqual(sum(DEFAULT_WEIGHTS.values()), 100)
        self.assertEqual(len(DEFAULT_WEIGHTS), 10)

    def test_empty_window_signals_score_100(self):
        r = score(telemetry([event("tool_call", minute=10)]))
        self.assertEqual((r["score"], r["grade"], r["verdict"]), (100, "A", "QUIET"))
        self.assertEqual(r["top_signals"], [])

    def test_burst_uses_busiest_5_minute_bucket(self):
        events = [event("tool_call", minute=10) for _ in range(40)]
        events += [event("tool_call", minute=40) for _ in range(5)]
        r = score(telemetry(events))
        burst = next(s for s in r["signals"] if s["signal"] == "BURST_TOOL_CALLS")
        self.assertEqual(burst["observed"], 40)

    def test_mass_file_access_counts_distinct_files(self):
        events = many("file_read", 150, start_minute=10)
        events += many("file_read", 150, start_minute=10)  # same files again
        r = score(telemetry(events))
        mass = next(s for s in r["signals"] if s["signal"] == "MASS_FILE_ACCESS")
        self.assertEqual(mass["observed"], 150)

    def test_backup_and_encryption_prep_are_separate_signals(self):
        events = [event("backup_access") for _ in range(4)]
        events += [event("encryption_prep") for _ in range(5)]
        r = score(telemetry(events))
        by_id = {s["signal"]: s for s in r["signals"]}
        self.assertGreater(by_id["BACKUP_ENUMERATION"]["deduction"], 0)
        self.assertGreater(by_id["ENCRYPTION_PREP"]["deduction"], 0)

    def test_known_destinations_do_not_count_as_new(self):
        baseline = {"known_destinations": ["api.internal.example"]}
        events = [event("network", target="api.internal.example")
                  for _ in range(5)]
        r = score(telemetry(events, baseline=baseline))
        new = next(s for s in r["signals"] if s["signal"] == "NEW_DESTINATION")
        self.assertEqual(new["observed"], 0)

    def test_unusual_hours_uses_baseline_window(self):
        events = [event("tool_call", hour=10) for _ in range(8)]
        events += [event("tool_call", hour=2) for _ in range(2)]
        r = score(telemetry(events))
        hours = next(s for s in r["signals"] if s["signal"] == "UNUSUAL_HOURS")
        self.assertEqual(hours["observed"], 0.2)

    def test_failed_auth_counts_but_successful_does_not(self):
        events = [event("auth", success=False) for _ in range(5)]
        events += [event("auth", success=True) for _ in range(50)]
        r = score(telemetry(events))
        auth = next(s for s in r["signals"] if s["signal"] == "AUTH_ANOMALY")
        self.assertEqual(auth["observed"], 5)

    def test_custom_weights_must_sum_to_100(self):
        weights = dict(DEFAULT_WEIGHTS)
        weights["BURST_TOOL_CALLS"] = 13
        with self.assertRaises(InputError):
            score(telemetry([event("tool_call")]), weights)

    def test_score_never_below_zero(self):
        data = json.loads((ROOT / "examples/sample-critical.json").read_text())
        self.assertGreaterEqual(score(load_telemetry(data))["score"], 0)


class GeneratorTests(unittest.TestCase):
    def test_generate_profiles_are_deterministic(self):
        self.assertEqual(generate("watch", seed=42),
                         generate("watch", seed=42))

    def test_generated_profiles_score_in_expected_bands(self):
        for profile, band in (("quiet", "A"), ("watch", "C"),
                              ("critical", "F")):
            r = score(load_telemetry(generate(profile, seed=42)))
            self.assertEqual(r["grade"], band, profile)

    def test_generate_rejects_unknown_profile(self):
        with self.assertRaises(InputError):
            generate("nope")


class ValidationTests(unittest.TestCase):
    def test_unknown_kind_rejected(self):
        with self.assertRaises(InputError):
            telemetry([event("ransomware")])

    def test_empty_events_rejected(self):
        with self.assertRaises(InputError):
            telemetry([])

    def test_bad_timestamp_rejected(self):
        bad = event("tool_call")
        bad["timestamp"] = "not-a-date"
        with self.assertRaises(InputError):
            telemetry([bad])

    def test_bad_business_hours_rejected(self):
        with self.assertRaises(InputError):
            telemetry([event("tool_call")],
                      baseline={"business_hours": [18, 8]})


class CliTests(unittest.TestCase):
    def run_cli(self, *args, **kwargs):
        return subprocess.run(
            [sys.executable,
             str(ROOT / "ransomware_early_warning_signal_scorer.py"),
             *args], capture_output=True, text=True, **kwargs)

    def test_fail_below_gate(self):
        ok = self.run_cli(str(ROOT / "examples/sample-quiet.json"),
                          "--fail-below", "60")
        bad = self.run_cli(str(ROOT / "examples/sample-critical.json"),
                           "--fail-below", "60")
        self.assertEqual((ok.returncode, bad.returncode), (0, 1))

    def test_invalid_json_exits_2(self):
        proc = self.run_cli("-", input="{nope")
        self.assertEqual(proc.returncode, 2)

    def test_generate_writes_valid_telemetry(self):
        proc = self.run_cli("--generate", "watch")
        self.assertEqual(proc.returncode, 0)
        r = score(load_telemetry(json.loads(proc.stdout)))
        self.assertEqual(r["grade"], "C")


if __name__ == "__main__":
    unittest.main()
