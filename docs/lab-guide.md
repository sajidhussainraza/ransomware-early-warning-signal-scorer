# Lab guide: catch ransomware before it encrypts (45 minutes)

Audience: cybersecurity and AI security students. You need Python
3.10+ and this repository. Nothing here touches a real system; all
telemetry is synthetic.

## 1. First run (5 min)

Run the critical sample and read every signal. Which three signals
contribute the most points, and what do they have in common?

```bash
python3 ransomware_early_warning_signal_scorer.py examples/sample-critical.json
```

## 2. One signal is not an attack (10 min)

Run the quiet sample, then the watch sample. The watch sample fires
all ten signals at low severity. Predict the score before running,
then compare. Why can no single signal alone push a quiet system
below WATCH? Check the weights in `docs/scoring.md`.

```bash
python3 ransomware_early_warning_signal_scorer.py examples/sample-watch.json --format json
```

## 3. Generate your own telemetry (10 min)

Generate a fresh watch sample with a different seed and score it.
Then generate a critical sample and edit its JSON: delete all the
`backup_access` events and re-score. How many points did that one
change recover, and why is backup enumeration weighted so heavily?

```bash
python3 ransomware_early_warning_signal_scorer.py --generate watch --seed 7 --output my-watch.json
python3 ransomware_early_warning_signal_scorer.py my-watch.json
```

## 4. Tune the weights (10 min)

Write a `weights.json` that doubles BACKUP_ENUMERATION to 24 and
halves UNUSUAL_HOURS to 3, rebalancing the other weights so the
total is still 100. Score the watch sample with `--weights
weights.json`. Which sample changes grade, and does the new weighting
match your own judgement of what matters most?

## 5. Rebuild to grade A (5 min)

Starting from the critical sample, edit the telemetry (remove or
reduce events) until the score reaches 90 or above, keeping at least
100 events so the agent still looks like it did useful work. Write
down each change and the signal it cleared.

## Reflect (5 min)

Which control gave the most points per unit of effort? Where would a
real deployment hide events this scorer never sees, and how would
you discover them before trusting a score?

## Instructor notes

Expected scores: quiet 99.33/A, watch 65.56/C, critical 21.86/F.
The teaching point is that pre-attack detection is a combination
problem: no single precursor proves ransomware, but backup
enumeration plus encryption prep plus staging plus a burst, all in
one window, is the pattern to act on before impact.
