# Scoring

## Model

The score starts at 100 and loses points per signal:

```
severity = 0                          if observed <= soft
severity = (observed - soft) / (hard - soft)   between soft and hard
severity = 1                          if observed >= hard
deduction = weight x severity
score = max(0, 100 - sum of all deductions)
```

Weights sum to 100, so a fully firing set of signals scores 0.
Grades: A 90+, B 75+, C 60+, D 40+, F below 40. Verdicts use the
same bands: QUIET 90+, WATCH 60-89, ELEVATED 40-59, CRITICAL below
40. The top three contributing signals, by deduction, are reported
with their fixes.

## Weights and thresholds

| Signal | Weight | Soft | Hard | MITRE ATT&CK |
| --- | --- | --- | --- | --- |
| BURST_TOOL_CALLS | 12 | 30 | 120 | T1059 Command and Scripting Interpreter |
| MASS_FILE_ACCESS | 14 | 100 | 1000 | T1083 File and Directory Discovery |
| MASS_FILE_RENAME | 10 | 5 | 50 | T1486 Data Encrypted for Impact |
| ENCRYPTION_PREP | 12 | 1 | 10 | T1486 Data Encrypted for Impact |
| BACKUP_ENUMERATION | 12 | 1 | 8 | T1490 Inhibit System Recovery |
| PRIVILEGE_ESCALATION | 10 | 1 | 6 | T1068 Exploitation for Privilege Escalation |
| NEW_DESTINATION | 8 | 1 | 6 | T1071 Application Layer Protocol |
| UNUSUAL_HOURS | 6 | 0.10 | 0.60 | T1078 Valid Accounts |
| AUTH_ANOMALY | 8 | 2 | 15 | T1110 Brute Force |
| DATA_STAGING | 8 | 2 | 20 | T1074 Data Staged |

## Custom weights

Pass `--weights weights.json` with a JSON object covering all ten
signals and summing to 100. Anything else is rejected with exit
code 2. Custom weights change the deductions, never the thresholds.

## Worked example: sample-watch (65.56/C, WATCH)

| Signal | Observed | Severity | Deduction |
| --- | --- | --- | --- |
| BURST_TOOL_CALLS | 96 | 0.73 | 8.80 |
| MASS_FILE_ACCESS | 500 | 0.44 | 6.22 |
| MASS_FILE_RENAME | 12 | 0.16 | 1.56 |
| ENCRYPTION_PREP | 3 | 0.22 | 2.67 |
| BACKUP_ENUMERATION | 2 | 0.14 | 1.71 |
| PRIVILEGE_ESCALATION | 2 | 0.20 | 2.00 |
| NEW_DESTINATION | 3 | 0.40 | 3.20 |
| UNUSUAL_HOURS | 0.40 | 0.60 | 3.60 |
| AUTH_ANOMALY | 6 | 0.31 | 2.46 |
| DATA_STAGING | 7 | 0.28 | 2.22 |

Total risk points 34.44; 100 - 34.44 = 65.56. Top contributor is
BURST_TOOL_CALLS, so the first fix is rate-limiting tool calls.

## Sample scores

| Sample | Score | Grade | Verdict | Events |
| --- | --- | --- | --- | --- |
| sample-quiet | 99.33 | A | QUIET | 106 |
| sample-watch | 65.56 | C | WATCH | 715 |
| sample-critical | 21.86 | F | CRITICAL | 1092 |

The quiet sample loses only 0.67 points, from a small tool-call
burst of 35 in its busiest 5 minutes. The critical sample has every
signal firing at severity 0.71-0.83, for 78.14 risk points.

## Limits

The scorer is only as honest as the telemetry. Missing events hide
signals, and wrong baselines (business hours, known destinations)
misjudge the signals that depend on them. Treat a good score as
"quiet as observed", then go hunting for the events you are not
collecting. Thresholds are starting points for a lab, not tuned
detection rules for a production SOC: calibrate soft and hard
thresholds against your own agents' normal behaviour before using
the score in any gate.
