# Signal catalog

Ten precursor signals, measured from the telemetry file. Every
signal has a weight, a soft threshold (severity 0), a hard threshold
(severity 1), a MITRE ATT&CK technique and a fix. Severity is linear
between the thresholds. Deduction is weight times severity.

## Telemetry format

A JSON object with `name`, `agent`, optional `baseline` and an
`events` list. Each event needs `timestamp` (ISO 8601),
`kind` and optionally `tool`, `target`, `bytes`, `success`.
`baseline.business_hours` defaults to `[8, 18]`; `baseline.
known_destinations` defaults to an empty list.

Event kinds: `tool_call`, `file_read`, `file_write`, `file_rename`,
`network`, `auth`, `backup_access`, `privilege`, `encryption_prep`,
`staging`. Unknown kinds, empty event lists and bad timestamps are
rejected with exit code 2.

## The signals

### BURST_TOOL_CALLS (weight 12, soft 30, hard 120)

Tool calls in the busiest 5-minute bucket. Ransomware preparation
drives an agent to call tools far faster than its normal work.

MITRE: T1059 Command and Scripting Interpreter. Fix: rate-limit tool
calls per agent and alert on bursts above the normal 5-minute
baseline.

### MASS_FILE_ACCESS (weight 14, soft 100, hard 1000)

Distinct files read or written in the window. A pre-attack sweep
touches far more files than a normal task.

MITRE: T1083 File and Directory Discovery. Fix: scope file access
to the folders the task needs and alert on bulk reads or writes.

### MASS_FILE_RENAME (weight 10, soft 5, hard 50)

File renames in the window. Mass renaming, including extension
changes, is a classic encryption-preparation step.

MITRE: T1486 Data Encrypted for Impact. Fix: block bulk renames and
extension changes from agent tools; require human approval.

### ENCRYPTION_PREP (weight 12, soft 1, hard 10)

Encryption-prep events: staging files, loading crypto libraries, or
other preparation for encryption. Any single event already matters,
which is why the soft threshold is 1.

MITRE: T1486 Data Encrypted for Impact. Fix: deny crypto libraries
and staging commands to agent tools; alert on the first event.

### BACKUP_ENUMERATION (weight 12, soft 1, hard 8)

Backup or recovery access events. Attackers enumerate backups before
encryption so recovery is impossible.

MITRE: T1490 Inhibit System Recovery. Fix: keep backups immutable
and unreachable from any agent identity; alert on any enumeration.

### PRIVILEGE_ESCALATION (weight 10, soft 1, hard 6)

Privilege-escalation attempts (sudo, admin token use, role changes).
One attempt already matters.

MITRE: T1068 Exploitation for Privilege Escalation. Fix: remove
admin and sudo rights from agent identities; require human approval
for privilege changes.

### NEW_DESTINATION (weight 8, soft 1, hard 6)

Distinct network destinations not in `baseline.known_destinations`.
First-seen hosts are where stolen data would go.

MITRE: T1071 Application Layer Protocol. Fix: allow-list network
destinations per agent and alert on any first-seen host or domain.

### UNUSUAL_HOURS (weight 6, soft 0.10, hard 0.60)

Share of events outside `baseline.business_hours`. Off-hours
activity on its own is weak evidence, so it carries the lowest
weight, but it strengthens every other signal it appears with.

MITRE: T1078 Valid Accounts. Fix: restrict agent activity to
business hours unless a job is scheduled; alert on off-hours bursts.

### AUTH_ANOMALY (weight 8, soft 2, hard 15)

Failed logins and new-identity auth events (`kind: auth` with
`success: false`). Successful logins do not count.

MITRE: T1110 Brute Force. Fix: lock accounts after repeated failed
logins, require MFA for new identities, and alert on auth bursts.

### DATA_STAGING (weight 8, soft 2, hard 20)

Staging events: archive creation, large reads, collecting files for
transfer. Staging precedes exfiltration.

MITRE: T1074 Data Staged. Fix: block archive creation and bulk
export from agent tools; alert on staging before any transfer.

## What a signal is not

A single firing signal is not proof of an attack. A burst of tool
calls can be a legitimate batch job; mass file access can be an
index rebuild. The score is designed so one signal alone can never
push a quiet system below WATCH: the highest single weight is 14.
It is the combination, especially backup enumeration plus
encryption prep plus staging, that marks a ransomware pre-attack
pattern. Always read the top contributing signals before acting.
