# Changelog

## [1.0.0] - 2026-12-11

### Added
- Ransomware Early Warning Signal Scorer: dependency-free Python CLI
  that scores ten explainable precursor signals in LLM-agent
  telemetry for ransomware pre-attack behaviour.
- Early-warning score, grade A-F, verdict (QUIET / WATCH / ELEVATED /
  CRITICAL), per-signal severity and deduction, top three contributing
  signals with plain-language fixes, and MITRE ATT&CK mapping.
- Text, JSON and CSV output, `--fail-below` CI gate, `--weights`
  override for transparent custom weighting.
- Built-in synthetic telemetry generator (`--generate quiet|watch|
  critical`, seeded and deterministic).
- Three synthetic samples (quiet 99.33/A, watch 65.56/C, critical
  21.86/F) with recorded outputs, a 45-minute classroom lab guide,
  and tests.
