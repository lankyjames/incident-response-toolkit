# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-11-27

### Added

- `windows/Install-SysmonInvestigation.ps1`: Sysmon deployment for credential-access
  attribution. Mandatory Authenticode signature verification, optional SHA-256 check,
  offline pre-staged installer (`-InstallerPath`), watch rules for hosts, IPs and
  processes, audit policy by subcategory GUID, optional PowerShell logging, log sizes
  that are only ever increased, `-WhatIf` and a CSV action log. The install folder is
  created writable only by SYSTEM and Administrators, an existing folder that another
  account owns or can write to is refused, and the binary signature and configuration
  hash are re-checked immediately before Sysmon runs.
- `windows/sysmon/sysmon-investigation.xml`: observe-only investigation configuration
  with explicit rule groups.
- `windows/Export-EventLogTimeWindow.ps1`: time-window event log collector with per-log
  CSVs, focused event-ID views, keyword matching, a collection summary, capture metadata
  and a zip archive.
- `m365/Get-MailboxPersistenceReport.ps1`, `m365/Disable-SuspiciousInboxRule.ps1`,
  `m365/Invoke-AccountContainment.ps1`: compromise persistence review and containment;
  changes require `-Apply`.
- KQL query packs for M365 account compromise investigation and Azure Firewall network
  rule logs (legacy and resource-specific).
- `macos/macos-monitoring-audit.sh`: read-only macOS monitoring-software and privacy
  permission audit with `--dry-run`.
- Runbook for M365 account compromise and a guide to Sysmon-based LSASS alert attribution.
- Pester tests with stubbed cmdlets and synthetic fixtures, container tests for the
  macOS script, and CI for PSScriptAnalyzer, Pester and shellcheck.

### Design notes

- Sysmon "log everything" rules use an empty `exclude` filter; an empty `include`
  filter logs nothing. No filter is left as an empty `include`.
- LSASS ProcessAccess is recorded for every source process, so an unknown source is
  not filtered out.
- Native tools (Sysmon, auditpol, wevtutil, reg) are run through a wrapper that judges
  success by exit code, so a banner written to stderr does not fail the run (also over
  PowerShell remoting).
- The Sysmon installer requires `-Apply` to change anything, reuses an existing
  installation (`-c`) instead of reinstalling, and saves the previous Sysmon
  configuration and audit policy to time-stamped backups before changing them. The
  signer check matches the exact organization (`O=`) of the signing certificate.
- Keyword matching uses a function with `return` rather than `break` inside a pipeline
  script block, which could otherwise unwind the enclosing loop over logs.
- An empty result for a log (`NoMatchingEventsFound`) is reported as `NoEvents`, not
  as an error.
