# incident-response-toolkit

Defensive incident response tools for Windows servers, Microsoft 365 and macOS
endpoints: Sysmon-based attribution of credential-access alerts, time-window event log
collection, M365 account compromise queries and containment, Azure Firewall log
queries, and a read-only responder inventory of surveillance-capable software on macOS.

## Overview

| Area | What it gives you |
|---|---|
| `windows/` | A verified Sysmon deployment that records which process opens LSASS, plus an evidence collector that exports event logs around an alert time to CSV and zip |
| `m365/` | Read-only mailbox persistence report, and containment scripts (session revocation, mobile mail block, sign-in block, password reset, inbox-rule disable) that change nothing without `-Apply` |
| `kql/` | Query packs for M365 account compromise (sign-in session tracing, email vector, endpoint, mailbox changes) and Azure Firewall network rule logs |
| `macos/` | A read-only responder inventory of monitoring, remote-access and management software and privacy permission grants on a Mac under investigation (for example suspected stalkerware or unauthorized remote access) |
| `docs/` | An M365 account compromise runbook and a guide to attributing LSASS and lateral-movement alerts |

## Problem

During triage, the evidence you need is often missing or about to disappear. EDR
alerts say that something read LSASS, but not which process did it. Event logs roll
over before anyone exports them. Compromised-mailbox response steps end up scattered
across portals and ad-hoc commands. These tools make those steps repeatable, safe by
default, and free of environment-specific values.

## Audience

SOC analysts, MSP responders and infrastructure engineers handling defensive
investigations. Everything here observes, collects or contains. Nothing performs
credential access, evasion or offensive actions.

## Contents

| Path | Purpose | Testing status |
|---|---|---|
| [`windows/Install-SysmonInvestigation.ps1`](windows/Install-SysmonInvestigation.ps1) | Install Sysmon or update its configuration with an LSASS/credential-access attribution profile. Authenticode signature check always (exact Microsoft organization), optional SHA-256 check, offline pre-staged installer, audit policy and log settings. Changes need `-Apply`; the previous Sysmon configuration and audit policy are backed up first | **Tested**: 65 Pester tests (download, hash and signature verification, config generation, configuration and audit-policy backups with before/after values, install/update flow, preview and WhatIf; all mocked) |
| [`windows/sysmon/sysmon-investigation.xml`](windows/sysmon/sysmon-investigation.xml) | The Sysmon configuration template (observe only) | **Statically validated**: structure tests (well-formed XML, LSASS rule unfiltered by source, log-all rules use empty `exclude`, no empty `include` filters); not schema-checked by a Sysmon binary |
| [`windows/Export-EventLogTimeWindow.ps1`](windows/Export-EventLogTimeWindow.ps1) | Export logs within ± N minutes of an alert to per-log CSVs, focused event-ID views, keyword matches, a summary and a zip archive | **Tested**: 28 Pester tests (time-window filtering, keyword matching across logs, CSV/zip structure, error handling, WhatIf) |
| [`m365/Get-MailboxPersistenceReport.ps1`](m365/Get-MailboxPersistenceReport.ps1) | Read-only report of inbox rules (including hidden) and mailbox forwarding, with findings | **Tested**: Pester with stubbed Exchange cmdlets |
| [`m365/Disable-SuspiciousInboxRule.ps1`](m365/Disable-SuspiciousInboxRule.ps1) | Disable named inbox rules and clear forwarding. Preview unless `-Apply` | **Tested**: Pester with stubbed Exchange cmdlets |
| [`m365/Invoke-AccountContainment.ps1`](m365/Invoke-AccountContainment.ps1) | Revoke sessions, block mobile mail, block sign-in (cloud or AD), reset the on-premises password twice. Preview unless `-Apply` | **Tested**: Pester with stubbed Graph, Exchange and AD cmdlets (31 tests across the three M365 scripts) |
| [`kql/m365-account-compromise/`](kql/m365-account-compromise/) | 9 queries: session trace, IP summary, request lineage, URL clicks, received URLs, browser activity, mailbox persistence changes | **Statically validated**: reviewed against published schemas; untested against live tenants |
| [`kql/azure-firewall/`](kql/azure-firewall/) | 3 queries: legacy `AzureDiagnostics` parser with range, direction and deny filters, structured-table equivalent, denied-flow summary | **Statically validated**: reviewed; parser regexes checked against synthetic messages; untested against live workspaces |
| [`macos/macos-monitoring-audit.sh`](macos/macos-monitoring-audit.sh) | Read-only responder inventory of launch items, profiles, extensions, TCC grants, remote access and processes, with a review summary to compare against approved software | **Tested** (partially): 40 container tests of argument parsing, dry-run, the platform guard and the report and matching functions. The macOS inventory commands themselves are shellcheck-clean but were not run on macOS |
| [`docs/m365-account-compromise-runbook.md`](docs/m365-account-compromise-runbook.md) | Contain, remove persistence, investigate, recover, close | n/a |
| [`docs/sysmon-lsass-attribution.md`](docs/sysmon-lsass-attribution.md) | Using the Windows tools together to attribute an alert | n/a |

## Requirements

- **Windows scripts:** Windows PowerShell 5.1 or PowerShell 7, an elevated session.
  Current Sysmon releases support Windows Server 2019 / Windows 11 and later. For older
  systems, supply an older signed Sysmon build with `-InstallerPath`.
- **M365 scripts:** ExchangeOnlineManagement, plus Microsoft.Graph.Users and
  Microsoft.Graph.Users.Actions for session and sign-in actions, and the ActiveDirectory
  module for on-premises actions. Each script checks for the cmdlets that the selected
  action needs.
- **KQL:** Defender XDR advanced hunting and/or a Log Analytics workspace, with the
  tables listed in [`kql/README.md`](kql/README.md).
- **macOS script:** macOS with the stock Bash 3.2 or later. Full Disk Access for your
  terminal app is optional; it is needed to read the TCC databases.

## Installation

Clone or download the repository and review the scripts. No module installation is
needed. If your execution policy requires signed scripts, sign the scripts with your
own code-signing certificate, or unblock them after review
(`Unblock-File .\windows\*.ps1`).

## Configuration

There are no configuration files. Everything is a parameter. Environment-specific
values (hosts, IPs, accounts, mailboxes, time windows) are passed at run time, or set in
the `let` statements at the top of each KQL query. All examples use fictional values
(`contoso.com`, `corp.example.com`, documentation IP ranges).

## Usage

```powershell
# Sysmon: preview (default), then apply with watch rules for the host named in an alert
.\windows\Install-SysmonInvestigation.ps1 -AcceptEula
.\windows\Install-SysmonInvestigation.ps1 -AcceptEula -WatchHost srv-app01.corp.example.com `
    -WatchIPAddress 192.0.2.10 -LogPath C:\IR\sysmon-actions.csv -Apply

# Offline server with a pre-staged, hash-checked package
.\windows\Install-SysmonInvestigation.ps1 -AcceptEula -InstallerPath D:\Staging\Sysmon.zip -ExpectedSha256 <64-hex> -Apply

# Collect logs ±30 minutes around an alert shown in UTC
.\windows\Export-EventLogTimeWindow.ps1 -AlertTime '2026-01-31 19:05:00' -AlertTimeIsUtc -Keyword 'srv-app01','192.0.2.10'

# M365: persistence report, then containment preview and apply
.\m365\Get-MailboxPersistenceReport.ps1 -Mailbox alex.example@contoso.com -OutputPath .\persistence.csv
.\m365\Invoke-AccountContainment.ps1 -UserPrincipalName alex.example@contoso.com -RevokeSessions -BlockMobileMail
.\m365\Invoke-AccountContainment.ps1 -UserPrincipalName alex.example@contoso.com -RevokeSessions -BlockMobileMail -Apply -LogPath .\containment.csv
.\m365\Disable-SuspiciousInboxRule.ps1 -Mailbox alex.example@contoso.com -RuleIdentity '.' -ClearMailboxForwarding -Apply
```

```bash
# macOS: see the plan, then run (writes only to a new, owner-only folder)
bash macos/macos-monitoring-audit.sh --dry-run
# Run as the logged-in user: per-user TCC grants and launch agents belong to that account
bash macos/macos-monitoring-audit.sh --output-dir /path/to/case-folder
```

Every script has comment-based help or `--help`:
`Get-Help .\windows\Export-EventLogTimeWindow.ps1 -Full`.

## Examples

[`examples/`](examples/) contains synthetic sample output: a mailbox persistence report
and an event-capture collection summary. The values are fictional and show the column
layout only.

## Safety

| Script | Changes | Safeguards |
|---|---|---|
| `Install-SysmonInvestigation.ps1` | Installs a driver-backed service; changes audit policy, a registry policy value, PowerShell logging (optional) and event log sizes | Preview unless `-Apply`; `-WhatIf`/`-Confirm`; requires elevation and `-AcceptEula` for new installs; signature check always, repeated immediately before Sysmon runs; optional hash check; install folder created writable only by SYSTEM and Administrators, and an existing folder that anyone else owns or can write to is refused; generated configuration hash re-checked before it is applied; time-stamped backups of the previous Sysmon configuration (dump + restorable `.reg`) and audit policy (`auditpol /backup`) before changes; never shrinks logs; CSV action log with before/after values. Restore steps: [docs/sysmon-lsass-attribution.md](docs/sysmon-lsass-attribution.md#4-clean-up) |
| `Export-EventLogTimeWindow.ps1` | Writes files to the output folder only | `-WhatIf`; output contains sensitive data, so store it as evidence |
| `Get-MailboxPersistenceReport.ps1` | None (read-only) | None needed |
| `Disable-SuspiciousInboxRule.ps1` | Disables rules; clears forwarding | Preview unless `-Apply`; `ConfirmImpact = High`; disables rather than deletes; before/after log |
| `Invoke-AccountContainment.ps1` | Revokes sessions; changes CAS settings; disables accounts; resets passwords | Preview unless `-Apply`; `ConfirmImpact = High`; passwords only as SecureString or prompt, never logged; before/after log |
| `macos-monitoring-audit.sh` | None (read-only); writes reports to a new folder with mode 700 | `--dry-run`; refuses to run outside macOS |

Permissions: local administrator on Windows hosts; Exchange and Entra roles that can
manage mailboxes and users for the M365 scripts; read access to the relevant tables for
KQL.

## Limitations

- Nothing here has been run against production systems or live tenants. The automated
  tests use mocks and synthetic data. Validate in a lab first.
- The Sysmon configuration is intentionally broad for the duration of an investigation
  and can be noisy on busy servers. It is not a production baseline.
- The event log collector holds one log's events in memory at a time. On very busy
  domain controllers, use `-MaxEventsPerLog` or a shorter window.
- Name-based indicators in the macOS audit are leads, not proof. A missing match
  does not prove that no monitoring is present.
- KQL column availability depends on licensing and connectors. The legacy Azure
  Firewall parser handles IPv4 only.

## Testing status

| Suite | Result |
|---|---|
| Pester (`tests/*.Tests.ps1`, container without network, stubbed cmdlets, synthetic EVTX-like CSV fixture) | 134 passed, 0 failed |
| PSScriptAnalyzer (repository settings, all rules, all severities) | 0 findings |
| macOS script container test (`tests/macos/run.sh`, Ubuntu without network) | 40 passed, 0 failed |
| shellcheck `-x` / shfmt `-i 2 -ci` | clean |
| KQL | Statically validated by review; not executed |
| Install folder ACL creation and check (Windows security APIs) | Decision logic unit-tested; the Windows API calls were not run on Windows |

Run locally:

```powershell
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
Invoke-Pester -Path ./tests -Output Detailed
```

```bash
shellcheck -x macos/*.sh tests/macos/run.sh
bash tests/macos/run.sh
```

## AI-assisted development

These tools were developed with AI assistance. Initial implementations were generated
iteratively with an AI assistant from the maintainer's requirements, then consolidated,
refactored, sanitized and tested by the maintainer. Review every script before using it
in your environment.

## License

[MIT](LICENSE). The Azure Firewall legacy-mode parser follows the message layout of a
Microsoft Learn sample query. See [`kql/README.md`](kql/README.md#credit) for the credit.
