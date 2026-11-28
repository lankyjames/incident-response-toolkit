# Security policy

## Scope

This repository contains defensive incident response tooling: evidence collection,
read-only audits, investigation queries and account containment. It does not contain,
and will not accept, offensive capabilities such as credential dumping, detection
evasion or persistence.

## Reporting a vulnerability

Please report security issues privately using GitHub's **Report a vulnerability**
(private vulnerability reporting) on this repository. Do not open a public issue for a
security problem. Include the affected script, the version or commit, and steps to
reproduce, using synthetic data only.

You can expect an acknowledgement within a reasonable time. Fixes are released as a new
version and noted in the changelog.

## Handling evidence

Output from these tools (event log exports, persistence reports, containment logs,
macOS audit reports) can contain personal data and security-sensitive details. Never
attach real output to issues or pull requests.

## Supply chain

`Install-SysmonInvestigation.ps1` downloads Sysmon only from the official Sysinternals
URL over HTTPS, or uses a file you pre-stage. It always verifies the Authenticode
signature (valid, Microsoft publisher) before use. For stronger assurance, provide
`-ExpectedSha256` with a hash you have verified independently.
