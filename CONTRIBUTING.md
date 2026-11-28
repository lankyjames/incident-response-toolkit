# Contributing

Contributions are welcome if they keep the toolkit defensive, safe by default and free
of environment-specific data.

## Ground rules

- **Defensive scope only.** Observation, collection, analysis and containment. Nothing
  that dumps credentials, evades detection or attacks systems.
- **Safe by default.** Anything that changes state supports `-WhatIf`/`-Confirm`
  (`SupportsShouldProcess`). Disruptive actions also require an explicit `-Apply`
  switch, and log before and after values.
- **No real data.** Use fictional names (`contoso.com`, `corp.example.com`, "Alex
  Example") and documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
  2001:db8::/32). Never commit real logs, exports or identifiers, even as test fixtures.
- **Parameters, not hardcoded values.**

## PowerShell

- `#Requires -Version 5.1`, comment-based help for every script and function,
  `Set-StrictMode -Version Latest`, `$ErrorActionPreference = 'Stop'` inside try/catch.
- Put the logic in functions and guard the entry point with
  `if ($MyInvocation.InvocationName -ne '.') { ... }` so tests can dot-source the script.
- No `Write-Host` for data. No plaintext credentials.
- `Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1`
  must report nothing.
- Add or update Pester tests in `tests/`. Stub unavailable cmdlets in
  `tests/TestStubs.ps1` and mock them.

## Bash

- `#!/usr/bin/env bash`, `set -euo pipefail`, `usage()`, `--dry-run` where applicable.
- Keep the macOS script compatible with Bash 3.2: no associative arrays, `mapfile` or
  `${var,,}`.
- `shellcheck -x` clean and formatted with `shfmt -i 2 -ci`. Extend `tests/macos/run.sh`.

## KQL

- Start each query with a header comment (product, licensing, purpose, testing status)
  and `let` parameters holding placeholder values.
- State plainly whether a query has been run against a live workspace.

## Pull requests

Describe the change, how you tested it, and any new permissions it requires. Update
`CHANGELOG.md` under an `Unreleased` heading.
