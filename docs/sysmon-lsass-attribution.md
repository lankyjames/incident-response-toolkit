# Attributing LSASS access and lateral-movement alerts with Sysmon

Endpoint detection products flag credential access against LSASS, remote SAM or LSA
enumeration, and remote logons that look like lateral movement (MITRE ATT&CK T1003,
T1087, T1021). Such detections often name a host and a technique but not the process
responsible, especially when the activity originates from another machine. Legitimate
administration and security software can produce the same behaviour, so treat every
detection as unexplained until the evidence says otherwise.

This guide combines two scripts:

1. [`Install-SysmonInvestigation.ps1`](../windows/Install-SysmonInvestigation.ps1)
   records *who* opens LSASS, injects threads, uses SAM/LSA named pipes and touches
   credential-related registry keys.
2. [`Export-EventLogTimeWindow.ps1`](../windows/Export-EventLogTimeWindow.ps1)
   freezes the relevant logs around the next alert, before they roll over.

Neither script reads LSASS memory or bypasses any control. The Sysmon configuration
only observes.

## 1. Prepare both ends

Install on the host that raised the alert and on the source host named in it (if any),
so that both sides of a remote operation are recorded.

```powershell
# Preview (nothing changes without -Apply)
.\windows\Install-SysmonInvestigation.ps1 -AcceptEula

# Online server, with an expected hash you have verified yourself
.\windows\Install-SysmonInvestigation.ps1 -AcceptEula -ExpectedSha256 <hash> `
    -WatchHost srv-app01.corp.example.com -WatchIPAddress 192.0.2.10 `
    -LogPath C:\IR\sysmon-actions.csv -Apply

# Offline server: copy Sysmon.zip (or Sysmon64.exe) from a trusted machine first
.\windows\Install-SysmonInvestigation.ps1 -AcceptEula -InstallerPath D:\Staging\Sysmon.zip `
    -ExpectedSha256 <hash> -EnablePowerShellLogging -LogPath C:\IR\sysmon-actions.csv -Apply
```

The installer:

- verifies the Authenticode signature of the Sysmon binary (valid, signed by
  Microsoft) and, if you supply `-ExpectedSha256`, its hash. It stops on any mismatch;
- enables process creation and termination auditing, with command lines in event 4688;
- enables the WMI, WinRM, Task Scheduler, SMB server, PrintService and PowerShell
  operational logs and raises log sizes. It never shrinks a log;
- installs Sysmon or, if Sysmon is already present, applies the configuration with the
  installed (re-verified) binary;
- saves the previous state first, in `<InstallDirectory>\backup` with a timestamp: the
  active Sysmon configuration (a readable `Sysmon64.exe -c` dump and a restorable
  `.reg` export of the driver parameters), the complete audit policy (`auditpol
  /backup`) and any earlier generated configuration file. The action log records each
  backup path and the previous value of every audit subcategory, registry value and
  log size it changes.

`-WatchProcessName` adds a specific agent executable (for example `agent.exe`) as an
image or parent image of interest.

## 2. Wait for the alert, then capture

Note the detection time and the time zone your console shows it in.

```powershell
.\windows\Export-EventLogTimeWindow.ps1 -AlertTime '2026-01-31 19:05:00' -AlertTimeIsUtc `
    -MinutesBefore 30 -MinutesAfter 30 -Keyword 'srv-app01','192.0.2.10' -OutputDirectory C:\IR
```

Run it on both hosts. Each run produces a zip archive containing:

| File | Content |
|---|---|
| `logs/<log>.csv` | Every event in the window, per log |
| `FOCUSED-Sysmon-LsassAccess.csv` | Sysmon event 10 where the **target** is lsass.exe |
| `FOCUSED-Sysmon-InjectionTampering.csv` | Sysmon events 8 and 25 |
| `FOCUSED-Sysmon-RemoteAdminPipes.csv` | Sysmon events 17/18 for samr, lsarpc, winreg, srvsvc, wkssvc, svcctl, atsvc, netlogon |
| `FOCUSED-Security-KeyEvents.csv` | Logons, explicit credentials, special privileges, process creation, service and task creation, Kerberos service tickets, NTLM, share access |
| `FOCUSED-System-ServiceChanges.csv`, `FOCUSED-TaskScheduler-Activity.csv`, `FOCUSED-PowerShell-ScriptBlocks.csv`, `FOCUSED-WMI-Activity.csv` | Supporting views |
| `KEYWORD-Matches.csv` | Events from any log mentioning your keywords |
| `CollectionSummary.csv` | Per-log status: Exported, NoEvents, NotPresent, Disabled or Error |
| `capture-info.json` | Window, time zone offset and parameters |

## 3. Read the evidence

**Sysmon event 10 (ProcessAccess) on lsass.exe**

- `SourceImage` is the process that opened LSASS. Note its path, signer and parent.
  The investigation configuration records process creation (event 1) only for a list
  of admin and scripting tools, so event 1 for an agent process is usually absent.
  Use Security event 4688 (enabled by the installer, with command lines), or re-run
  the installer with `-WatchProcessName <agent>.exe` to capture its event 1 next time.
- `GrantedAccess` is the access mask requested. Common values:

  | Mask | Meaning (summary) | Typical source |
  |---|---|---|
  | `0x1000` | PROCESS_QUERY_LIMITED_INFORMATION | Very common, usually benign |
  | `0x1400` | Query information + query limited information | Monitoring and management agents; usually benign |
  | `0x1010` | Query limited information **plus PROCESS_VM_READ** (memory read) | Credential-dumping tools and some security agents; review closely |
  | `0x1410` | Query information + query limited information **plus PROCESS_VM_READ** | Credential-dumping tools and some security agents; review closely |
  | `0x1fffff` / `0x1f3fff` | Full or near-full access | Investigate |

- `CallTrace` with modules outside `C:\Windows\System32` (or `UNKNOWN(...)` frames)
  deserves attention.

**Correlate the remote side**

- Security 4624 logon type 3 from the source IP at the alert time shows which account
  connected. Match that account to a service or tool on the source host.
- Sysmon 18 pipe connections to `\samr`, `\lsarpc` or `\wkssvc` indicate remote SAM, LSA
  or workstation queries, which inventory and vulnerability scanners do routinely.
- On the source host, look at Sysmon 1 and 3 at the same moment: which process
  connected to the target on 135/445/5985?
- If detections follow a regular schedule, compare them with
  `FOCUSED-TaskScheduler-Activity.csv` and with the job schedules of any
  administration tools that reach the host.

**Confirm by change**

When the evidence points at a specific agent or job, disable that one component for a
single cycle (with its owner's agreement) and check whether the alert recurs. Tune the
EDR only with a narrow exclusion: specific detection, source host, account and process.
Never exclude broad paths or whole hosts.

## 4. Clean up

The investigation configuration is deliberately broad. When you are done, use the
backups the installer saved in `<InstallDirectory>\backup` (default
`C:\ProgramData\SysmonInvestigation\backup`). The action log (`-LogPath`) names each file.

```powershell
# Sysmon was already installed: restore the previous configuration.
# Sysmon reloads its configuration when the registry value changes.
reg import C:\ProgramData\SysmonInvestigation\backup\sysmon-config-before-<timestamp>.reg
Sysmon64.exe -c          # confirm the restored rules against sysmon-config-before-<timestamp>.txt
# (or apply your baseline file: Sysmon64.exe -c C:\Path\to\baseline.xml)

# Sysmon was installed only for this investigation: remove it
C:\ProgramData\SysmonInvestigation\Sysmon64.exe -u

# Restore the previous audit policy
auditpol /restore /file:C:\ProgramData\SysmonInvestigation\backup\auditpol-before-<timestamp>.csv
```

Registry values (command-line capture, PowerShell logging) and log sizes are listed in
the action log with their previous values; revert them only if your baseline requires
it. Many organizations keep them enabled. Log sizes are never reduced automatically.
