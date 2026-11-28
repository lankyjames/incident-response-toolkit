#Requires -Version 5.1
<#
.SYNOPSIS
    Installs Sysmon (or updates its configuration) with an investigation profile that
    attributes LSASS access, remote thread creation and credential-related activity
    to a source process.

.DESCRIPTION
    Built for triaging EDR detections of credential access against LSASS, or of remote
    activity flagged as lateral movement, on servers where you need to know WHICH
    process was responsible.

    The script:
      1. Obtains the Sysmon binary, either from a pre-staged file (-InstallerPath, for
         offline servers) or by downloading the official Sysinternals package.
      2. Optionally verifies the SHA-256 of the package or binary (-ExpectedSha256).
      3. ALWAYS verifies the Authenticode signature of the Sysmon binary: the signature
         must be valid and the signer must be Microsoft. Installation stops otherwise.
      4. Builds the investigation configuration from windows/sysmon/sysmon-investigation.xml
         and optionally adds watch rules for host names, IP addresses and process names.
      5. Enables process creation and termination auditing (by subcategory GUID, so it
         works on non-English systems), command-line capture in event 4688, optional
         PowerShell script block and module logging, the supporting operational logs,
         and raises log sizes (it never shrinks a log).
      6. Installs Sysmon, or applies the configuration if Sysmon is already installed,
         and verifies that the service is running.

    The configuration only observes. Nothing in this script opens, reads or dumps LSASS.

    Nothing is changed unless -Apply is given; without it the script runs as a preview
    (the same as -WhatIf). With -Apply every change still goes through ShouldProcess.
    When Sysmon is already installed, the installed binary is reused (after its
    signature is verified) and nothing is downloaded.

    Before anything is replaced, the previous state is saved under
    <InstallDirectory>\backup with a timestamp:
      - the active Sysmon configuration: a readable dump (Sysmon64.exe -c) and a
        restorable export of the driver's registry parameters (.reg);
      - the complete audit policy (auditpol /backup), plus the previous value of each
        subcategory in the action log;
      - an existing generated configuration file.
    Registry and event log changes record their previous values in the action log.

.PARAMETER InstallDirectory
    Folder that receives the Sysmon binary, the generated configuration and the
    native command output. Default: <ProgramData>\SysmonInvestigation.
    A new folder is created writable only by SYSTEM and Administrators. An existing
    folder is refused unless it is owned by SYSTEM or Administrators and no other
    account can write to it, because its contents run elevated.

.PARAMETER InstallerPath
    Path to a pre-staged Sysmon.zip, Sysmon64.exe, Sysmon64a.exe or Sysmon.exe. Use this
    on servers without internet access. When omitted, the package is downloaded from
    -DownloadUri.

.PARAMETER ExpectedSha256
    Optional SHA-256 hash (64 hex characters) of the downloaded package or of the file
    given in -InstallerPath. Installation stops on mismatch. Obtain the value from a
    copy you have verified yourself; Sysinternals does not publish hashes.

.PARAMETER DownloadUri
    Download location of the Sysmon package. Default: the official Sysinternals URL.
    Only HTTPS URIs are accepted.

.PARAMETER BaseConfigPath
    Sysmon configuration template. Default: sysmon\sysmon-investigation.xml next to
    this script.

.PARAMETER WatchHost
    Host names to watch: added as DNS query, destination host name and command-line
    rules (for example the server named in an alert).

.PARAMETER WatchIPAddress
    IPv4 or IPv6 addresses to watch: added as source and destination IP rules for
    network connections and as command-line rules.

.PARAMETER WatchProcessName
    Additional process image names (for example an RMM agent you suspect) to record
    as image or parent image in process creation events. Example: agent.exe

.PARAMETER AcceptEula
    Required for a new installation: confirms that you accept the Sysinternals license
    terms and passes -accepteula to Sysmon.

.PARAMETER EnablePowerShellLogging
    Also enables PowerShell script block logging and module logging (all modules)
    through the policy registry keys.

.PARAMETER SkipAuditPolicy
    Do not change audit policy, command-line capture or event log settings. Only
    install or update Sysmon.

.PARAMETER SysmonLogSizeMB
    Minimum size of the Sysmon operational log. Default 256.

.PARAMETER SecurityLogSizeMB
    Minimum size of the Security log. Default 256.

.PARAMETER OperationalLogSizeMB
    Minimum size of System, Application and the supporting operational logs. Default 64.

.PARAMETER LogPath
    Optional CSV file that receives one row per action with before and after values.

.PARAMETER Apply
    Make the changes. Without it the script only previews them.

.EXAMPLE
    .\Install-SysmonInvestigation.ps1 -AcceptEula

    Preview: shows every step that would be taken without changing anything.

.EXAMPLE
    .\Install-SysmonInvestigation.ps1 -AcceptEula -InstallerPath D:\Staging\Sysmon.zip `
        -ExpectedSha256 <64-hex-hash> -WatchHost dc01.corp.example.com -WatchIPAddress 192.0.2.10 `
        -LogPath C:\IR\sysmon-actions.csv -Apply

    Offline installation from a pre-staged package, with hash and signature checks and
    watch rules for one server.

.EXAMPLE
    .\Install-SysmonInvestigation.ps1 -WatchProcessName agent.exe -EnablePowerShellLogging -Apply

    Sysmon is already installed: verifies the installed binary, backs up the active
    configuration and applies the investigation configuration with an extra process
    watch rule.

.NOTES
    Requires an elevated session. Current Sysmon releases support Windows Server 2019
    and Windows 11 or later; older systems need an older Sysmon build supplied through
    -InstallerPath (the signature check still applies).

    Restore the previous Sysmon configuration:
        reg import <InstallDirectory>\backup\sysmon-config-before-<timestamp>.reg
      (Sysmon reloads its configuration from the registry), or
        Sysmon64.exe -c <your-baseline.xml>
    Restore the previous audit policy:
        auditpol /restore /file:<InstallDirectory>\backup\auditpol-before-<timestamp>.csv
    Remove Sysmon if it was installed only for the investigation:
        <InstallDirectory>\Sysmon64.exe -u
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateNotNullOrEmpty()]
    [string]$InstallDirectory = (Join-Path -Path ([Environment]::GetFolderPath('CommonApplicationData')) -ChildPath 'SysmonInvestigation'),

    [string]$InstallerPath,

    [ValidatePattern('^[A-Fa-f0-9]{64}$')]
    [string]$ExpectedSha256,

    [ValidateScript({ $_.Scheme -eq 'https' })]
    [uri]$DownloadUri = 'https://download.sysinternals.com/files/Sysmon.zip',

    [ValidateNotNullOrEmpty()]
    [string]$BaseConfigPath = (Join-Path -Path $PSScriptRoot -ChildPath 'sysmon/sysmon-investigation.xml'),

    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$')]
    [string[]]$WatchHost = @(),

    [ValidateScript({ [System.Net.IPAddress]::TryParse($_, [ref]$null) })]
    [string[]]$WatchIPAddress = @(),

    [ValidatePattern('^[A-Za-z0-9_.\- ]+\.exe$')]
    [string[]]$WatchProcessName = @(),

    [switch]$AcceptEula,

    [switch]$EnablePowerShellLogging,

    [switch]$SkipAuditPolicy,

    [ValidateRange(16, 4096)]
    [int]$SysmonLogSizeMB = 256,

    [ValidateRange(16, 4096)]
    [int]$SecurityLogSizeMB = 256,

    [ValidateRange(16, 4096)]
    [int]$OperationalLogSizeMB = 64,

    [string]$LogPath,

    [switch]$Apply
)

Set-StrictMode -Version Latest

$script:SysmonServiceNames = @('Sysmon64', 'Sysmon', 'Sysmon64a')
$script:ExpectedSignerOrganization = 'Microsoft Corporation'
$script:SupportingLogs = @(
    'Microsoft-Windows-PowerShell/Operational',
    'Microsoft-Windows-WMI-Activity/Operational',
    'Microsoft-Windows-WinRM/Operational',
    'Microsoft-Windows-TaskScheduler/Operational',
    'Microsoft-Windows-SMBServer/Audit',
    'Microsoft-Windows-SMBServer/Operational',
    'Microsoft-Windows-PrintService/Operational'
)
# Audit subcategory GUIDs are language independent, unlike the display names.
$script:AuditSubcategories = [ordered]@{
    'Process Creation'    = '{0CCE922B-69AE-11D9-BED3-505054503030}'
    'Process Termination' = '{0CCE922C-69AE-11D9-BED3-505054503030}'
}
$script:ActionLog = New-Object System.Collections.Generic.List[object]

function Write-ActionLog {
    <#
    .SYNOPSIS
        Records one action (with before and after values) in memory and, optionally, a CSV file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Step,
        [string]$Target,
        [string]$Before,
        [string]$After,
        [Parameter(Mandatory)][string]$Result,
        [string]$Path
    )
    $entry = [pscustomobject]@{
        Time   = (Get-Date).ToString('s')
        Step   = $Step
        Target = $Target
        Before = $Before
        After  = $After
        Result = $Result
    }
    $script:ActionLog.Add($entry)
    Write-Verbose ('{0} [{1}] {2} -> {3}: {4}' -f $Step, $Target, $Before, $After, $Result)
    if ($Path) {
        $entry | Export-Csv -LiteralPath $Path -Append -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    }
}

function Test-IsAdministrator {
    <#
    .SYNOPSIS
        Returns $true when the current session is elevated.
    #>
    [CmdletBinding()]
    param()
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SysmonBinaryName {
    <#
    .SYNOPSIS
        Returns the Sysmon executable name that matches the processor architecture.
    #>
    [CmdletBinding()]
    param(
        [string]$Architecture = $env:PROCESSOR_ARCHITECTURE
    )
    switch ($Architecture) {
        'ARM64' { return 'Sysmon64a.exe' }
        'x86' { return 'Sysmon.exe' }
        default { return 'Sysmon64.exe' }
    }
}

function Test-FileSha256 {
    <#
    .SYNOPSIS
        Throws unless the SHA-256 hash of a file equals the expected value.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSha256
    )
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($actual -ne $ExpectedSha256.ToUpperInvariant()) {
        throw ("SHA-256 mismatch for '{0}'. Expected {1}, got {2}. Do not use this file." -f $Path, $ExpectedSha256.ToUpperInvariant(), $actual)
    }
    Write-Verbose "SHA-256 verified for $Path"
    return $true
}

function Test-SignerOrganization {
    <#
    .SYNOPSIS
        Returns $true when a certificate subject contains exactly the given O= (organization) RDN.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$Subject,
        [Parameter(Mandatory)][string]$Organization
    )
    if ([string]::IsNullOrWhiteSpace($Subject)) {
        return $false
    }
    return [bool]($Subject -match ('(?:^|,)\s*O=' + [regex]::Escape($Organization) + '\s*(?:,|$)'))
}

function Test-SysmonSignature {
    <#
    .SYNOPSIS
        Throws unless a file carries a valid Authenticode signature from the expected signer.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$SignerOrganization = $script:ExpectedSignerOrganization
    )
    $signature = Get-AuthenticodeSignature -FilePath $Path
    if ($null -eq $signature) {
        throw "No Authenticode information could be read from '$Path'."
    }
    if ([string]$signature.Status -ne 'Valid') {
        throw ("Authenticode signature of '{0}' is not valid (status: {1}). Installation stopped." -f $Path, $signature.Status)
    }
    if ($null -eq $signature.SignerCertificate -or -not (Test-SignerOrganization -Subject ([string]$signature.SignerCertificate.Subject) -Organization $SignerOrganization)) {
        $subject = if ($null -ne $signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { '<none>' }
        throw ("'{0}' is signed by an unexpected publisher ({1}). Installation stopped." -f $Path, $subject)
    }
    Write-Verbose "Authenticode signature verified for $Path"
    return $true
}

function Invoke-NativeCommand {
    <#
    .SYNOPSIS
        Runs a native executable and returns its exit code and output as strings.
    .DESCRIPTION
        Native tools such as Sysmon write banners to stderr. With ErrorActionPreference
        set to Stop, and especially over PowerShell remoting, that surfaces as a
        NativeCommandError even when the tool succeeded. This wrapper merges stderr
        into the output as plain text and judges success by the exit code only.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList = @()
    )
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $FilePath @ArgumentList 2>&1 | ForEach-Object { [string]$_ }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    # Sysmon writes UTF-16 text; strip embedded NUL characters for readable logs.
    $text = (@($output) -join [Environment]::NewLine) -replace "`0", ''
    return [pscustomobject]@{
        ExitCode = $exitCode
        Output   = $text
    }
}

function Get-InstalledSysmonService {
    <#
    .SYNOPSIS
        Returns the installed Sysmon service (any architecture variant) or $null.
    #>
    [CmdletBinding()]
    param()
    foreach ($name in $script:SysmonServiceNames) {
        $service = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($service) {
            return $service
        }
    }
    return $null
}

function Get-ServiceBinaryPath {
    <#
    .SYNOPSIS
        Returns the executable path of a Windows service, without quotes or arguments.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name
    )
    $service = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $Name) -ErrorAction SilentlyContinue
    if (-not $service -or -not $service.PathName) {
        return $null
    }
    $path = [string]$service.PathName
    if ($path.StartsWith('"')) {
        return $path.Substring(1, $path.IndexOf('"', 1) - 1)
    }
    return ($path -split '\s+')[0]
}

function Get-SysmonInvestigationConfig {
    <#
    .SYNOPSIS
        Loads the base Sysmon configuration and adds watch rules for hosts, IPs and processes.
    .DESCRIPTION
        Values are inserted as XML text nodes, so special characters are escaped.
        Watch rule groups that remain empty are removed, because an empty include
        filter is ambiguous to readers even though Sysmon treats it as "log nothing".
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$BasePath,
        [string[]]$WatchHost = @(),
        [string[]]$WatchIPAddress = @(),
        [string[]]$WatchProcessName = @()
    )
    if (-not (Test-Path -LiteralPath $BasePath -PathType Leaf)) {
        throw "Sysmon base configuration not found: $BasePath"
    }
    [xml]$config = Get-Content -LiteralPath $BasePath -Raw

    $addRule = {
        param([string]$GroupName, [string]$Field, [string]$Condition, [string]$Value)
        $group = $config.Sysmon.EventFiltering.RuleGroup | Where-Object { $_.GetAttribute('name') -eq $GroupName } | Select-Object -First 1
        if (-not $group) {
            throw "Rule group '$GroupName' not found in base configuration."
        }
        $filter = $group.SelectSingleNode('*')
        $node = $config.CreateElement($Field)
        $node.SetAttribute('condition', $Condition)
        $node.InnerText = $Value
        [void]$filter.AppendChild($node)
    }

    foreach ($hostName in @($WatchHost | Where-Object { $_ } | Sort-Object -Unique)) {
        & $addRule 'WatchDnsQuery' 'QueryName' 'contains' $hostName
        & $addRule 'WatchNetworkConnect' 'DestinationHostname' 'contains' $hostName
        & $addRule 'WatchProcessCreate' 'CommandLine' 'contains' $hostName
    }
    foreach ($ip in @($WatchIPAddress | Where-Object { $_ } | Sort-Object -Unique)) {
        if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$null)) {
            throw "Not a valid IP address: $ip"
        }
        & $addRule 'WatchNetworkConnect' 'DestinationIp' 'is' $ip
        & $addRule 'WatchNetworkConnect' 'SourceIp' 'is' $ip
        & $addRule 'WatchProcessCreate' 'CommandLine' 'contains' $ip
    }
    foreach ($process in @($WatchProcessName | Where-Object { $_ } | Sort-Object -Unique)) {
        & $addRule 'WatchProcessCreate' 'Image' 'end with' ('\' + $process)
        & $addRule 'WatchProcessCreate' 'ParentImage' 'end with' ('\' + $process)
    }

    foreach ($group in @($config.Sysmon.EventFiltering.RuleGroup)) {
        $filter = $group.SelectSingleNode('*')
        if ($group.GetAttribute('name') -like 'Watch*' -and -not $filter.HasChildNodes) {
            [void]$config.Sysmon.EventFiltering.RemoveChild($group)
        }
    }
    return $config
}

function Set-RegistryValue {
    <#
    .SYNOPSIS
        Sets a DWORD or string policy value and logs the value before and after.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Value,
        [ValidateSet('DWord', 'String')][string]$PropertyType = 'DWord',
        [string]$ActionLogPath
    )
    $before = '<absent>'
    if (Test-Path -LiteralPath $Path) {
        # Read all values and select by exact name: -Name would treat '*' as a wildcard.
        $item = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
        if ($item -and $item.PSObject.Properties[$Name]) {
            $before = [string]$item.PSObject.Properties[$Name].Value
        }
    }
    if ($before -eq "$Value") {
        Write-ActionLog -Step 'Registry' -Target "$Path\$Name" -Before $before -After "$Value" -Result 'AlreadySet' -Path $ActionLogPath
        return
    }
    if ($PSCmdlet.ShouldProcess("$Path\$Name", "Set $PropertyType to '$Value' (currently '$before')")) {
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -Force | Out-Null
        }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $PropertyType -Force | Out-Null
        Write-ActionLog -Step 'Registry' -Target "$Path\$Name" -Before $before -After "$Value" -Result 'Changed' -Path $ActionLogPath
    }
}

function Get-AuditPolicySetting {
    <#
    .SYNOPSIS
        Returns the inclusion setting of one audit subcategory (auditpol /get /r), or 'Unknown'.
    .DESCRIPTION
        Columns are read by position because header names can be localized:
        Machine Name, Policy Target, Subcategory, Subcategory GUID, Inclusion Setting, ...
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubcategoryGuid
    )
    $result = Invoke-NativeCommand -FilePath 'auditpol.exe' -ArgumentList @('/get', "/subcategory:$SubcategoryGuid", '/r')
    if ($result.ExitCode -ne 0) {
        return 'Unknown'
    }
    $lines = @($result.Output -split '\r?\n' | Where-Object { $_.Trim() })
    if ($lines.Count -lt 2) {
        return 'Unknown'
    }
    $row = $lines | ConvertFrom-Csv | Select-Object -First 1
    $values = @($row.PSObject.Properties | ForEach-Object { [string]$_.Value })
    if ($values.Count -ge 5 -and $values[4]) {
        return $values[4]
    }
    return 'Unknown'
}

function Backup-AuditPolicy {
    <#
    .SYNOPSIS
        Saves the complete audit policy with auditpol /backup before any change.
        Restore with: auditpol /restore /file:<file>
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$BackupDirectory,
        [Parameter(Mandatory)][string]$Stamp,
        [string]$ActionLogPath
    )
    $file = Join-Path -Path $BackupDirectory -ChildPath "auditpol-before-$Stamp.csv"
    if (-not $PSCmdlet.ShouldProcess($file, 'Back up the current audit policy')) {
        return $null
    }
    if (-not (Test-Path -LiteralPath $BackupDirectory)) {
        New-Item -Path $BackupDirectory -ItemType Directory -Force | Out-Null
    }
    $result = Invoke-NativeCommand -FilePath 'auditpol.exe' -ArgumentList @('/backup', "/file:$file")
    if ($result.ExitCode -ne 0) {
        throw ("Audit policy backup failed (exit {0}); no audit settings were changed." -f $result.ExitCode)
    }
    Write-ActionLog -Step 'AuditPolicyBackup' -Target 'auditpol /backup' -After $file -Result 'Saved' -Path $ActionLogPath
    return $file
}

function Backup-SysmonConfiguration {
    <#
    .SYNOPSIS
        Saves the active Sysmon configuration before it is replaced.
    .DESCRIPTION
        Writes a readable dump (Sysmon -c) and a restorable export of the Sysmon driver's
        registry parameters, both time-stamped. Restore with: reg import <file>.reg
        (Sysmon reloads its configuration from the registry). Throws, before anything is
        changed, if either backup fails.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SysmonPath,
        [Parameter(Mandatory)][string]$BackupDirectory,
        [Parameter(Mandatory)][string]$Stamp,
        [string]$ActionLogPath
    )
    $dumpFile = Join-Path -Path $BackupDirectory -ChildPath "sysmon-config-before-$Stamp.txt"
    $registryFile = Join-Path -Path $BackupDirectory -ChildPath "sysmon-config-before-$Stamp.reg"
    if (-not $PSCmdlet.ShouldProcess($BackupDirectory, 'Back up the active Sysmon configuration')) {
        return $null
    }
    if (-not (Test-Path -LiteralPath $BackupDirectory)) {
        New-Item -Path $BackupDirectory -ItemType Directory -Force | Out-Null
    }
    $dump = Invoke-NativeCommand -FilePath $SysmonPath -ArgumentList @('-c')
    if ($dump.ExitCode -ne 0) {
        throw ("Could not read the active Sysmon configuration (exit {0}); the configuration was not changed." -f $dump.ExitCode)
    }
    Set-Content -LiteralPath $dumpFile -Value $dump.Output -Encoding UTF8

    $driverName = 'SysmonDrv'
    $driverMatch = [regex]::Match([string]$dump.Output, 'Driver name:\s*(\S+)')
    if ($driverMatch.Success) {
        $driverName = $driverMatch.Groups[1].Value
    }
    $key = "HKLM\SYSTEM\CurrentControlSet\Services\$driverName\Parameters"
    $export = Invoke-NativeCommand -FilePath 'reg.exe' -ArgumentList @('export', $key, $registryFile, '/y')
    if ($export.ExitCode -ne 0) {
        throw ("Could not export {0} (exit {1}); the configuration was not changed." -f $key, $export.ExitCode)
    }
    Write-ActionLog -Step 'SysmonConfigBackup' -Target $key -Before $dumpFile -After $registryFile -Result 'Saved' -Path $ActionLogPath
    [pscustomobject]@{
        DumpFile     = $dumpFile
        RegistryFile = $registryFile
    }
}

function Set-EventLogMinimumSize {
    <#
    .SYNOPSIS
        Enables an event log and raises its maximum size; never shrinks a log.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$LogName,
        [Parameter(Mandatory)][long]$MinimumBytes,
        [switch]$Enable,
        [string]$ActionLogPath
    )
    $log = Get-WinEvent -ListLog $LogName -ErrorAction SilentlyContinue
    if (-not $log) {
        Write-ActionLog -Step 'EventLog' -Target $LogName -Result 'NotPresent' -Path $ActionLogPath
        return
    }
    if ($Enable -and -not $log.IsEnabled) {
        if ($PSCmdlet.ShouldProcess($LogName, 'Enable event log')) {
            $result = Invoke-NativeCommand -FilePath 'wevtutil.exe' -ArgumentList @('sl', $LogName, '/e:true')
            $state = if ($result.ExitCode -eq 0) { 'Changed' } else { "Failed(exit $($result.ExitCode))" }
            Write-ActionLog -Step 'EventLogEnable' -Target $LogName -Before 'Disabled' -After 'Enabled' -Result $state -Path $ActionLogPath
        }
    }
    if ($log.MaximumSizeInBytes -ge $MinimumBytes) {
        Write-ActionLog -Step 'EventLogSize' -Target $LogName -Before "$($log.MaximumSizeInBytes)" -After "$($log.MaximumSizeInBytes)" -Result 'AlreadyLargeEnough' -Path $ActionLogPath
        return
    }
    if ($PSCmdlet.ShouldProcess($LogName, "Raise maximum size from $($log.MaximumSizeInBytes) to $MinimumBytes bytes")) {
        $result = Invoke-NativeCommand -FilePath 'wevtutil.exe' -ArgumentList @('sl', $LogName, "/ms:$MinimumBytes")
        $state = if ($result.ExitCode -eq 0) { 'Changed' } else { "Failed(exit $($result.ExitCode))" }
        Write-ActionLog -Step 'EventLogSize' -Target $LogName -Before "$($log.MaximumSizeInBytes)" -After "$MinimumBytes" -Result $state -Path $ActionLogPath
    }
}

function Get-VerifiedSysmonBinary {
    <#
    .SYNOPSIS
        Obtains the Sysmon binary (staged or downloaded), verifies hash and signature,
        and returns the path of the verified executable in the staging folder.
    .DESCRIPTION
        Returns $null when the caller declined the download or extraction under -WhatIf.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$StagingDirectory,
        [string]$InstallerPath,
        [string]$ExpectedSha256,
        [Parameter(Mandatory)][uri]$DownloadUri,
        [string]$BinaryName = (Get-SysmonBinaryName),
        [string]$ActionLogPath
    )
    if ($InstallerPath) {
        if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
            throw "Pre-staged installer not found: $InstallerPath"
        }
        $source = (Resolve-Path -LiteralPath $InstallerPath).ProviderPath
        Write-ActionLog -Step 'Installer' -Target $source -Result 'PreStaged' -Path $ActionLogPath
    }
    else {
        $source = Join-Path -Path $StagingDirectory -ChildPath 'Sysmon.zip'
        if (-not $PSCmdlet.ShouldProcess($DownloadUri.AbsoluteUri, "Download Sysmon package to $source")) {
            return $null
        }
        if (-not (Test-Path -LiteralPath $StagingDirectory)) {
            New-Item -Path $StagingDirectory -ItemType Directory -Force | Out-Null
        }
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        }
        catch {
            Write-Verbose "Could not enable TLS 1.2 explicitly: $($_.Exception.Message)"
        }
        try {
            Invoke-WebRequest -Uri $DownloadUri -OutFile $source -UseBasicParsing
        }
        catch {
            throw ("Download failed: {0}. On restricted servers, copy Sysmon.zip or the Sysmon executable to the server and rerun with -InstallerPath." -f $_.Exception.Message)
        }
        Write-ActionLog -Step 'Installer' -Target $DownloadUri.AbsoluteUri -After $source -Result 'Downloaded' -Path $ActionLogPath
    }

    if ($ExpectedSha256) {
        Test-FileSha256 -Path $source -ExpectedSha256 $ExpectedSha256 | Out-Null
        Write-ActionLog -Step 'HashCheck' -Target $source -After $ExpectedSha256.ToUpperInvariant() -Result 'Verified' -Path $ActionLogPath
    }
    else {
        Write-Warning 'No -ExpectedSha256 given: relying on the Authenticode signature check only.'
    }

    if ([IO.Path]::GetExtension($source) -eq '.zip') {
        $extractDir = Join-Path -Path $StagingDirectory -ChildPath 'extracted'
        if (-not $PSCmdlet.ShouldProcess($source, "Extract to $extractDir")) {
            return $null
        }
        if (Test-Path -LiteralPath $extractDir) {
            Remove-Item -LiteralPath $extractDir -Recurse -Force
        }
        Expand-Archive -LiteralPath $source -DestinationPath $extractDir -Force
        $binary = Join-Path -Path $extractDir -ChildPath $BinaryName
        if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
            throw "Package does not contain $BinaryName."
        }
    }
    else {
        $binary = $source
    }

    Test-SysmonSignature -Path $binary | Out-Null
    Write-ActionLog -Step 'SignatureCheck' -Target $binary -Result 'Verified' -Path $ActionLogPath
    return $binary
}

# SIDs trusted to own or write to the install folder: SYSTEM, Administrators, TrustedInstaller,
# and CREATOR OWNER (which only ever resolves to whoever created a child, here an administrator).
$script:TrustedFolderSids = @(
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
    'S-1-3-0'
)
# FileSystemRights bits that allow changing the folder or its contents: WriteData, AppendData,
# WriteExtendedAttributes, DeleteSubdirectoriesAndFiles, WriteAttributes, Delete, ChangePermissions,
# TakeOwnership, GENERIC_ALL and GENERIC_WRITE.
$script:FolderWriteRightsMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000

function Get-InstallDirectoryAclProblem {
    <#
    .SYNOPSIS
        Returns the reasons a folder ACL is unsafe for binaries that run as administrator.
    .DESCRIPTION
        Pure function over already-read ACL data, so it can be tested on any platform.
        Unsafe means: owned by a non-trusted SID, or an Allow entry grants write-type rights
        to a non-trusted SID. Returns an empty array when the ACL is safe.
    .PARAMETER OwnerSid
        SID string of the folder owner.
    .PARAMETER Rule
        Objects with IdentitySid (string), AccessControlType ('Allow' or 'Deny') and Rights (int).
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)][string]$OwnerSid,
        [object[]]$Rule = @()
    )
    $problems = New-Object System.Collections.Generic.List[string]
    if ($script:TrustedFolderSids -notcontains $OwnerSid) {
        $problems.Add("owner $OwnerSid is not SYSTEM or Administrators")
    }
    foreach ($entry in $Rule) {
        if ([string]$entry.AccessControlType -ne 'Allow') { continue }
        if ($script:TrustedFolderSids -contains [string]$entry.IdentitySid) { continue }
        if (([long]$entry.Rights -band $script:FolderWriteRightsMask) -ne 0) {
            $problems.Add(("{0} has write access (rights 0x{1:X})" -f $entry.IdentitySid, [long]$entry.Rights))
        }
    }
    return $problems.ToArray()
}

function Assert-InstallDirectorySecure {
    <#
    .SYNOPSIS
        Throws unless an existing install folder is owned by and writable only by SYSTEM or Administrators.
    .DESCRIPTION
        Under ProgramData, standard users can create folders and own what they create. A folder
        that a non-administrator could have pre-created or can write to would let them replace the
        verified Sysmon binary or configuration before it runs elevated, so it is refused.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $acl = Get-Acl -LiteralPath $Path
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $rules = foreach ($entry in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        [pscustomobject]@{
            IdentitySid       = $entry.IdentityReference.Value
            AccessControlType = [string]$entry.AccessControlType
            Rights            = [long]$entry.FileSystemRights
        }
    }
    $problems = @(Get-InstallDirectoryAclProblem -OwnerSid $ownerSid -Rule @($rules))
    if ($problems.Count -gt 0) {
        throw ("Install folder '{0}' is not protected: {1}. A non-administrator could replace files in it before they run elevated. Move any backups you need out of it and delete it so the script can recreate it, or pass -InstallDirectory with a folder only SYSTEM and Administrators can write to." -f $Path, ($problems -join '; '))
    }
}

function New-SecureInstallDirectory {
    <#
    .SYNOPSIS
        Creates the install folder with a protected ACL (SYSTEM and Administrators only) in one step.
    .DESCRIPTION
        The ACL is applied at creation, so there is no window in which the folder carries the
        inherited ProgramData permissions that let standard users add files.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Path)
    if (-not $PSCmdlet.ShouldProcess($Path, 'Create folder writable only by SYSTEM and Administrators')) { return }
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($identity, $full, $inherit, $none, $allow)))
    }
    $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [void][System.IO.Directory]::CreateDirectory($Path, $security)
    }
    else {
        [void][System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.DirectoryInfo($Path)), $security)
    }
    Assert-InstallDirectorySecure -Path $Path
}

function Invoke-SysmonInvestigationSetup {
    <#
    .SYNOPSIS
        Main workflow. See the script help for parameter descriptions.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$InstallDirectory,
        [string]$InstallerPath,
        [string]$ExpectedSha256,
        [Parameter(Mandatory)][uri]$DownloadUri,
        [Parameter(Mandatory)][string]$BaseConfigPath,
        [string[]]$WatchHost = @(),
        [string[]]$WatchIPAddress = @(),
        [string[]]$WatchProcessName = @(),
        [switch]$AcceptEula,
        [switch]$EnablePowerShellLogging,
        [switch]$SkipAuditPolicy,
        [int]$SysmonLogSizeMB = 256,
        [int]$SecurityLogSizeMB = 256,
        [int]$OperationalLogSizeMB = 64,
        [string]$LogPath,
        [switch]$Apply
    )
    $ErrorActionPreference = 'Stop'

    if (-not $Apply -and -not $WhatIfPreference) {
        Write-Warning 'Preview mode: nothing will be changed. Re-run with -Apply to make the changes.'
        $previewParameters = @{}
        foreach ($key in $PSBoundParameters.Keys) {
            $previewParameters[$key] = $PSBoundParameters[$key]
        }
        $previewParameters['WhatIf'] = $true
        return (Invoke-SysmonInvestigationSetup @previewParameters)
    }
    $script:ActionLog.Clear()
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $backupDir = Join-Path -Path $InstallDirectory -ChildPath 'backup'
    $sysmonBackup = $null
    $auditBackup = $null
    $configHash = $null

    if (-not $WhatIfPreference -and -not (Test-IsAdministrator)) {
        throw 'Run this script from an elevated PowerShell session.'
    }

    # Build and validate the configuration first: a bad config should stop us before any change.
    $config = Get-SysmonInvestigationConfig -BasePath $BaseConfigPath -WatchHost $WatchHost -WatchIPAddress $WatchIPAddress -WatchProcessName $WatchProcessName
    $configPath = Join-Path -Path $InstallDirectory -ChildPath 'sysmon-investigation.xml'

    # The folder will hold a binary and a config that run as administrator: refuse one that a
    # standard user could have pre-created or can write to, and create a new one locked down.
    if (Test-Path -LiteralPath $InstallDirectory) {
        Assert-InstallDirectorySecure -Path $InstallDirectory
    }
    elseif ($PSCmdlet.ShouldProcess($InstallDirectory, 'Create folder writable only by SYSTEM and Administrators')) {
        New-SecureInstallDirectory -Path $InstallDirectory -Confirm:$false
    }

    # Decide between update (reuse the installed, verified binary) and new installation.
    $service = Get-InstalledSysmonService
    $mode = if ($service) { 'Update' } else { 'Install' }
    if ($mode -eq 'Install' -and -not $AcceptEula) {
        throw 'Sysmon is not installed. Re-run with -AcceptEula to accept the Sysinternals license terms and install it.'
    }

    if ($mode -eq 'Update') {
        $sysmonExe = Get-ServiceBinaryPath -Name $service.Name
        if (-not $sysmonExe -or -not (Test-Path -LiteralPath $sysmonExe -PathType Leaf)) {
            throw "Sysmon service '$($service.Name)' exists but its binary could not be located."
        }
        Test-SysmonSignature -Path $sysmonExe | Out-Null
        Write-ActionLog -Step 'SignatureCheck' -Target $sysmonExe -Result 'Verified' -Path $LogPath
        # Save the active configuration before anything is changed.
        $sysmonBackup = Backup-SysmonConfiguration -SysmonPath $sysmonExe -BackupDirectory $backupDir -Stamp $stamp -ActionLogPath $LogPath
    }
    else {
        $staging = Join-Path -Path $InstallDirectory -ChildPath 'staging'
        $verified = Get-VerifiedSysmonBinary -StagingDirectory $staging -InstallerPath $InstallerPath -ExpectedSha256 $ExpectedSha256 -DownloadUri $DownloadUri -ActionLogPath $LogPath
        $sysmonExe = Join-Path -Path $InstallDirectory -ChildPath (Split-Path -Path ($(if ($verified) { $verified } else { Get-SysmonBinaryName })) -Leaf)
        if ($verified -and $PSCmdlet.ShouldProcess($sysmonExe, 'Copy verified Sysmon binary')) {
            if ($verified -ne $sysmonExe) {
                Copy-Item -LiteralPath $verified -Destination $sysmonExe -Force
            }
            Test-SysmonSignature -Path $sysmonExe | Out-Null
        }
    }

    if ($PSCmdlet.ShouldProcess($configPath, 'Write Sysmon investigation configuration')) {
        $configBefore = '<absent>'
        if (Test-Path -LiteralPath $configPath) {
            if (-not (Test-Path -LiteralPath $backupDir)) {
                New-Item -Path $backupDir -ItemType Directory -Force | Out-Null
            }
            $configBefore = Join-Path -Path $backupDir -ChildPath "sysmon-investigation-before-$stamp.xml"
            Copy-Item -LiteralPath $configPath -Destination $configBefore -Force
        }
        $config.Save($configPath)
        $configHash = (Get-FileHash -LiteralPath $configPath -Algorithm SHA256).Hash
        Write-ActionLog -Step 'Config' -Target $configPath -Before $configBefore -After $configPath -Result 'Written' -Path $LogPath
    }

    if (-not $SkipAuditPolicy) {
        $auditBackup = Backup-AuditPolicy -BackupDirectory $backupDir -Stamp $stamp -ActionLogPath $LogPath
        foreach ($name in $script:AuditSubcategories.Keys) {
            $guid = $script:AuditSubcategories[$name]
            $before = Get-AuditPolicySetting -SubcategoryGuid $guid
            if ($before -match 'Success') {
                Write-ActionLog -Step 'AuditPolicy' -Target $name -Before $before -After $before -Result 'AlreadySet' -Path $LogPath
                continue
            }
            if ($PSCmdlet.ShouldProcess("Audit policy: $name", "Enable success auditing (currently '$before')")) {
                $result = Invoke-NativeCommand -FilePath 'auditpol.exe' -ArgumentList @('/set', "/subcategory:$guid", '/success:enable')
                $after = Get-AuditPolicySetting -SubcategoryGuid $guid
                $state = if ($result.ExitCode -eq 0) { 'Changed' } else { "Failed(exit $($result.ExitCode))" }
                Write-ActionLog -Step 'AuditPolicy' -Target $name -Before $before -After $after -Result $state -Path $LogPath
            }
        }
        Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -ActionLogPath $LogPath

        if ($EnablePowerShellLogging) {
            $psPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
            Set-RegistryValue -Path "$psPolicy\ScriptBlockLogging" -Name 'EnableScriptBlockLogging' -Value 1 -ActionLogPath $LogPath
            Set-RegistryValue -Path "$psPolicy\ModuleLogging" -Name 'EnableModuleLogging' -Value 1 -ActionLogPath $LogPath
            Set-RegistryValue -Path "$psPolicy\ModuleLogging\ModuleNames" -Name '*' -Value '*' -PropertyType String -ActionLogPath $LogPath
        }

        $mb = 1MB
        Set-EventLogMinimumSize -LogName 'Security' -MinimumBytes ($SecurityLogSizeMB * $mb) -ActionLogPath $LogPath
        foreach ($logName in @('System', 'Application')) {
            Set-EventLogMinimumSize -LogName $logName -MinimumBytes ($OperationalLogSizeMB * $mb) -ActionLogPath $LogPath
        }
        foreach ($logName in $script:SupportingLogs) {
            Set-EventLogMinimumSize -LogName $logName -MinimumBytes ($OperationalLogSizeMB * $mb) -Enable -ActionLogPath $LogPath
        }
    }

    $arguments = if ($mode -eq 'Update') { @('-c', $configPath) } else { @('-accepteula', '-i', $configPath) }
    if ($PSCmdlet.ShouldProcess($sysmonExe, ("{0} Sysmon with {1}" -f $mode, $configPath))) {
        # Re-check both inputs immediately before they run elevated; other steps ran since they were verified.
        Test-SysmonSignature -Path $sysmonExe | Out-Null
        if ($configHash -and (Get-FileHash -LiteralPath $configPath -Algorithm SHA256).Hash -ne $configHash) {
            throw "Configuration file '$configPath' changed after it was written. Sysmon was not changed."
        }
        $result = Invoke-NativeCommand -FilePath $sysmonExe -ArgumentList $arguments
        $outputFile = Join-Path -Path $InstallDirectory -ChildPath ("sysmon-{0}-output.txt" -f $mode.ToLowerInvariant())
        Set-Content -LiteralPath $outputFile -Value $result.Output -Encoding UTF8
        if ($result.ExitCode -ne 0) {
            Write-ActionLog -Step "Sysmon$mode" -Target $sysmonExe -Result "Failed(exit $($result.ExitCode))" -Path $LogPath
            throw ("Sysmon {0} failed with exit code {1}. Output saved to {2}." -f $mode, $result.ExitCode, $outputFile)
        }
        $previous = if ($sysmonBackup) { $sysmonBackup.RegistryFile } else { 'NotInstalled' }
        Write-ActionLog -Step "Sysmon$mode" -Target $sysmonExe -Before $previous -After $configPath -Result 'Succeeded' -Path $LogPath
    }

    Set-EventLogMinimumSize -LogName 'Microsoft-Windows-Sysmon/Operational' -MinimumBytes ($SysmonLogSizeMB * 1MB) -ActionLogPath $LogPath

    $finalService = Get-InstalledSysmonService
    [pscustomobject]@{
        Mode          = $mode
        SysmonBinary  = $sysmonExe
        ConfigPath    = $configPath
        ConfigBackup  = if ($sysmonBackup) { $sysmonBackup.RegistryFile } else { $null }
        AuditBackup   = $auditBackup
        ServiceName   = if ($finalService) { $finalService.Name } else { $null }
        ServiceStatus = if ($finalService) { [string]$finalService.Status } else { 'NotInstalled' }
        WhatIf        = [bool]$WhatIfPreference
        Actions       = $script:ActionLog.ToArray()
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-SysmonInvestigationSetup -InstallDirectory $InstallDirectory -InstallerPath $InstallerPath `
            -ExpectedSha256 $ExpectedSha256 -DownloadUri $DownloadUri -BaseConfigPath $BaseConfigPath `
            -WatchHost $WatchHost -WatchIPAddress $WatchIPAddress -WatchProcessName $WatchProcessName `
            -AcceptEula:$AcceptEula -EnablePowerShellLogging:$EnablePowerShellLogging -SkipAuditPolicy:$SkipAuditPolicy `
            -SysmonLogSizeMB $SysmonLogSizeMB -SecurityLogSizeMB $SecurityLogSizeMB -OperationalLogSizeMB $OperationalLogSizeMB `
            -LogPath $LogPath -Apply:$Apply
    }
    catch {
        Write-Error -Message ("Sysmon investigation setup failed: {0}" -f $_.Exception.Message) -ErrorAction Continue
        exit 1
    }
}
