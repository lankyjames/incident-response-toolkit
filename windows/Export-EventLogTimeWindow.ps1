#Requires -Version 5.1
<#
.SYNOPSIS
    Exports Windows event logs for a time window around an alert to CSV files and a zip
    archive for hand-off.

.DESCRIPTION
    Incident triage collector. Given an alert time, the script:
      - exports every event from each selected log within the window (one CSV per log);
      - writes focused CSVs of high-value event IDs (logons, explicit credentials,
        service and task creation, Kerberos service tickets, share access, Sysmon LSASS
        access, remote threads, process tampering, remote-administration named pipes,
        PowerShell script blocks, WMI activity);
      - optionally writes keyword matches (host name, IP address, account, process) found
        anywhere in the collected events;
      - records a per-log collection summary and the capture parameters;
      - compresses the folder to a zip archive.

    The script is read-only with respect to the system: it only reads event logs and
    writes files into the output folder. The output can contain account names, host
    names and command lines; handle it as sensitive evidence.

    Logs that are absent or disabled are listed in the summary rather than failing the
    run. An empty result for a log is reported as NoEvents, not as an error.

.PARAMETER AlertTime
    Alert time in the server's local time (unless -AlertTimeIsUtc is used). When omitted,
    the script prompts for it. Accepted text formats include 2026-01-31 14:05:00.

.PARAMETER AlertTimeIsUtc
    Treat -AlertTime as UTC and convert it to the local time zone. Many EDR consoles
    show UTC; getting this wrong shifts the window by hours.

.PARAMETER MinutesBefore
    Minutes before the alert to include. Default 30.

.PARAMETER MinutesAfter
    Minutes after the alert to include. Default 30.

.PARAMETER LogName
    Logs to collect. Wildcards are allowed (for example *TerminalServices*). Default:
    Security, System, Application, Sysmon, PowerShell, WMI-Activity, WinRM,
    TaskScheduler, SMB server, PrintService and Terminal Services session logs.

.PARAMETER Keyword
    Optional terms (host name, IP address, account, process name) to search for in the
    message and data fields of every collected event. Literal, case-insensitive match.

.PARAMETER OutputDirectory
    Parent folder for the capture folder and zip. Default: the temp folder.

.PARAMETER MaxEventsPerLog
    Optional cap on events read per log (0 = no cap). Useful on very busy domain
    controllers; the summary shows when a cap was reached.

.PARAMETER NoZip
    Leave the capture folder uncompressed.

.EXAMPLE
    .\Export-EventLogTimeWindow.ps1 -AlertTime '2026-01-31 14:05:00' -Keyword 'dc01','192.0.2.10'

    Collects 30 minutes either side of the alert and searches for a host name and an IP.

.EXAMPLE
    .\Export-EventLogTimeWindow.ps1 -AlertTime '2026-01-31 19:05:00' -AlertTimeIsUtc -MinutesBefore 15 -MinutesAfter 15 -OutputDirectory D:\IR

    Alert time copied from a console that displays UTC.

.EXAMPLE
    .\Export-EventLogTimeWindow.ps1 -WhatIf

    Prompts for the alert time and shows what would be written without creating files.

.NOTES
    Run elevated to read the Security log. Sysmon focused views are empty unless Sysmon
    is installed (see Install-SysmonInvestigation.ps1).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Nullable[datetime]]$AlertTime,

    [switch]$AlertTimeIsUtc,

    [ValidateRange(1, 1440)]
    [int]$MinutesBefore = 30,

    [ValidateRange(1, 1440)]
    [int]$MinutesAfter = 30,

    [ValidateNotNullOrEmpty()]
    [string[]]$LogName = @(
        'Security',
        'System',
        'Application',
        'Microsoft-Windows-Sysmon/Operational',
        'Windows PowerShell',
        'Microsoft-Windows-PowerShell/Operational',
        'Microsoft-Windows-WMI-Activity/Operational',
        'Microsoft-Windows-WinRM/Operational',
        'Microsoft-Windows-TaskScheduler/Operational',
        'Microsoft-Windows-SMBServer/Audit',
        'Microsoft-Windows-SMBServer/Operational',
        'Microsoft-Windows-PrintService/Admin',
        'Microsoft-Windows-PrintService/Operational',
        'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
        'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
    ),

    [string[]]$Keyword = @(),

    [ValidateNotNullOrEmpty()]
    [string]$OutputDirectory = [IO.Path]::GetTempPath(),

    [ValidateRange(0, 100000000)]
    [int]$MaxEventsPerLog = 0,

    [switch]$NoZip
)

Set-StrictMode -Version Latest

$script:SysmonLog = 'Microsoft-Windows-Sysmon/Operational'
$script:RowColumns = @('TimeCreated', 'LogName', 'ProviderName', 'Id', 'Level', 'MachineName', 'UserId', 'RecordId', 'Message')

# Focused views: a log, the event IDs of interest and an optional message regex.
$script:FocusedViews = @(
    @{ Name = 'FOCUSED-Security-KeyEvents'; LogName = 'Security'; Ids = @(4624, 4625, 4634, 4648, 4672, 4688, 4689, 4697, 4698, 4702, 4769, 4776, 5140, 5145); Pattern = $null },
    @{ Name = 'FOCUSED-Sysmon-KeyEvents'; LogName = $script:SysmonLog; Ids = @(1, 3, 7, 8, 10, 11, 12, 13, 17, 18, 22, 25); Pattern = $null },
    @{ Name = 'FOCUSED-Sysmon-LsassAccess'; LogName = $script:SysmonLog; Ids = @(10); Pattern = 'TargetImage:\s*\S*[\\/]lsass\.exe' },
    @{ Name = 'FOCUSED-Sysmon-InjectionTampering'; LogName = $script:SysmonLog; Ids = @(8, 25); Pattern = $null },
    @{ Name = 'FOCUSED-Sysmon-RemoteAdminPipes'; LogName = $script:SysmonLog; Ids = @(17, 18); Pattern = 'samr|lsarpc|winreg|srvsvc|wkssvc|svcctl|atsvc|netlogon' },
    @{ Name = 'FOCUSED-System-ServiceChanges'; LogName = 'System'; Ids = @(7034, 7035, 7036, 7040, 7045); Pattern = $null },
    @{ Name = 'FOCUSED-TaskScheduler-Activity'; LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Ids = @(100, 101, 102, 106, 110, 129, 140, 141, 200, 201); Pattern = $null },
    @{ Name = 'FOCUSED-PowerShell-ScriptBlocks'; LogName = 'Microsoft-Windows-PowerShell/Operational'; Ids = @(4103, 4104); Pattern = $null },
    @{ Name = 'FOCUSED-WMI-Activity'; LogName = 'Microsoft-Windows-WMI-Activity/Operational'; Ids = @(5857, 5858, 5859, 5860, 5861); Pattern = $null }
)

function ConvertTo-AlertTime {
    <#
    .SYNOPSIS
        Parses alert time text (ISO-style formats first, then the current culture).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Text
    )
    $formats = [string[]]@('yyyy-MM-dd HH:mm:ss', 'yyyy-MM-dd HH:mm', 'yyyy-MM-ddTHH:mm:ss', 'yyyy-MM-ddTHH:mm', 'yyyy-MM-dd HH:mm:ss.fff')
    $parsed = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AllowWhiteSpaces
    if ([datetime]::TryParseExact($Text.Trim(), $formats, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed
    }
    if ([datetime]::TryParse($Text.Trim(), [Globalization.CultureInfo]::CurrentCulture, $styles, [ref]$parsed)) {
        return $parsed
    }
    throw "Cannot parse alert time '$Text'. Use a format such as 2026-01-31 14:05:00."
}

function Get-TimeWindow {
    <#
    .SYNOPSIS
        Returns the start and end of the capture window around an alert time.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][datetime]$CenterTime,
        [Parameter(Mandatory)][int]$MinutesBefore,
        [Parameter(Mandatory)][int]$MinutesAfter,
        [switch]$IsUtc
    )
    $center = if ($IsUtc) { [datetime]::SpecifyKind($CenterTime, [DateTimeKind]::Utc).ToLocalTime() } else { $CenterTime }
    [pscustomobject]@{
        Center = $center
        Start  = $center.AddMinutes(-$MinutesBefore)
        End    = $center.AddMinutes($MinutesAfter)
    }
}

function Get-SafeFileName {
    <#
    .SYNOPSIS
        Turns a log name into a file-name-safe string.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name
    )
    return ($Name -replace '[\\/:*?"<>|\s]', '_')
}

function Resolve-EventLogName {
    <#
    .SYNOPSIS
        Expands log names and wildcards; returns one status object per requested name or match.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Name
    )
    $seen = @{}
    foreach ($requested in $Name) {
        $found = @(Get-WinEvent -ListLog $requested -ErrorAction SilentlyContinue)
        if ($found.Count -eq 0) {
            [pscustomobject]@{ LogName = $requested; Status = 'NotPresent' }
            continue
        }
        foreach ($log in $found) {
            if ($seen.ContainsKey($log.LogName)) {
                continue
            }
            $seen[$log.LogName] = $true
            $status = if ($log.IsEnabled) { 'Enabled' } else { 'Disabled' }
            [pscustomobject]@{ LogName = $log.LogName; Status = $status }
        }
    }
}

function Get-WindowEvent {
    <#
    .SYNOPSIS
        Reads events of one log inside a time window. Returns an empty array when the
        window holds no events.
    .DESCRIPTION
        Get-WinEvent throws NoMatchingEventsFound for an empty result; that is not an
        error here. Events outside the window are dropped as a safety net.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$LogName,
        [Parameter(Mandatory)][datetime]$StartTime,
        [Parameter(Mandatory)][datetime]$EndTime,
        [int]$MaxEvents = 0
    )
    $filter = @{
        LogName   = $LogName
        StartTime = $StartTime
        EndTime   = $EndTime
    }
    $arguments = @{ FilterHashtable = $filter; ErrorAction = 'Stop' }
    if ($MaxEvents -gt 0) {
        $arguments['MaxEvents'] = $MaxEvents
    }
    try {
        $events = @(Get-WinEvent @arguments)
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            return , @()
        }
        throw
    }
    return , @($events | Where-Object { $_.TimeCreated -ge $StartTime -and $_.TimeCreated -le $EndTime })
}

function ConvertTo-EventRow {
    <#
    .SYNOPSIS
        Flattens an event record into a CSV-friendly object with a single-line message.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]$Record
    )
    process {
        $message = [string]$Record.Message
        [pscustomobject]@{
            TimeCreated  = $Record.TimeCreated
            LogName      = $Record.LogName
            ProviderName = $Record.ProviderName
            Id           = $Record.Id
            Level        = $Record.LevelDisplayName
            MachineName  = $Record.MachineName
            UserId       = [string]$Record.UserId
            RecordId     = $Record.RecordId
            Message      = ($message -replace '\r?\n', ' | ')
        }
    }
}

function Test-EventKeywordMatch {
    <#
    .SYNOPSIS
        Returns $true when any keyword occurs (literal, case-insensitive) in the event.
    .DESCRIPTION
        Uses a function with 'return' instead of 'break' inside a pipeline script block.
        A 'break' that is not enclosed by a loop inside the script block unwinds to the
        caller's enclosing loop and silently ends collection for every remaining log.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Record,
        [string[]]$Term = @()
    )
    if (-not $Term -or $Term.Count -eq 0) {
        return $false
    }
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add([string]$Record.ProviderName)
    $parts.Add([string]$Record.Id)
    $parts.Add([string]$Record.Message)
    if ($null -ne $Record.Properties) {
        foreach ($property in @($Record.Properties)) {
            if ($null -ne $property) {
                $parts.Add([string]$property.Value)
            }
        }
    }
    $text = $parts -join ' '
    foreach ($item in $Term) {
        if ([string]::IsNullOrWhiteSpace($item)) {
            continue
        }
        if ($text.IndexOf($item, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return $true
        }
    }
    return $false
}

function Select-FocusedEvent {
    <#
    .SYNOPSIS
        Returns the events of one log that match a focused view (IDs and optional regex).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Record,
        [Parameter(Mandatory)][hashtable]$View
    )
    foreach ($item in $Record) {
        if ($View.Ids -notcontains [int]$item.Id) {
            continue
        }
        if ($View.Pattern -and ([string]$item.Message) -notmatch $View.Pattern) {
            continue
        }
        $item
    }
}

function Export-EventRowCsv {
    <#
    .SYNOPSIS
        Writes rows to CSV sorted by time; writes a header-only file when there are no rows,
        so the capture always has the same structure.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Row,
        [Parameter(Mandatory)][string]$Path
    )
    if ($Row.Count -eq 0) {
        $header = ($script:RowColumns | ForEach-Object { '"{0}"' -f $_ }) -join ','
        Set-Content -LiteralPath $Path -Value $header -Encoding UTF8
        return
    }
    $Row | Sort-Object -Property TimeCreated | Select-Object -Property $script:RowColumns |
        Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
}

function Invoke-EventLogCapture {
    <#
    .SYNOPSIS
        Main workflow. See the script help for parameter descriptions.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][datetime]$AlertTime,
        [switch]$AlertTimeIsUtc,
        [int]$MinutesBefore = 30,
        [int]$MinutesAfter = 30,
        [Parameter(Mandatory)][string[]]$LogName,
        [string[]]$Keyword = @(),
        [Parameter(Mandatory)][string]$OutputDirectory,
        [int]$MaxEventsPerLog = 0,
        [switch]$NoZip,
        [string]$HostLabel = [Environment]::MachineName
    )
    $ErrorActionPreference = 'Stop'
    $window = Get-TimeWindow -CenterTime $AlertTime -MinutesBefore $MinutesBefore -MinutesAfter $MinutesAfter -IsUtc:$AlertTimeIsUtc
    $folderName = 'EventCapture-{0}-{1}' -f $HostLabel, (Get-Date).ToString('yyyyMMdd-HHmmss')
    $captureDir = Join-Path -Path $OutputDirectory -ChildPath $folderName
    $zipPath = "$captureDir.zip"
    Write-Verbose ("Window {0:s} to {1:s} (alert {2:s})" -f $window.Start, $window.End, $window.Center)

    if (-not $PSCmdlet.ShouldProcess($captureDir, ("Export events from {0} log name(s) between {1:s} and {2:s}" -f $LogName.Count, $window.Start, $window.End))) {
        return [pscustomobject]@{ CaptureDirectory = $captureDir; ZipPath = $null; WindowStart = $window.Start; WindowEnd = $window.End; Logs = @(); KeywordMatches = 0 }
    }
    New-Item -Path $captureDir -ItemType Directory -Force | Out-Null
    $logsDir = Join-Path -Path $captureDir -ChildPath 'logs'
    New-Item -Path $logsDir -ItemType Directory -Force | Out-Null

    $focusedRows = @{}
    foreach ($view in $script:FocusedViews) {
        $focusedRows[$view.Name] = New-Object System.Collections.Generic.List[object]
    }
    $keywordRows = New-Object System.Collections.Generic.List[object]
    $summary = New-Object System.Collections.Generic.List[object]

    foreach ($log in @(Resolve-EventLogName -Name $LogName)) {
        $entry = [ordered]@{ LogName = $log.LogName; Status = $log.Status; EventCount = 0; CapReached = $false; File = ''; Error = '' }
        if ($log.Status -ne 'Enabled') {
            $summary.Add([pscustomobject]$entry)
            continue
        }
        try {
            $events = Get-WindowEvent -LogName $log.LogName -StartTime $window.Start -EndTime $window.End -MaxEvents $MaxEventsPerLog
            $entry.EventCount = $events.Count
            $entry.CapReached = ($MaxEventsPerLog -gt 0 -and $events.Count -ge $MaxEventsPerLog)
            if ($events.Count -eq 0) {
                $entry.Status = 'NoEvents'
                $summary.Add([pscustomobject]$entry)
                continue
            }
            $fileName = (Get-SafeFileName -Name $log.LogName) + '.csv'
            Export-EventRowCsv -Row @($events | ConvertTo-EventRow) -Path (Join-Path -Path $logsDir -ChildPath $fileName)
            $entry.Status = 'Exported'
            $entry.File = "logs/$fileName"

            foreach ($view in $script:FocusedViews | Where-Object { $_.LogName -eq $log.LogName }) {
                foreach ($match in @(Select-FocusedEvent -Record $events -View $view)) {
                    $focusedRows[$view.Name].Add((ConvertTo-EventRow -Record $match))
                }
            }
            if ($Keyword.Count -gt 0) {
                foreach ($item in $events) {
                    if (Test-EventKeywordMatch -Record $item -Term $Keyword) {
                        $keywordRows.Add((ConvertTo-EventRow -Record $item))
                    }
                }
            }
        }
        catch {
            $entry.Status = 'Error'
            $entry.Error = $_.Exception.Message
            Write-Warning ("Could not export {0}: {1}" -f $log.LogName, $_.Exception.Message)
        }
        $summary.Add([pscustomobject]$entry)
    }

    foreach ($view in $script:FocusedViews) {
        Export-EventRowCsv -Row $focusedRows[$view.Name].ToArray() -Path (Join-Path -Path $captureDir -ChildPath "$($view.Name).csv")
    }
    if ($Keyword.Count -gt 0) {
        Export-EventRowCsv -Row $keywordRows.ToArray() -Path (Join-Path -Path $captureDir -ChildPath 'KEYWORD-Matches.csv')
    }
    $summary | Export-Csv -LiteralPath (Join-Path -Path $captureDir -ChildPath 'CollectionSummary.csv') -NoTypeInformation -Encoding UTF8

    [ordered]@{
        ComputerName    = $HostLabel
        GeneratedLocal  = (Get-Date).ToString('o')
        UtcOffset       = [TimeZoneInfo]::Local.GetUtcOffset($window.Center).ToString()
        AlertTimeInput  = $AlertTime.ToString('s')
        AlertTimeIsUtc  = [bool]$AlertTimeIsUtc
        WindowStart     = $window.Start.ToString('s')
        WindowEnd       = $window.End.ToString('s')
        Keywords        = @($Keyword)
        MaxEventsPerLog = $MaxEventsPerLog
        RequestedLogs   = @($LogName)
    } | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path -Path $captureDir -ChildPath 'capture-info.json') -Encoding UTF8

    $finalZip = $null
    if (-not $NoZip -and $PSCmdlet.ShouldProcess($zipPath, 'Create zip archive')) {
        if (Test-Path -LiteralPath $zipPath) {
            Remove-Item -LiteralPath $zipPath -Force
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::CreateFromDirectory($captureDir, $zipPath)
        $finalZip = $zipPath
    }

    [pscustomobject]@{
        CaptureDirectory = $captureDir
        ZipPath          = $finalZip
        WindowStart      = $window.Start
        WindowEnd        = $window.End
        Logs             = $summary.ToArray()
        KeywordMatches   = $keywordRows.Count
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ($null -eq $AlertTime) {
            $AlertTime = ConvertTo-AlertTime -Text (Read-Host 'Alert time in server local time (example 2026-01-31 14:05:00)')
        }
        Invoke-EventLogCapture -AlertTime $AlertTime -AlertTimeIsUtc:$AlertTimeIsUtc -MinutesBefore $MinutesBefore `
            -MinutesAfter $MinutesAfter -LogName $LogName -Keyword $Keyword -OutputDirectory $OutputDirectory `
            -MaxEventsPerLog $MaxEventsPerLog -NoZip:$NoZip
    }
    catch {
        Write-Error -Message ("Event log capture failed: {0}" -f $_.Exception.Message) -ErrorAction Continue
        exit 1
    }
}
