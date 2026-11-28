#Requires -Version 5.1
<#
.SYNOPSIS
    Pester tests for windows/Export-EventLogTimeWindow.ps1 using stubbed Get-WinEvent and
    the synthetic EVTX-like fixture tests/fixtures/synthetic-events.csv.
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestStubs.ps1')
    . (Join-Path -Path $PSScriptRoot -ChildPath '../windows/Export-EventLogTimeWindow.ps1')

    $script:AlertTime = [datetime]'2026-01-31 14:00:00'
    $script:Fixture = Join-Path -Path $PSScriptRoot -ChildPath 'fixtures/synthetic-events.csv'
    $script:AllEvents = @(Import-SyntheticEvent -Path $script:Fixture -BaseTime $script:AlertTime)
    $script:KnownLogs = @('Security', 'System', 'Application', 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational')

    function Register-EventLogMock {
        <#
        .SYNOPSIS
            Mocks Get-WinEvent: -ListLog returns the known logs; -FilterHashtable returns the
            fixture events of that log inside the requested window, like the real cmdlet.
        #>
        Mock Get-WinEvent -ParameterFilter { $ListLog } -MockWith {
            foreach ($name in $ListLog) {
                if ($script:KnownLogs -contains $name) {
                    [pscustomobject]@{ LogName = $name; IsEnabled = $true; MaximumSizeInBytes = 1MB }
                }
                elseif ($name -eq 'Microsoft-Windows-Disabled/Operational') {
                    [pscustomobject]@{ LogName = $name; IsEnabled = $false; MaximumSizeInBytes = 1MB }
                }
            }
        }
        Mock Get-WinEvent -ParameterFilter { $FilterHashtable } -MockWith {
            $f = $FilterHashtable[0]
            $matching = @($script:AllEvents | Where-Object { $_.LogName -eq $f.LogName -and $_.TimeCreated -ge $f.StartTime -and $_.TimeCreated -le $f.EndTime })
            if ($matching.Count -eq 0) {
                throw (Get-NoMatchingEventsError)
            }
            $matching
        }
    }
}

Describe 'ConvertTo-AlertTime' {
    It 'parses ISO-style text' {
        ConvertTo-AlertTime -Text '2026-01-31 14:05:09' | Should -Be ([datetime]'2026-01-31 14:05:09')
    }
    It 'parses text without seconds' {
        ConvertTo-AlertTime -Text ' 2026-01-31 14:05 ' | Should -Be ([datetime]'2026-01-31 14:05:00')
    }
    It 'throws on text that is not a date' {
        { ConvertTo-AlertTime -Text 'yesterday-ish' } | Should -Throw '*Cannot parse alert time*'
    }
}

Describe 'Get-TimeWindow' {
    It 'computes start and end around the alert' {
        $w = Get-TimeWindow -CenterTime $script:AlertTime -MinutesBefore 15 -MinutesAfter 45
        $w.Start | Should -Be $script:AlertTime.AddMinutes(-15)
        $w.End | Should -Be $script:AlertTime.AddMinutes(45)
    }
    It 'converts a UTC alert time to local time' {
        $utc = [datetime]'2026-01-31 14:00:00'
        $w = Get-TimeWindow -CenterTime $utc -MinutesBefore 1 -MinutesAfter 1 -IsUtc
        $w.Center | Should -Be ([datetime]::SpecifyKind($utc, 'Utc').ToLocalTime())
    }
}

Describe 'Get-WindowEvent' {
    It 'passes the window to Get-WinEvent as StartTime and EndTime' {
        Register-EventLogMock
        $start = $script:AlertTime.AddMinutes(-30)
        $end = $script:AlertTime.AddMinutes(30)
        $null = Get-WindowEvent -LogName 'Security' -StartTime $start -EndTime $end
        Should -Invoke Get-WinEvent -Times 1 -Exactly -ParameterFilter {
            $FilterHashtable -and $FilterHashtable[0].LogName -eq 'Security' -and
            $FilterHashtable[0].StartTime -eq $start -and $FilterHashtable[0].EndTime -eq $end
        }
    }
    It 'returns only events inside the window' {
        Register-EventLogMock
        $events = Get-WindowEvent -LogName 'Security' -StartTime $script:AlertTime.AddMinutes(-30) -EndTime $script:AlertTime.AddMinutes(30)
        $events.Count | Should -Be 3
        @($events | Where-Object { $_.RecordId -in 990, 1100 }).Count | Should -Be 0
    }
    It 'drops out-of-window events even when the source returns them' {
        Mock Get-WinEvent -ParameterFilter { $FilterHashtable } -MockWith { $script:AllEvents | Where-Object LogName -EQ 'Security' }
        $events = Get-WindowEvent -LogName 'Security' -StartTime $script:AlertTime.AddMinutes(-30) -EndTime $script:AlertTime.AddMinutes(30)
        ($events.RecordId | Sort-Object) | Should -Be @(1001, 1002, 1003)
    }
    It 'returns an empty array (not an error) when no events match' {
        Register-EventLogMock
        $events = Get-WindowEvent -LogName 'Application' -StartTime $script:AlertTime.AddDays(-2) -EndTime $script:AlertTime.AddDays(-1)
        $events.Count | Should -Be 0
    }
    It 'rethrows other errors' {
        Mock Get-WinEvent -ParameterFilter { $FilterHashtable } -MockWith { throw 'Access is denied' }
        { Get-WindowEvent -LogName 'Security' -StartTime $script:AlertTime -EndTime $script:AlertTime.AddMinutes(1) } | Should -Throw '*Access is denied*'
    }
    It 'passes MaxEvents when a cap is set' {
        Register-EventLogMock
        $null = Get-WindowEvent -LogName 'Security' -StartTime $script:AlertTime.AddMinutes(-30) -EndTime $script:AlertTime.AddMinutes(30) -MaxEvents 2
        Should -Invoke Get-WinEvent -ParameterFilter { $FilterHashtable -and $MaxEvents -eq 2 }
    }
}

Describe 'Test-EventKeywordMatch' {
    BeforeAll {
        $script:LogonEvent = $script:AllEvents | Where-Object RecordId -EQ 1001
    }
    It 'matches a term in the message, case-insensitively' {
        Test-EventKeywordMatch -Record $script:LogonEvent -Term 'SVC-EXAMPLE' | Should -BeTrue
    }
    It 'matches a term that appears only in event data properties' {
        $record = [pscustomobject]@{ ProviderName = 'p'; Id = 1; Message = 'no detail'; Properties = @([pscustomobject]@{ Value = 'host-only-in-data' }) }
        Test-EventKeywordMatch -Record $record -Term 'host-only-in-data' | Should -BeTrue
    }
    It 'treats terms literally, not as regular expressions' {
        $record = [pscustomobject]@{ ProviderName = 'p'; Id = 1; Message = 'address 192x0x2x10'; Properties = @() }
        Test-EventKeywordMatch -Record $record -Term '192.0.2.10' | Should -BeFalse
    }
    It 'returns false when nothing matches or no terms are given' {
        Test-EventKeywordMatch -Record $script:LogonEvent -Term 'not-present' | Should -BeFalse
        Test-EventKeywordMatch -Record $script:LogonEvent -Term @() | Should -BeFalse
    }
    It 'keeps evaluating later events and logs when used inside nested loops and pipelines (break regression)' {
        # An earlier version used 'break' inside the Where-Object script block. A 'break'
        # that escapes the script block unwinds the enclosing foreach and silently drops
        # all remaining logs. The function-based matcher must return every match.
        $logs = @('Security', 'Microsoft-Windows-Sysmon/Operational', 'Application')
        $found = foreach ($log in $logs) {
            $script:AllEvents | Where-Object { $_.LogName -eq $log } | Where-Object {
                Test-EventKeywordMatch -Record $_ -Term @('192.0.2.10', 'srv-file01')
            }
        }
        ($found.LogName | Sort-Object -Unique) | Should -Be @('Application', 'Microsoft-Windows-Sysmon/Operational', 'Security')
        $found.Count | Should -Be 4
    }
}

Describe 'Select-FocusedEvent' {
    It 'selects only LSASS as the TARGET for the LSASS access view' {
        $view = $script:FocusedViews | Where-Object { $_.Name -eq 'FOCUSED-Sysmon-LsassAccess' }
        $sysmon = @($script:AllEvents | Where-Object LogName -EQ 'Microsoft-Windows-Sysmon/Operational')
        $selected = @(Select-FocusedEvent -Record $sysmon -View $view)
        $selected.Count | Should -Be 1
        $selected[0].RecordId | Should -Be 2001
    }
    It 'filters remote administration pipes by name' {
        $view = $script:FocusedViews | Where-Object { $_.Name -eq 'FOCUSED-Sysmon-RemoteAdminPipes' }
        $sysmon = @($script:AllEvents | Where-Object LogName -EQ 'Microsoft-Windows-Sysmon/Operational')
        @(Select-FocusedEvent -Record $sysmon -View $view).RecordId | Should -Be @(2004)
    }
    It 'excludes Security event IDs outside the focused list' {
        $view = $script:FocusedViews | Where-Object { $_.Name -eq 'FOCUSED-Security-KeyEvents' }
        $security = @($script:AllEvents | Where-Object LogName -EQ 'Security')
        @(Select-FocusedEvent -Record $security -View $view).Id | Should -Not -Contain 4799
    }
}

Describe 'ConvertTo-EventRow' {
    It 'flattens multi-line messages to a single line' {
        $row = $script:AllEvents | Where-Object RecordId -EQ 1001 | ConvertTo-EventRow
        $row.Message | Should -Not -Match "`n"
        $row.Message | Should -BeLike '*Account Name: svc-example | Source Network Address*'
        $row.Level | Should -Be 'Information'
    }
}

Describe 'Invoke-EventLogCapture' {
    BeforeEach {
        Register-EventLogMock
        $script:OutRoot = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
        New-Item -Path $script:OutRoot -ItemType Directory | Out-Null
        $script:Logs = @('Security', 'System', 'Application', 'Microsoft-Windows-Sysmon/Operational',
            'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Missing/Operational', 'Microsoft-Windows-Disabled/Operational')
    }

    It 'writes the expected CSV and zip structure' {
        $result = Invoke-EventLogCapture -AlertTime $script:AlertTime -LogName $script:Logs -Keyword '192.0.2.10', 'srv-file01' -OutputDirectory $script:OutRoot -HostLabel 'TESTHOST' -Confirm:$false
        $result.ZipPath | Should -Exist
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($result.ZipPath)
        try {
            $entries = @($zip.Entries | ForEach-Object { $_.FullName -replace '\\', '/' })
        }
        finally {
            $zip.Dispose()
        }
        $expected = @(
            'CollectionSummary.csv', 'capture-info.json', 'KEYWORD-Matches.csv',
            'logs/Security.csv', 'logs/System.csv', 'logs/Application.csv', 'logs/Microsoft-Windows-Sysmon_Operational.csv'
        ) + @($script:FocusedViews | ForEach-Object { "$($_.Name).csv" })
        foreach ($name in $expected) {
            $entries | Should -Contain $name
        }
        $entries | Should -Not -Contain 'logs/Microsoft-Windows-PowerShell_Operational.csv'
    }

    It 'uses a consistent CSV header in every event CSV, including empty focused views' {
        $result = Invoke-EventLogCapture -AlertTime $script:AlertTime -LogName $script:Logs -OutputDirectory $script:OutRoot -HostLabel 'TESTHOST' -NoZip -Confirm:$false
        $header = '"TimeCreated","LogName","ProviderName","Id","Level","MachineName","UserId","RecordId","Message"'
        foreach ($file in Get-ChildItem -LiteralPath $result.CaptureDirectory -Recurse -Filter '*.csv' | Where-Object Name -NE 'CollectionSummary.csv') {
            (Get-Content -LiteralPath $file.FullName -TotalCount 1) | Should -Be $header -Because $file.Name
        }
        $result.ZipPath | Should -BeNullOrEmpty
    }

    It 'exports only in-window events, sorted by time' {
        $result = Invoke-EventLogCapture -AlertTime $script:AlertTime -LogName 'Security' -OutputDirectory $script:OutRoot -HostLabel 'TESTHOST' -NoZip -Confirm:$false
        $rows = @(Import-Csv -LiteralPath (Join-Path -Path $result.CaptureDirectory -ChildPath 'logs/Security.csv'))
        $rows.RecordId | Should -Be @('1001', '1002', '1003')
        $focused = @(Import-Csv -LiteralPath (Join-Path -Path $result.CaptureDirectory -ChildPath 'FOCUSED-Security-KeyEvents.csv'))
        $focused.Id | Should -Be @('4624', '4688')
    }

    It 'records keyword matches from every log, not only the first matching one' {
        $result = Invoke-EventLogCapture -AlertTime $script:AlertTime -LogName $script:Logs -Keyword '192.0.2.10', 'srv-file01' -OutputDirectory $script:OutRoot -HostLabel 'TESTHOST' -NoZip -Confirm:$false
        $keywordRows = @(Import-Csv -LiteralPath (Join-Path -Path $result.CaptureDirectory -ChildPath 'KEYWORD-Matches.csv'))
        $result.KeywordMatches | Should -Be 3
        ($keywordRows.LogName | Sort-Object -Unique) | Should -Be @('Application', 'Microsoft-Windows-Sysmon/Operational', 'Security')
    }

    It 'reports missing, disabled and empty logs in the summary without failing' {
        $result = Invoke-EventLogCapture -AlertTime $script:AlertTime -LogName $script:Logs -OutputDirectory $script:OutRoot -HostLabel 'TESTHOST' -NoZip -Confirm:$false
        $summary = @(Import-Csv -LiteralPath (Join-Path -Path $result.CaptureDirectory -ChildPath 'CollectionSummary.csv'))
        ($summary | Where-Object LogName -EQ 'Microsoft-Windows-Missing/Operational').Status | Should -Be 'NotPresent'
        ($summary | Where-Object LogName -EQ 'Microsoft-Windows-Disabled/Operational').Status | Should -Be 'Disabled'
        ($summary | Where-Object LogName -EQ 'Microsoft-Windows-PowerShell/Operational').Status | Should -Be 'NoEvents'
        ($summary | Where-Object LogName -EQ 'Security').EventCount | Should -Be '3'
    }

    It 'continues with other logs when one log fails' {
        Mock Get-WinEvent -ParameterFilter { $FilterHashtable -and $FilterHashtable[0].LogName -eq 'System' } -MockWith { throw 'Simulated read failure' }
        $result = Invoke-EventLogCapture -AlertTime $script:AlertTime -LogName 'System', 'Application' -OutputDirectory $script:OutRoot -HostLabel 'TESTHOST' -NoZip -Confirm:$false -WarningAction SilentlyContinue
        ($result.Logs | Where-Object LogName -EQ 'System').Status | Should -Be 'Error'
        ($result.Logs | Where-Object LogName -EQ 'Application').Status | Should -Be 'Exported'
    }

    It 'records the capture parameters in capture-info.json' {
        $result = Invoke-EventLogCapture -AlertTime $script:AlertTime -MinutesBefore 10 -MinutesAfter 20 -LogName 'Security' -Keyword 'svc-example' -OutputDirectory $script:OutRoot -HostLabel 'TESTHOST' -NoZip -Confirm:$false
        $info = Get-Content -LiteralPath (Join-Path -Path $result.CaptureDirectory -ChildPath 'capture-info.json') -Raw | ConvertFrom-Json
        ([datetime]$info.WindowStart) | Should -Be $script:AlertTime.AddMinutes(-10)
        ([datetime]$info.WindowEnd) | Should -Be $script:AlertTime.AddMinutes(20)
        $info.Keywords | Should -Be @('svc-example')
    }

    It 'writes nothing under -WhatIf' {
        $result = Invoke-EventLogCapture -AlertTime $script:AlertTime -LogName $script:Logs -OutputDirectory $script:OutRoot -HostLabel 'TESTHOST' -WhatIf
        $result.CaptureDirectory | Should -Not -Exist
        @(Get-ChildItem -LiteralPath $script:OutRoot).Count | Should -Be 0
        Should -Invoke Get-WinEvent -Times 0 -ParameterFilter { $FilterHashtable }
    }
}
