#Requires -Version 5.1
<#
.SYNOPSIS
    Pester tests for windows/Install-SysmonInvestigation.ps1. Downloads, signatures,
    services, event logs and native tools are mocked; nothing is installed.
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestStubs.ps1')
    . (Join-Path -Path $PSScriptRoot -ChildPath '../windows/Install-SysmonInvestigation.ps1')

    $script:BaseConfig = Join-Path -Path $PSScriptRoot -ChildPath '../windows/sysmon/sysmon-investigation.xml'
    $script:MicrosoftSubject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'

    function Get-FakeSignature {
        <#
        .SYNOPSIS
            Returns an object shaped like the output of Get-AuthenticodeSignature.
        #>
        param([string]$Status = 'Valid', [string]$Subject = $script:MicrosoftSubject)
        $certificate = if ($Subject) { [pscustomobject]@{ Subject = $Subject } } else { $null }
        [pscustomobject]@{ Status = $Status; SignerCertificate = $certificate }
    }

    function Build-FakeSysmonPackage {
        <#
        .SYNOPSIS
            Creates a synthetic Sysmon.zip (dummy bytes, not a real binary) and returns its path.
        #>
        param([Parameter(Mandatory)][string]$Directory)
        $content = Join-Path -Path $Directory -ChildPath 'pkg'
        New-Item -Path $content -ItemType Directory -Force | Out-Null
        foreach ($name in 'Sysmon.exe', 'Sysmon64.exe', 'Sysmon64a.exe', 'Eula.txt') {
            Set-Content -LiteralPath (Join-Path -Path $content -ChildPath $name) -Value "synthetic $name" -Encoding ASCII
        }
        $zip = Join-Path -Path $Directory -ChildPath 'Sysmon.zip'
        Compress-Archive -Path (Join-Path -Path $content -ChildPath '*') -DestinationPath $zip -Force
        return $zip
    }
}

Describe 'Get-SysmonBinaryName' {
    It 'maps <Arch> to <Expected>' -ForEach @(
        @{ Arch = 'AMD64'; Expected = 'Sysmon64.exe' },
        @{ Arch = 'ARM64'; Expected = 'Sysmon64a.exe' },
        @{ Arch = 'x86'; Expected = 'Sysmon.exe' }
    ) {
        Get-SysmonBinaryName -Architecture $Arch | Should -Be $Expected
    }
}

Describe 'Test-FileSha256' {
    BeforeAll {
        $script:HashFile = Join-Path -Path $TestDrive -ChildPath 'hash.bin'
        Set-Content -LiteralPath $script:HashFile -Value 'synthetic content' -Encoding ASCII
        $script:GoodHash = (Get-FileHash -LiteralPath $script:HashFile -Algorithm SHA256).Hash
    }
    It 'accepts the matching hash (case-insensitive)' {
        Test-FileSha256 -Path $script:HashFile -ExpectedSha256 $script:GoodHash.ToLowerInvariant() | Should -BeTrue
    }
    It 'throws on a mismatch' {
        { Test-FileSha256 -Path $script:HashFile -ExpectedSha256 ('0' * 64) } | Should -Throw '*SHA-256 mismatch*'
    }
}

Describe 'Test-SysmonSignature' {
    It 'accepts a valid Microsoft signature' {
        Mock Get-AuthenticodeSignature { Get-FakeSignature }
        Test-SysmonSignature -Path 'Sysmon64.exe' | Should -BeTrue
    }
    It 'rejects status <Status>' -ForEach @(
        @{ Status = 'NotSigned' }, @{ Status = 'HashMismatch' }, @{ Status = 'UnknownError' }, @{ Status = 'NotTrusted' }
    ) {
        Mock Get-AuthenticodeSignature { Get-FakeSignature -Status $Status }
        { Test-SysmonSignature -Path 'Sysmon64.exe' } | Should -Throw '*not valid*'
    }
    It 'rejects a valid signature from another publisher' {
        Mock Get-AuthenticodeSignature { Get-FakeSignature -Subject 'CN=Example Publisher, O=Example Ltd, C=US' }
        { Test-SysmonSignature -Path 'Sysmon64.exe' } | Should -Throw '*unexpected publisher*'
    }
    It 'rejects a signature without a signer certificate' {
        Mock Get-AuthenticodeSignature { Get-FakeSignature -Subject '' }
        { Test-SysmonSignature -Path 'Sysmon64.exe' } | Should -Throw '*unexpected publisher*'
    }
}

Describe 'Get-VerifiedSysmonBinary' {
    BeforeEach {
        $script:Work = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
        New-Item -Path $script:Work -ItemType Directory | Out-Null
        $script:Package = Build-FakeSysmonPackage -Directory $script:Work
        $script:PackageHash = (Get-FileHash -LiteralPath $script:Package -Algorithm SHA256).Hash
        $script:Staging = Join-Path -Path $script:Work -ChildPath 'staging'
        Mock Get-AuthenticodeSignature { Get-FakeSignature }
        Mock Invoke-WebRequest { Copy-Item -LiteralPath $script:Package -Destination $OutFile }
    }

    It 'downloads, verifies the hash, extracts and verifies the signature' {
        $binary = Get-VerifiedSysmonBinary -StagingDirectory $script:Staging -ExpectedSha256 $script:PackageHash -DownloadUri 'https://download.example.com/Sysmon.zip' -BinaryName 'Sysmon64.exe' -Confirm:$false
        $binary | Should -Exist
        Split-Path -Path $binary -Leaf | Should -Be 'Sysmon64.exe'
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://download.example.com/Sysmon.zip' }
        Should -Invoke Get-AuthenticodeSignature -Times 1 -Exactly -ParameterFilter { $FilePath -like '*Sysmon64.exe' }
    }

    It 'stops before extraction when the downloaded hash does not match' {
        { Get-VerifiedSysmonBinary -StagingDirectory $script:Staging -ExpectedSha256 ('A' * 64) -DownloadUri 'https://download.example.com/Sysmon.zip' -Confirm:$false } | Should -Throw '*SHA-256 mismatch*'
        Should -Invoke Get-AuthenticodeSignature -Times 0
        Join-Path -Path $script:Staging -ChildPath 'extracted' | Should -Not -Exist
    }

    It 'stops when the extracted binary has an invalid signature' {
        Mock Get-AuthenticodeSignature { Get-FakeSignature -Status 'HashMismatch' }
        { Get-VerifiedSysmonBinary -StagingDirectory $script:Staging -DownloadUri 'https://download.example.com/Sysmon.zip' -BinaryName 'Sysmon64.exe' -Confirm:$false -WarningAction SilentlyContinue } | Should -Throw '*not valid*'
    }

    It 'uses a pre-staged zip without downloading' {
        $binary = Get-VerifiedSysmonBinary -StagingDirectory $script:Staging -InstallerPath $script:Package -ExpectedSha256 $script:PackageHash -DownloadUri 'https://download.example.com/Sysmon.zip' -BinaryName 'Sysmon64a.exe' -Confirm:$false
        Split-Path -Path $binary -Leaf | Should -Be 'Sysmon64a.exe'
        Should -Invoke Invoke-WebRequest -Times 0
    }

    It 'uses a pre-staged executable directly and still checks its signature' {
        $exe = Join-Path -Path $script:Work -ChildPath 'Sysmon64.exe'
        Set-Content -LiteralPath $exe -Value 'synthetic exe' -Encoding ASCII
        $exeHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        $binary = Get-VerifiedSysmonBinary -StagingDirectory $script:Staging -InstallerPath $exe -ExpectedSha256 $exeHash -DownloadUri 'https://download.example.com/Sysmon.zip' -Confirm:$false
        $binary | Should -Be (Resolve-Path -LiteralPath $exe).ProviderPath
        Should -Invoke Invoke-WebRequest -Times 0
        Should -Invoke Get-AuthenticodeSignature -Times 1 -Exactly
    }

    It 'rejects a pre-staged file with the wrong hash' {
        { Get-VerifiedSysmonBinary -StagingDirectory $script:Staging -InstallerPath $script:Package -ExpectedSha256 ('B' * 64) -DownloadUri 'https://download.example.com/Sysmon.zip' -Confirm:$false } | Should -Throw '*SHA-256 mismatch*'
    }

    It 'throws when the pre-staged file does not exist' {
        { Get-VerifiedSysmonBinary -StagingDirectory $script:Staging -InstallerPath (Join-Path -Path $script:Work -ChildPath 'missing.zip') -DownloadUri 'https://download.example.com/Sysmon.zip' -Confirm:$false } | Should -Throw '*not found*'
    }

    It 'gives an offline hint when the download fails' {
        Mock Invoke-WebRequest { throw 'Unable to connect' }
        { Get-VerifiedSysmonBinary -StagingDirectory $script:Staging -DownloadUri 'https://download.example.com/Sysmon.zip' -Confirm:$false } | Should -Throw '*-InstallerPath*'
    }

    It 'does not download under -WhatIf' {
        Get-VerifiedSysmonBinary -StagingDirectory $script:Staging -DownloadUri 'https://download.example.com/Sysmon.zip' -WhatIf | Should -BeNullOrEmpty
        Should -Invoke Invoke-WebRequest -Times 0
    }
}

Describe 'Sysmon investigation configuration' {
    BeforeAll {
        [xml]$script:Base = Get-Content -LiteralPath $script:BaseConfig -Raw
    }

    It 'base configuration is well-formed XML with a schema version' {
        $script:Base.Sysmon.schemaversion | Should -Not -BeNullOrEmpty
    }

    It 'records every LSASS open regardless of source process' {
        $group = $script:Base.Sysmon.EventFiltering.RuleGroup | Where-Object { $_.GetAttribute('name') -eq 'ProcessAccess-LSASS' }
        $filter = $group.SelectSingleNode('ProcessAccess')
        $filter.GetAttribute('onmatch') | Should -Be 'include'
        @($filter.SelectNodes('TargetImage')).Count | Should -Be 1
        @($filter.SelectNodes('SourceImage')).Count | Should -Be 0
        @($filter.SelectNodes('GrantedAccess')).Count | Should -Be 0
        $filter.SelectSingleNode('TargetImage').InnerText | Should -Be '\lsass.exe'
    }

    It 'logs all <Tag> events with an empty exclude filter (an empty include would log nothing)' -ForEach @(
        @{ Tag = 'CreateRemoteThread' }, @{ Tag = 'ProcessTampering' }
    ) {
        $filter = $script:Base.SelectSingleNode("//EventFiltering/RuleGroup/$Tag")
        $filter.GetAttribute('onmatch') | Should -Be 'exclude'
        $filter.HasChildNodes | Should -BeFalse
    }

    It 'contains no blocking or file-delete rules (observe only)' {
        foreach ($tag in 'FileBlockExecutable', 'FileBlockShredding', 'FileDelete', 'ClipboardChange') {
            $script:Base.SelectNodes("//$tag").Count | Should -Be 0 -Because "$tag is out of scope"
        }
    }

    It 'removes empty watch groups when no watch values are given' {
        $config = Get-SysmonInvestigationConfig -BasePath $script:BaseConfig
        @($config.Sysmon.EventFiltering.RuleGroup | Where-Object { $_.GetAttribute('name') -like 'Watch*' }).Count | Should -Be 0
        foreach ($filter in $config.SelectNodes('//EventFiltering/RuleGroup/*')) {
            if ($filter.GetAttribute('onmatch') -eq 'include') {
                $filter.HasChildNodes | Should -BeTrue -Because "an empty include filter for $($filter.Name) would silently log nothing"
            }
        }
    }

    It 'adds host, IP and process watch rules' {
        $config = Get-SysmonInvestigationConfig -BasePath $script:BaseConfig -WatchHost 'dc01.corp.example.com' -WatchIPAddress '192.0.2.10', '2001:db8::10' -WatchProcessName 'agent.exe'
        $dns = $config.SelectSingleNode("//RuleGroup[@name='WatchDnsQuery']/DnsQuery")
        $dns.SelectSingleNode('QueryName').InnerText | Should -Be 'dc01.corp.example.com'
        $net = $config.SelectSingleNode("//RuleGroup[@name='WatchNetworkConnect']/NetworkConnect")
        @($net.SelectNodes('DestinationIp') | ForEach-Object InnerText) | Should -Be @('192.0.2.10', '2001:db8::10')
        @($net.SelectNodes('SourceIp')).Count | Should -Be 2
        $net.SelectSingleNode('DestinationHostname').GetAttribute('condition') | Should -Be 'contains'
        $proc = $config.SelectSingleNode("//RuleGroup[@name='WatchProcessCreate']/ProcessCreate")
        $proc.SelectSingleNode('Image').InnerText | Should -Be '\agent.exe'
        $proc.SelectSingleNode('ParentImage').GetAttribute('condition') | Should -Be 'end with'
    }

    It 'rejects an invalid IP address' {
        { Get-SysmonInvestigationConfig -BasePath $script:BaseConfig -WatchIPAddress '999.1.1.1' } | Should -Throw '*Not a valid IP*'
    }

    It 'throws when the base configuration is missing' {
        { Get-SysmonInvestigationConfig -BasePath (Join-Path -Path $TestDrive -ChildPath 'none.xml') } | Should -Throw '*not found*'
    }
}

Describe 'Invoke-NativeCommand' {
    It 'returns exit code and merged output without raising NativeCommandError' -Skip:(-not (Test-Path -LiteralPath '/bin/sh')) {
        $ErrorActionPreference = 'Stop'
        $result = Invoke-NativeCommand -FilePath '/bin/sh' -ArgumentList @('-c', 'echo banner-on-stdout; echo banner-on-stderr 1>&2; exit 3')
        $result.ExitCode | Should -Be 3
        $result.Output | Should -Match 'banner-on-stdout'
        $result.Output | Should -Match 'banner-on-stderr'
    }
}

Describe 'Get-ServiceBinaryPath' {
    It 'strips quotes and arguments from <PathName>' -ForEach @(
        @{ PathName = '"C:\Program Files\Example\Sysmon64.exe" -x'; Expected = 'C:\Program Files\Example\Sysmon64.exe' },
        @{ PathName = 'C:\Windows\Sysmon64.exe'; Expected = 'C:\Windows\Sysmon64.exe' }
    ) {
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $PathName } }
        Get-ServiceBinaryPath -Name 'Sysmon64' | Should -Be $Expected
    }
}

Describe 'Set-EventLogMinimumSize' {
    BeforeEach {
        Mock Invoke-NativeCommand { [pscustomobject]@{ ExitCode = 0; Output = '' } }
    }
    It 'raises a log that is too small' {
        Mock Get-WinEvent -ParameterFilter { $ListLog } { [pscustomobject]@{ LogName = 'Security'; IsEnabled = $true; MaximumSizeInBytes = 20MB } }
        Set-EventLogMinimumSize -LogName 'Security' -MinimumBytes 256MB -Confirm:$false
        Should -Invoke Invoke-NativeCommand -Times 1 -Exactly -ParameterFilter { $ArgumentList -contains "/ms:$(256MB)" }
    }
    It 'never shrinks a larger log' {
        Mock Get-WinEvent -ParameterFilter { $ListLog } { [pscustomobject]@{ LogName = 'Security'; IsEnabled = $true; MaximumSizeInBytes = 1GB } }
        Set-EventLogMinimumSize -LogName 'Security' -MinimumBytes 256MB -Confirm:$false
        Should -Invoke Invoke-NativeCommand -Times 0
    }
    It 'enables a disabled operational log when asked' {
        Mock Get-WinEvent -ParameterFilter { $ListLog } { [pscustomobject]@{ LogName = 'Microsoft-Windows-WinRM/Operational'; IsEnabled = $false; MaximumSizeInBytes = 1GB } }
        Set-EventLogMinimumSize -LogName 'Microsoft-Windows-WinRM/Operational' -MinimumBytes 64MB -Enable -Confirm:$false
        Should -Invoke Invoke-NativeCommand -Times 1 -Exactly -ParameterFilter { $ArgumentList -contains '/e:true' }
    }
    It 'skips a log that does not exist' {
        Mock Get-WinEvent -ParameterFilter { $ListLog } { }
        Set-EventLogMinimumSize -LogName 'Microsoft-Windows-Missing/Operational' -MinimumBytes 64MB -Enable -Confirm:$false
        Should -Invoke Invoke-NativeCommand -Times 0
    }
}

Describe 'Set-RegistryValue' {
    BeforeEach {
        Mock Test-Path { $true }
        Mock New-Item { }
        Mock New-ItemProperty { }
    }
    It 'does not rewrite a value that is already set' {
        Mock Get-ItemProperty { [pscustomobject]@{ ProcessCreationIncludeCmdLine_Enabled = 1 } }
        Set-RegistryValue -Path 'HKLM:\SOFTWARE\Example' -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Confirm:$false
        Should -Invoke New-ItemProperty -Times 0
    }
    It 'sets a value that differs and logs before and after' {
        Mock Get-ItemProperty { [pscustomobject]@{ ProcessCreationIncludeCmdLine_Enabled = 0 } }
        $log = Join-Path -Path $TestDrive -ChildPath 'registry.csv'
        Set-RegistryValue -Path 'HKLM:\SOFTWARE\Example' -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -ActionLogPath $log -Confirm:$false
        Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter { $Value -eq 1 -and $PropertyType -eq 'DWord' }
        $row = Import-Csv -LiteralPath $log | Select-Object -Last 1
        $row.Before | Should -Be '0'
        $row.After | Should -Be '1'
    }
    It 'records an absent previous value for a new string value named *' {
        Mock Get-ItemProperty { [pscustomobject]@{ OtherValue = 'x' } }
        $log = Join-Path -Path $TestDrive -ChildPath 'registry-string.csv'
        Set-RegistryValue -Path 'HKLM:\SOFTWARE\Example\ModuleNames' -Name '*' -Value '*' -PropertyType String -ActionLogPath $log -Confirm:$false
        Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq '*' -and $PropertyType -eq 'String' }
        (Import-Csv -LiteralPath $log | Select-Object -Last 1).Before | Should -Be '<absent>'
    }
    It 'changes nothing under -WhatIf' {
        Mock Get-ItemProperty { [pscustomobject]@{ ProcessCreationIncludeCmdLine_Enabled = 0 } }
        Set-RegistryValue -Path 'HKLM:\SOFTWARE\Example' -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -WhatIf
        Should -Invoke New-ItemProperty -Times 0
    }
}

Describe 'Test-SignerOrganization' {
    It 'accepts the exact organization RDN' {
        Test-SignerOrganization -Subject $script:MicrosoftSubject -Organization 'Microsoft Corporation' | Should -BeTrue
    }
    It 'rejects <Subject>' -ForEach @(
        @{ Subject = 'CN=Example, O=Microsoft Corporation Ltd, C=US' },
        @{ Subject = 'CN=Example, O=Not Microsoft Corporation, C=US' },
        @{ Subject = 'CN=Microsoft Corporation, O=Example Ltd' },
        @{ Subject = '' }
    ) {
        Test-SignerOrganization -Subject $Subject -Organization 'Microsoft Corporation' | Should -BeFalse
    }
    It 'makes Test-SysmonSignature reject a look-alike organization' {
        Mock Get-AuthenticodeSignature { Get-FakeSignature -Subject 'CN=Example, O=Microsoft Corporation Ltd, C=US' }
        { Test-SysmonSignature -Path 'Sysmon64.exe' } | Should -Throw '*unexpected publisher*'
    }
}

Describe 'Get-AuditPolicySetting' {
    It 'reads the inclusion setting by column position' {
        Mock Invoke-NativeCommand {
            [pscustomobject]@{ ExitCode = 0; Output = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting`r`nTESTHOST,System,Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,`r`n" }
        }
        Get-AuditPolicySetting -SubcategoryGuid '{0CCE922B-69AE-11D9-BED3-505054503030}' | Should -Be 'No Auditing'
        Should -Invoke Invoke-NativeCommand -ParameterFilter { $FilePath -eq 'auditpol.exe' -and $ArgumentList[0] -eq '/get' -and $ArgumentList -contains '/r' }
    }
    It 'returns Unknown when auditpol fails' {
        Mock Invoke-NativeCommand { [pscustomobject]@{ ExitCode = 5; Output = 'Access denied' } }
        Get-AuditPolicySetting -SubcategoryGuid '{0CCE922B-69AE-11D9-BED3-505054503030}' | Should -Be 'Unknown'
    }
}

Describe 'Backup-SysmonConfiguration' {
    BeforeEach {
        $script:BackupDir = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
        Mock Invoke-NativeCommand -ParameterFilter { $ArgumentList -contains '-c' } { [pscustomobject]@{ ExitCode = 0; Output = "Current configuration:`n - Driver name: ExampleDrv`n - HashingAlgorithms: SHA256" } }
        Mock Invoke-NativeCommand -ParameterFilter { $FilePath -eq 'reg.exe' } { [pscustomobject]@{ ExitCode = 0; Output = 'The operation completed successfully.' } }
    }
    It 'writes a time-stamped dump and exports the driver parameters named in the dump' {
        $log = Join-Path -Path $TestDrive -ChildPath 'backup-actions.csv'
        $backup = Backup-SysmonConfiguration -SysmonPath 'C:\Example\Sysmon64.exe' -BackupDirectory $script:BackupDir -Stamp '20260131-140000' -ActionLogPath $log -Confirm:$false
        $backup.DumpFile | Should -Be (Join-Path -Path $script:BackupDir -ChildPath 'sysmon-config-before-20260131-140000.txt')
        $backup.DumpFile | Should -FileContentMatch 'Driver name: ExampleDrv'
        $backup.RegistryFile | Should -BeLike '*sysmon-config-before-20260131-140000.reg'
        Should -Invoke Invoke-NativeCommand -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq 'reg.exe' -and $ArgumentList[0] -eq 'export' -and $ArgumentList[1] -eq 'HKLM\SYSTEM\CurrentControlSet\Services\ExampleDrv\Parameters' -and $ArgumentList -contains '/y'
        }
        $row = Import-Csv -LiteralPath $log | Where-Object Step -EQ 'SysmonConfigBackup'
        $row.After | Should -Be $backup.RegistryFile
    }
    It 'throws when the active configuration cannot be read' {
        Mock Invoke-NativeCommand -ParameterFilter { $ArgumentList -contains '-c' } { [pscustomobject]@{ ExitCode = 1; Output = 'error' } }
        { Backup-SysmonConfiguration -SysmonPath 'C:\Example\Sysmon64.exe' -BackupDirectory $script:BackupDir -Stamp 'x' -Confirm:$false } | Should -Throw '*not changed*'
    }
    It 'throws when the registry export fails' {
        Mock Invoke-NativeCommand -ParameterFilter { $FilePath -eq 'reg.exe' } { [pscustomobject]@{ ExitCode = 1; Output = 'error' } }
        { Backup-SysmonConfiguration -SysmonPath 'C:\Example\Sysmon64.exe' -BackupDirectory $script:BackupDir -Stamp 'x' -Confirm:$false } | Should -Throw '*not changed*'
    }
    It 'does nothing under -WhatIf' {
        Backup-SysmonConfiguration -SysmonPath 'C:\Example\Sysmon64.exe' -BackupDirectory $script:BackupDir -Stamp 'x' -WhatIf | Should -BeNullOrEmpty
        Should -Invoke Invoke-NativeCommand -Times 0
        $script:BackupDir | Should -Not -Exist
    }
}

Describe 'Get-InstallDirectoryAclProblem' {
    BeforeAll {
        function Get-TestRule {
            <#
            .SYNOPSIS
                Returns an object shaped like the ACL data Assert-InstallDirectorySecure passes in.
            #>
            param([string]$Sid, [long]$Rights, [string]$Type = 'Allow')
            [pscustomobject]@{ IdentitySid = $Sid; AccessControlType = $Type; Rights = $Rights }
        }
        $script:FullControl = 0x1F01FF
        $script:ReadExecute = 0x1200A9
        $script:UsersSid = 'S-1-5-32-545'
    }

    It 'accepts a folder owned by Administrators with only SYSTEM and Administrators entries' {
        $rules = @((Get-TestRule -Sid 'S-1-5-18' -Rights $script:FullControl), (Get-TestRule -Sid 'S-1-5-32-544' -Rights $script:FullControl))
        @(Get-InstallDirectoryAclProblem -OwnerSid 'S-1-5-32-544' -Rule $rules).Count | Should -Be 0
    }

    It 'accepts read-only access for standard users' {
        $rules = @((Get-TestRule -Sid 'S-1-5-32-544' -Rights $script:FullControl), (Get-TestRule -Sid $script:UsersSid -Rights $script:ReadExecute))
        @(Get-InstallDirectoryAclProblem -OwnerSid 'S-1-5-18' -Rule $rules).Count | Should -Be 0
    }

    It 'rejects a folder owned by a standard user (pre-created under ProgramData)' {
        $problems = @(Get-InstallDirectoryAclProblem -OwnerSid 'S-1-5-21-1-2-3-1001' -Rule @((Get-TestRule -Sid 'S-1-5-32-544' -Rights $script:FullControl)))
        $problems.Count | Should -Be 1
        $problems[0] | Should -Match 'owner'
    }

    It 'rejects the inherited ProgramData entry that lets standard users add files' {
        $rules = @((Get-TestRule -Sid 'S-1-5-32-544' -Rights $script:FullControl), (Get-TestRule -Sid $script:UsersSid -Rights 0x116))
        $problems = @(Get-InstallDirectoryAclProblem -OwnerSid 'S-1-5-32-544' -Rule $rules)
        $problems.Count | Should -Be 1
        $problems[0] | Should -Match ([regex]::Escape($script:UsersSid))
    }

    It 'rejects generic write access' {
        $rules = @((Get-TestRule -Sid 'S-1-1-0' -Rights 0x40000000))
        @(Get-InstallDirectoryAclProblem -OwnerSid 'S-1-5-32-544' -Rule $rules).Count | Should -Be 1
    }

    It 'ignores deny entries' {
        $rules = @((Get-TestRule -Sid $script:UsersSid -Rights $script:FullControl -Type 'Deny'))
        @(Get-InstallDirectoryAclProblem -OwnerSid 'S-1-5-32-544' -Rule $rules).Count | Should -Be 0
    }
}

Describe 'Invoke-SysmonInvestigationSetup' {
    BeforeEach {
        $script:InstallDir = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
        $script:NativeCalls = New-Object System.Collections.Generic.List[string]
        $script:AuditEnabled = @{}
        Mock Test-IsAdministrator { $true }
        Mock Get-AuthenticodeSignature { Get-FakeSignature }
        Mock Invoke-WebRequest { throw 'network must not be used in tests' }
        Mock Invoke-NativeCommand {
            $script:NativeCalls.Add(('{0} {1}' -f (Split-Path -Path $FilePath -Leaf), ($ArgumentList -join ' ')))
            [pscustomobject]@{ ExitCode = 0; Output = "Configuration file validated.`n - Driver name: SysmonDrv" }
        }
        Mock Invoke-NativeCommand -ParameterFilter { $FilePath -eq 'auditpol.exe' } {
            $script:NativeCalls.Add('auditpol.exe ' + ($ArgumentList -join ' '))
            $guid = [string]($ArgumentList | Where-Object { $_ -like '/subcategory:*' } | Select-Object -First 1)
            $guid = $guid -replace '^/subcategory:', ''
            switch ($ArgumentList[0]) {
                '/get' {
                    $setting = if ($script:AuditEnabled[$guid]) { 'Success' } else { 'No Auditing' }
                    [pscustomobject]@{ ExitCode = 0; Output = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting`nTESTHOST,System,Example,$guid,$setting," }
                }
                '/set' {
                    $script:AuditEnabled[$guid] = $true
                    [pscustomobject]@{ ExitCode = 0; Output = 'The command was successfully executed.' }
                }
                default { [pscustomobject]@{ ExitCode = 0; Output = 'The command was successfully executed.' } }
            }
        }
        Mock Get-WinEvent -ParameterFilter { $ListLog } { [pscustomobject]@{ LogName = $ListLog[0]; IsEnabled = $true; MaximumSizeInBytes = 2GB } }
        Mock Set-RegistryValue { }
        # ACL handling is Windows-only; it has its own tests below.
        Mock New-SecureInstallDirectory { New-Item -Path $Path -ItemType Directory -Force | Out-Null }
        Mock Assert-InstallDirectorySecure { }
        $script:Common = @{
            InstallDirectory = $script:InstallDir
            DownloadUri      = 'https://download.example.com/Sysmon.zip'
            BaseConfigPath   = $script:BaseConfig
        }
        $script:Installed = Join-Path -Path $TestDrive -ChildPath 'Sysmon64.exe'
        Set-Content -LiteralPath $script:Installed -Value 'synthetic' -Encoding ASCII
    }

    It 'refuses a new installation without -AcceptEula' {
        Mock Get-Service { $null }
        { Invoke-SysmonInvestigationSetup @script:Common -Apply -Confirm:$false } | Should -Throw '*-AcceptEula*'
        Should -Invoke Invoke-NativeCommand -Times 0
    }

    It 'refuses to run unelevated' {
        Mock Test-IsAdministrator { $false }
        { Invoke-SysmonInvestigationSetup @script:Common -AcceptEula -Apply -Confirm:$false } | Should -Throw '*elevated*'
    }

    It 'previews without -Apply and changes nothing' {
        Mock Get-Service { $null }
        $result = Invoke-SysmonInvestigationSetup @script:Common -AcceptEula -WarningAction SilentlyContinue
        $result.WhatIf | Should -BeTrue
        Should -Invoke Invoke-WebRequest -Times 0
        @($script:NativeCalls | Where-Object { $_ -notmatch ' /get ' }).Count | Should -Be 0
        $script:InstallDir | Should -Not -Exist
    }

    It 'changes nothing under -Apply -WhatIf (current audit values are only read)' {
        Mock Get-Service { $null }
        $result = Invoke-SysmonInvestigationSetup @script:Common -AcceptEula -Apply -WhatIf
        $result.Mode | Should -Be 'Install'
        $result.WhatIf | Should -BeTrue
        Should -Invoke Invoke-WebRequest -Times 0
        @($script:NativeCalls | Where-Object { $_ -notmatch ' /get ' }).Count | Should -Be 0
        $script:InstallDir | Should -Not -Exist
    }

    It 'installs from a pre-staged package with verification, audit settings and -accepteula' {
        Mock Get-Service { $null }
        $package = Build-FakeSysmonPackage -Directory $TestDrive
        $hash = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash
        $log = Join-Path -Path $TestDrive -ChildPath 'actions.csv'
        $result = Invoke-SysmonInvestigationSetup @script:Common -InstallerPath $package -ExpectedSha256 $hash -AcceptEula -WatchHost 'dc01.corp.example.com' -LogPath $log -Apply -Confirm:$false
        $result.Mode | Should -Be 'Install'
        $result.ConfigBackup | Should -BeNullOrEmpty
        Should -Invoke Invoke-WebRequest -Times 0
        Should -Invoke Invoke-NativeCommand -Times 1 -Exactly -ParameterFilter { $ArgumentList[0] -eq '-accepteula' -and $ArgumentList[1] -eq '-i' }
        Should -Invoke Invoke-NativeCommand -Times 2 -Exactly -ParameterFilter { $FilePath -eq 'auditpol.exe' -and $ArgumentList[0] -eq '/set' }
        Should -Invoke Set-RegistryValue -Times 1 -Exactly -ParameterFilter { $Name -eq 'ProcessCreationIncludeCmdLine_Enabled' -and $Value -eq 1 }
        [xml]$written = Get-Content -LiteralPath $result.ConfigPath -Raw
        $written.SelectSingleNode("//RuleGroup[@name='WatchDnsQuery']/DnsQuery/QueryName").InnerText | Should -Be 'dc01.corp.example.com'
        $rows = @(Import-Csv -LiteralPath $log)
        ($rows | Where-Object Step -EQ 'HashCheck').Result | Should -Be 'Verified'
        @($rows | Where-Object Step -EQ 'SignatureCheck').Count | Should -BeGreaterThan 0
        ($rows | Where-Object Step -EQ 'SysmonInstall').Before | Should -Be 'NotInstalled'
    }

    It 'backs up the audit policy and records previous subcategory values before changing them' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        $log = Join-Path -Path $TestDrive -ChildPath 'audit-actions.csv'
        $result = Invoke-SysmonInvestigationSetup @script:Common -LogPath $log -Apply -Confirm:$false
        $result.AuditBackup | Should -BeLike (Join-Path -Path $script:InstallDir -ChildPath 'backup/auditpol-before-*.csv').Replace('/', [IO.Path]::DirectorySeparatorChar)
        $backupIndex = $script:NativeCalls.FindIndex({ param($c) $c -like 'auditpol.exe /backup*' })
        $firstSet = $script:NativeCalls.FindIndex({ param($c) $c -like 'auditpol.exe /set*' })
        $backupIndex | Should -BeGreaterOrEqual 0
        $backupIndex | Should -BeLessThan $firstSet
        $rows = @(Import-Csv -LiteralPath $log | Where-Object Step -EQ 'AuditPolicy')
        $rows.Count | Should -Be 2
        foreach ($row in $rows) {
            $row.Before | Should -Be 'No Auditing'
            $row.After | Should -Be 'Success'
            $row.Result | Should -Be 'Changed'
        }
        (Import-Csv -LiteralPath $log | Where-Object Step -EQ 'AuditPolicyBackup').After | Should -Be $result.AuditBackup
    }

    It 'does not change a subcategory that already audits success' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        $script:AuditEnabled['{0CCE922B-69AE-11D9-BED3-505054503030}'] = $true
        $script:AuditEnabled['{0CCE922C-69AE-11D9-BED3-505054503030}'] = $true
        $result = Invoke-SysmonInvestigationSetup @script:Common -Apply -Confirm:$false
        Should -Invoke Invoke-NativeCommand -Times 0 -ParameterFilter { $FilePath -eq 'auditpol.exe' -and $ArgumentList[0] -eq '/set' }
        @($result.Actions | Where-Object { $_.Step -eq 'AuditPolicy' -and $_.Result -eq 'AlreadySet' }).Count | Should -Be 2
    }

    It 'backs up the active Sysmon configuration before applying the new one with -c' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        $log = Join-Path -Path $TestDrive -ChildPath 'update-actions.csv'
        $result = Invoke-SysmonInvestigationSetup @script:Common -SkipAuditPolicy -LogPath $log -Apply -Confirm:$false
        $result.Mode | Should -Be 'Update'
        $result.ServiceStatus | Should -Be 'Running'
        $result.ConfigBackup | Should -BeLike '*sysmon-config-before-*.reg'
        Should -Invoke Invoke-WebRequest -Times 0
        Should -Invoke Get-AuthenticodeSignature -ParameterFilter { $FilePath -eq $script:Installed }
        $dumpIndex = $script:NativeCalls.FindIndex({ param($c) $c -eq 'Sysmon64.exe -c' })
        $exportIndex = $script:NativeCalls.FindIndex({ param($c) $c -like 'reg.exe export HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters *' })
        $applyIndex = $script:NativeCalls.FindIndex({ param($c) $c -like 'Sysmon64.exe -c *sysmon-investigation.xml' })
        $dumpIndex | Should -BeGreaterOrEqual 0
        $exportIndex | Should -BeGreaterThan $dumpIndex
        $applyIndex | Should -BeGreaterThan $exportIndex
        $dump = Get-ChildItem -LiteralPath (Join-Path -Path $script:InstallDir -ChildPath 'backup') -Filter 'sysmon-config-before-*.txt'
        @($dump).Count | Should -Be 1
        $rows = @(Import-Csv -LiteralPath $log)
        ($rows | Where-Object Step -EQ 'SysmonConfigBackup').After | Should -Be $result.ConfigBackup
        ($rows | Where-Object Step -EQ 'SysmonUpdate').Before | Should -Be $result.ConfigBackup
        Should -Invoke Invoke-NativeCommand -Times 0 -ParameterFilter { $FilePath -eq 'auditpol.exe' }
    }

    It 'does not apply a new configuration when the backup fails' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        Mock Invoke-NativeCommand -ParameterFilter { $FilePath -eq 'reg.exe' } { [pscustomobject]@{ ExitCode = 1; Output = 'ERROR: access denied' } }
        { Invoke-SysmonInvestigationSetup @script:Common -SkipAuditPolicy -Apply -Confirm:$false } | Should -Throw '*not changed*'
        Should -Invoke Invoke-NativeCommand -Times 0 -ParameterFilter { $ArgumentList.Count -eq 2 -and $ArgumentList[0] -eq '-c' }
        Join-Path -Path $script:InstallDir -ChildPath 'sysmon-investigation.xml' | Should -Not -Exist
    }

    It 'keeps a copy of an existing generated configuration file' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        New-Item -Path $script:InstallDir -ItemType Directory | Out-Null
        Set-Content -LiteralPath (Join-Path -Path $script:InstallDir -ChildPath 'sysmon-investigation.xml') -Value '<Sysmon previous="true" />' -Encoding ASCII
        $result = Invoke-SysmonInvestigationSetup @script:Common -SkipAuditPolicy -Apply -Confirm:$false
        $configRow = $result.Actions | Where-Object Step -EQ 'Config'
        $configRow.Before | Should -BeLike '*sysmon-investigation-before-*.xml'
        $configRow.Before | Should -FileContentMatch 'previous="true"'
    }

    It 'stops when the installed binary fails the signature check' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        Mock Get-AuthenticodeSignature { Get-FakeSignature -Status 'NotSigned' }
        { Invoke-SysmonInvestigationSetup @script:Common -Apply -Confirm:$false } | Should -Throw '*not valid*'
        Should -Invoke Invoke-NativeCommand -Times 0
    }

    It 'reports a failing Sysmon exit code and keeps its output' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        Mock Invoke-NativeCommand -ParameterFilter { $FilePath -eq $script:Installed -and $ArgumentList.Count -eq 2 } { [pscustomobject]@{ ExitCode = 1; Output = 'Error: invalid configuration' } }
        { Invoke-SysmonInvestigationSetup @script:Common -SkipAuditPolicy -Apply -Confirm:$false } | Should -Throw '*exit code 1*'
        Join-Path -Path $script:InstallDir -ChildPath 'sysmon-update-output.txt' | Should -FileContentMatch 'invalid configuration'
    }

    It 'creates a missing install folder through the protected-folder helper' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        $null = Invoke-SysmonInvestigationSetup @script:Common -SkipAuditPolicy -Apply -Confirm:$false
        Should -Invoke New-SecureInstallDirectory -Times 1 -Exactly -ParameterFilter { $Path -eq $script:InstallDir }
        Should -Invoke Assert-InstallDirectorySecure -Times 0
    }

    It 'refuses an existing install folder that is not protected and changes nothing' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        Mock Assert-InstallDirectorySecure { throw "Install folder '$Path' is not protected" }
        New-Item -Path $script:InstallDir -ItemType Directory | Out-Null
        { Invoke-SysmonInvestigationSetup @script:Common -Apply -Confirm:$false } | Should -Throw '*not protected*'
        Should -Invoke New-SecureInstallDirectory -Times 0
        Should -Invoke Invoke-NativeCommand -Times 0
        Join-Path -Path $script:InstallDir -ChildPath 'sysmon-investigation.xml' | Should -Not -Exist
    }

    It 're-verifies the binary signature immediately before running it' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        $null = Invoke-SysmonInvestigationSetup @script:Common -SkipAuditPolicy -Apply -Confirm:$false
        Should -Invoke Get-AuthenticodeSignature -Times 2 -Exactly -ParameterFilter { $FilePath -eq $script:Installed }
    }

    It 'refuses to apply a configuration file that changed after it was written' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = $script:Installed } }
        # Set-RegistryValue runs between writing the config and applying it: simulate tampering there.
        Mock Set-RegistryValue { Add-Content -LiteralPath (Join-Path -Path $script:InstallDir -ChildPath 'sysmon-investigation.xml') -Value '<!-- tampered -->' }
        { Invoke-SysmonInvestigationSetup @script:Common -Apply -Confirm:$false } | Should -Throw '*changed after it was written*'
        Should -Invoke Invoke-NativeCommand -Times 0 -ParameterFilter { $ArgumentList.Count -eq 2 -and $ArgumentList[0] -eq '-c' -and $ArgumentList[1] -like '*sysmon-investigation.xml' }
    }
}
