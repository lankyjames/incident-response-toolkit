<#
.SYNOPSIS
    Stub definitions for cmdlets that are not available in the Linux test container
    (Windows-only cmdlets and the Exchange Online, Microsoft Graph and ActiveDirectory
    modules). Tests replace them with Pester mocks. A stub is defined only when the
    real command is absent, so the tests also run on Windows.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Scope = 'Function', Target = '*', Justification = 'Stubs exist only so Pester can mock them; parameters define the mocked signature.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Scope = 'Function', Target = '*', Justification = 'Stubs are defined only when the built-in cmdlet is absent (non-Windows test container).')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Scope = 'Function', Target = '*', Justification = 'Stubs never change state; they are replaced by mocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '', Scope = 'Function', Target = '*', Justification = 'Stubs declare SupportsShouldProcess only so callers can pass -Confirm/-WhatIf like the real cmdlets.')]
param()

# Each stub is defined only when the real command is missing.
if (-not (Get-Command -Name 'Get-WinEvent' -ErrorAction SilentlyContinue)) {
    function script:Get-WinEvent { [CmdletBinding()] param([string[]]$ListLog, [hashtable[]]$FilterHashtable, [int]$MaxEvents, [string[]]$LogName) }
}
if (-not (Get-Command -Name 'Get-Service' -ErrorAction SilentlyContinue)) {
    function script:Get-Service { [CmdletBinding()] param([string[]]$Name) }
}
if (-not (Get-Command -Name 'Get-CimInstance' -ErrorAction SilentlyContinue)) {
    function script:Get-CimInstance { [CmdletBinding()] param([string]$ClassName, [string]$Filter) }
}
if (-not (Get-Command -Name 'Get-AuthenticodeSignature' -ErrorAction SilentlyContinue)) {
    function script:Get-AuthenticodeSignature { [CmdletBinding()] param([string[]]$FilePath) }
}
if (-not (Get-Command -Name 'Get-InboxRule' -ErrorAction SilentlyContinue)) {
    function script:Get-InboxRule { [CmdletBinding()] param([string]$Mailbox, [string]$Identity, [switch]$IncludeHidden) }
}
if (-not (Get-Command -Name 'Disable-InboxRule' -ErrorAction SilentlyContinue)) {
    function script:Disable-InboxRule { [CmdletBinding(SupportsShouldProcess)] param([string]$Mailbox, [string]$Identity) }
}
if (-not (Get-Command -Name 'Get-Mailbox' -ErrorAction SilentlyContinue)) {
    function script:Get-Mailbox { [CmdletBinding()] param([string]$Identity) }
}
if (-not (Get-Command -Name 'Set-Mailbox' -ErrorAction SilentlyContinue)) {
    function script:Set-Mailbox { [CmdletBinding(SupportsShouldProcess)] param([string]$Identity, $ForwardingSmtpAddress, $ForwardingAddress, $DeliverToMailboxAndForward) }
}
if (-not (Get-Command -Name 'Get-AcceptedDomain' -ErrorAction SilentlyContinue)) {
    function script:Get-AcceptedDomain { [CmdletBinding()] param() }
}
if (-not (Get-Command -Name 'Get-CASMailbox' -ErrorAction SilentlyContinue)) {
    function script:Get-CASMailbox { [CmdletBinding()] param([string]$Identity) }
}
if (-not (Get-Command -Name 'Set-CASMailbox' -ErrorAction SilentlyContinue)) {
    function script:Set-CASMailbox { [CmdletBinding(SupportsShouldProcess)] param([string]$Identity, $ActiveSyncEnabled, $OutlookMobileEnabled) }
}
if (-not (Get-Command -Name 'Revoke-MgUserSignInSession' -ErrorAction SilentlyContinue)) {
    function script:Revoke-MgUserSignInSession { [CmdletBinding()] param([string]$UserId) }
}
if (-not (Get-Command -Name 'Get-MgUser' -ErrorAction SilentlyContinue)) {
    function script:Get-MgUser { [CmdletBinding()] param([string]$UserId, [string[]]$Property) }
}
if (-not (Get-Command -Name 'Update-MgUser' -ErrorAction SilentlyContinue)) {
    function script:Update-MgUser { [CmdletBinding(SupportsShouldProcess)] param([string]$UserId, [switch]$AccountEnabled) }
}
if (-not (Get-Command -Name 'Get-ADUser' -ErrorAction SilentlyContinue)) {
    function script:Get-ADUser { [CmdletBinding()] param($Identity, [string[]]$Properties) }
}
if (-not (Get-Command -Name 'Disable-ADAccount' -ErrorAction SilentlyContinue)) {
    function script:Disable-ADAccount { [CmdletBinding(SupportsShouldProcess)] param($Identity) }
}
if (-not (Get-Command -Name 'Set-ADAccountPassword' -ErrorAction SilentlyContinue)) {
    function script:Set-ADAccountPassword { [CmdletBinding(SupportsShouldProcess)] param($Identity, [switch]$Reset, [securestring]$NewPassword) }
}

function ConvertTo-TestSecureString {
    <#
    .SYNOPSIS
        Builds a SecureString from synthetic test text without ConvertTo-SecureString -AsPlainText.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Text)
    $secure = New-Object System.Security.SecureString
    foreach ($character in $Text.ToCharArray()) {
        $secure.AppendChar($character)
    }
    $secure.MakeReadOnly()
    return $secure
}

function Get-NoMatchingEventsError {
    <#
    .SYNOPSIS
        Returns the ErrorRecord Get-WinEvent raises when a filter matches no events.
    #>
    [CmdletBinding()]
    param()
    return [System.Management.Automation.ErrorRecord]::new(
        [System.Exception]::new('No events were found that match the specified selection criteria.'),
        'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand',
        [System.Management.Automation.ErrorCategory]::ObjectNotFound,
        $null)
}

function Import-SyntheticEvent {
    <#
    .SYNOPSIS
        Loads the synthetic EVTX-like CSV fixture and returns objects shaped like
        EventLogRecord (TimeCreated relative to a base time, Properties with Value).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][datetime]$BaseTime
    )
    foreach ($row in Import-Csv -LiteralPath $Path) {
        $properties = @()
        if ($row.PropertyValues) {
            $properties = @($row.PropertyValues -split ';' | ForEach-Object { [pscustomobject]@{ Value = $_ } })
        }
        [pscustomobject]@{
            TimeCreated      = $BaseTime.AddMinutes([double]$row.OffsetMinutes)
            LogName          = $row.LogName
            ProviderName     = $row.ProviderName
            Id               = [int]$row.Id
            LevelDisplayName = $row.Level
            MachineName      = $row.MachineName
            UserId           = $row.UserId
            RecordId         = [long]$row.RecordId
            Message          = ($row.Message -replace '\\n', "`n")
            Properties       = $properties
        }
    }
}
