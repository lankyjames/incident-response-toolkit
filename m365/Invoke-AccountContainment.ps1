#Requires -Version 5.1
<#
.SYNOPSIS
    Contains a compromised Microsoft 365 / hybrid account: revoke sessions, block mobile
    mail protocols, block sign-in, and reset the on-premises password twice.
    Preview by default; changes require -Apply.

.DESCRIPTION
    Select the containment actions with switches. Without -Apply the script reads the
    current state and prints the plan. With -Apply each action goes through
    ShouldProcess (-WhatIf and -Confirm work) and before and after values are logged.

    Actions:
      -RevokeSessions        Revoke-MgUserSignInSession (invalidates refresh tokens and
                             browser sessions; the user must sign in again).
      -BlockMobileMail       Set-CASMailbox -ActiveSyncEnabled $false -OutlookMobileEnabled $false.
                             Leaves OWA and Outlook desktop working.
      -BlockSignIn           Cloud-only accounts: Update-MgUser -AccountEnabled:$false.
                             Synced accounts: Disable-ADAccount (on-premises AD is the
                             source of authority; a cloud change would be overwritten).
      -ResetOnPremPassword   Set-ADAccountPassword -Reset twice (a temporary password,
                             then the final one), as recommended for synced accounts.
                             Passwords are taken as SecureString or prompted for; they
                             are never written to the log.

    This script does not connect to services. Connect first:
      Connect-MgGraph -Scopes 'User.ReadWrite.All','User.RevokeSessions.All'
      Connect-ExchangeOnline

    Containment is the start, not the end: also review MFA methods, OAuth consents,
    inbox rules (Get-MailboxPersistenceReport.ps1) and the sign-in logs. See
    docs/m365-account-compromise-runbook.md.

.PARAMETER UserPrincipalName
    The account to contain.

.PARAMETER ADIdentity
    On-premises AD identity (sAMAccountName or distinguished name). Required for
    -ResetOnPremPassword, and for -BlockSignIn on synced accounts.

.PARAMETER RevokeSessions
    Revoke all refresh tokens and sessions.

.PARAMETER BlockMobileMail
    Disable Exchange ActiveSync and Outlook mobile for the mailbox.

.PARAMETER BlockSignIn
    Disable the account (cloud or on-premises, depending on where it is mastered).

.PARAMETER ResetOnPremPassword
    Reset the on-premises AD password twice.

.PARAMETER TemporaryPassword
    First (temporary) password for -ResetOnPremPassword. Prompted for when omitted.

.PARAMETER NewPassword
    Final password for -ResetOnPremPassword. Prompted for when omitted.

.PARAMETER Apply
    Make the changes. Without it the script runs in preview mode.

.PARAMETER LogPath
    Optional CSV file that receives one row per action with before and after values.

.EXAMPLE
    .\Invoke-AccountContainment.ps1 -UserPrincipalName alex.example@contoso.com -RevokeSessions -BlockMobileMail

    Preview of the plan with current values.

.EXAMPLE
    .\Invoke-AccountContainment.ps1 -UserPrincipalName alex.example@contoso.com -ADIdentity aexample `
        -RevokeSessions -BlockMobileMail -ResetOnPremPassword -Apply -LogPath .\containment.csv

.NOTES
    Modules: Microsoft.Graph.Users and Microsoft.Graph.Users.Actions (sessions, cloud
    sign-in), ExchangeOnlineManagement (mobile mail), ActiveDirectory (on-premises
    actions). Only the modules for the selected actions are needed.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string]$UserPrincipalName,

    [string]$ADIdentity,

    [switch]$RevokeSessions,

    [switch]$BlockMobileMail,

    [switch]$BlockSignIn,

    [switch]$ResetOnPremPassword,

    [securestring]$TemporaryPassword,

    [securestring]$NewPassword,

    [switch]$Apply,

    [string]$LogPath
)

Set-StrictMode -Version Latest

function Write-ActionRow {
    <#
    .SYNOPSIS
        Emits an action row and appends it to the CSV log when a path is given.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$Target,
        [string]$Before,
        [string]$After,
        [Parameter(Mandatory)][string]$Status,
        [string]$Path
    )
    $row = [pscustomobject]@{
        Time   = (Get-Date).ToString('s')
        Action = $Action
        Target = $Target
        Before = $Before
        After  = $After
        Status = $Status
    }
    if ($Path) {
        $row | Export-Csv -LiteralPath $Path -Append -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    }
    $row
}

function Assert-CommandAvailable {
    <#
    .SYNOPSIS
        Throws a helpful error when a required cmdlet is not available.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Name,
        [Parameter(Mandatory)][string]$Module
    )
    foreach ($command in $Name) {
        if (-not (Get-Command -Name $command -ErrorAction SilentlyContinue)) {
            throw "$command is not available. Install/import $Module and connect before running this action."
        }
    }
}

function Format-CasState {
    <#
    .SYNOPSIS
        Formats the mobile mail protocol settings of a CAS mailbox.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$CasMailbox
    )
    'ActiveSyncEnabled={0}; OutlookMobileEnabled={1}' -f $CasMailbox.ActiveSyncEnabled, $CasMailbox.OutlookMobileEnabled
}

function Read-ResetPassword {
    <#
    .SYNOPSIS
        Returns the supplied SecureString or prompts for one.
    #>
    [CmdletBinding()]
    param(
        [securestring]$Value,
        [Parameter(Mandatory)][string]$Prompt
    )
    if ($Value) {
        return $Value
    }
    return (Read-Host -Prompt $Prompt -AsSecureString)
}

function Invoke-AccountContainment {
    <#
    .SYNOPSIS
        Main workflow. See the script help for parameter descriptions.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string]$UserPrincipalName,
        [string]$ADIdentity,
        [switch]$RevokeSessions,
        [switch]$BlockMobileMail,
        [switch]$BlockSignIn,
        [switch]$ResetOnPremPassword,
        [securestring]$TemporaryPassword,
        [securestring]$NewPassword,
        [switch]$Apply,
        [string]$LogPath
    )
    $ErrorActionPreference = 'Stop'
    if (-not ($RevokeSessions -or $BlockMobileMail -or $BlockSignIn -or $ResetOnPremPassword)) {
        throw 'No action selected. Use -RevokeSessions, -BlockMobileMail, -BlockSignIn and/or -ResetOnPremPassword.'
    }
    if ($ResetOnPremPassword -and -not $ADIdentity) {
        throw '-ResetOnPremPassword requires -ADIdentity.'
    }
    if (-not $Apply) {
        Write-Warning 'Preview mode: no changes will be made. Re-run with -Apply to make the changes.'
    }

    if ($RevokeSessions) {
        Assert-CommandAvailable -Name 'Revoke-MgUserSignInSession' -Module 'Microsoft.Graph.Users.Actions'
        if (-not $Apply) {
            Write-ActionRow -Action 'RevokeSessions' -Target $UserPrincipalName -After 'All refresh tokens revoked' -Status 'Planned' -Path $LogPath
        }
        elseif ($PSCmdlet.ShouldProcess($UserPrincipalName, 'Revoke all sign-in sessions')) {
            try {
                Revoke-MgUserSignInSession -UserId $UserPrincipalName -ErrorAction Stop | Out-Null
                Write-ActionRow -Action 'RevokeSessions' -Target $UserPrincipalName -After ('Revoked at {0:s}' -f (Get-Date)) -Status 'Applied' -Path $LogPath
            }
            catch {
                Write-ActionRow -Action 'RevokeSessions' -Target $UserPrincipalName -Status ("Failed: {0}" -f $_.Exception.Message) -Path $LogPath
            }
        }
    }

    if ($BlockMobileMail) {
        Assert-CommandAvailable -Name 'Get-CASMailbox', 'Set-CASMailbox' -Module 'ExchangeOnlineManagement'
        $cas = Get-CASMailbox -Identity $UserPrincipalName -ErrorAction Stop
        $before = Format-CasState -CasMailbox $cas
        $planned = 'ActiveSyncEnabled=False; OutlookMobileEnabled=False'
        if (-not $cas.ActiveSyncEnabled -and -not $cas.OutlookMobileEnabled) {
            Write-ActionRow -Action 'BlockMobileMail' -Target $UserPrincipalName -Before $before -After $before -Status 'AlreadyBlocked' -Path $LogPath
        }
        elseif (-not $Apply) {
            Write-ActionRow -Action 'BlockMobileMail' -Target $UserPrincipalName -Before $before -After $planned -Status 'Planned' -Path $LogPath
        }
        elseif ($PSCmdlet.ShouldProcess($UserPrincipalName, 'Disable ActiveSync and Outlook mobile')) {
            try {
                Set-CASMailbox -Identity $UserPrincipalName -ActiveSyncEnabled $false -OutlookMobileEnabled $false -ErrorAction Stop
                $after = Format-CasState -CasMailbox (Get-CASMailbox -Identity $UserPrincipalName -ErrorAction Stop)
                Write-ActionRow -Action 'BlockMobileMail' -Target $UserPrincipalName -Before $before -After $after -Status 'Applied' -Path $LogPath
            }
            catch {
                Write-ActionRow -Action 'BlockMobileMail' -Target $UserPrincipalName -Before $before -Status ("Failed: {0}" -f $_.Exception.Message) -Path $LogPath
            }
        }
    }

    if ($BlockSignIn) {
        Assert-CommandAvailable -Name 'Get-MgUser' -Module 'Microsoft.Graph.Users'
        $user = Get-MgUser -UserId $UserPrincipalName -Property 'AccountEnabled', 'OnPremisesSyncEnabled' -ErrorAction Stop
        if ($user.OnPremisesSyncEnabled) {
            if (-not $ADIdentity) {
                throw 'The account is synchronized from on-premises AD. Supply -ADIdentity so it can be disabled at the source.'
            }
            Assert-CommandAvailable -Name 'Get-ADUser', 'Disable-ADAccount' -Module 'ActiveDirectory'
            $adUser = Get-ADUser -Identity $ADIdentity -Properties Enabled -ErrorAction Stop
            $before = "AD Enabled=$($adUser.Enabled)"
            if (-not $adUser.Enabled) {
                Write-ActionRow -Action 'BlockSignIn(AD)' -Target $ADIdentity -Before $before -After $before -Status 'AlreadyDisabled' -Path $LogPath
            }
            elseif (-not $Apply) {
                Write-ActionRow -Action 'BlockSignIn(AD)' -Target $ADIdentity -Before $before -After 'AD Enabled=False' -Status 'Planned' -Path $LogPath
            }
            elseif ($PSCmdlet.ShouldProcess($ADIdentity, 'Disable on-premises AD account')) {
                try {
                    Disable-ADAccount -Identity $ADIdentity -Confirm:$false -ErrorAction Stop
                    $after = 'AD Enabled={0}' -f (Get-ADUser -Identity $ADIdentity -Properties Enabled -ErrorAction Stop).Enabled
                    Write-ActionRow -Action 'BlockSignIn(AD)' -Target $ADIdentity -Before $before -After $after -Status 'Applied' -Path $LogPath
                }
                catch {
                    Write-ActionRow -Action 'BlockSignIn(AD)' -Target $ADIdentity -Before $before -Status ("Failed: {0}" -f $_.Exception.Message) -Path $LogPath
                }
            }
        }
        else {
            Assert-CommandAvailable -Name 'Update-MgUser' -Module 'Microsoft.Graph.Users'
            $before = "AccountEnabled=$($user.AccountEnabled)"
            if (-not $user.AccountEnabled) {
                Write-ActionRow -Action 'BlockSignIn(Cloud)' -Target $UserPrincipalName -Before $before -After $before -Status 'AlreadyDisabled' -Path $LogPath
            }
            elseif (-not $Apply) {
                Write-ActionRow -Action 'BlockSignIn(Cloud)' -Target $UserPrincipalName -Before $before -After 'AccountEnabled=False' -Status 'Planned' -Path $LogPath
            }
            elseif ($PSCmdlet.ShouldProcess($UserPrincipalName, 'Block cloud sign-in')) {
                try {
                    Update-MgUser -UserId $UserPrincipalName -AccountEnabled:$false -ErrorAction Stop
                    $after = 'AccountEnabled={0}' -f (Get-MgUser -UserId $UserPrincipalName -Property 'AccountEnabled' -ErrorAction Stop).AccountEnabled
                    Write-ActionRow -Action 'BlockSignIn(Cloud)' -Target $UserPrincipalName -Before $before -After $after -Status 'Applied' -Path $LogPath
                }
                catch {
                    Write-ActionRow -Action 'BlockSignIn(Cloud)' -Target $UserPrincipalName -Before $before -Status ("Failed: {0}" -f $_.Exception.Message) -Path $LogPath
                }
            }
        }
    }

    if ($ResetOnPremPassword) {
        Assert-CommandAvailable -Name 'Get-ADUser', 'Set-ADAccountPassword' -Module 'ActiveDirectory'
        $adUser = Get-ADUser -Identity $ADIdentity -Properties PasswordLastSet -ErrorAction Stop
        $before = "PasswordLastSet=$($adUser.PasswordLastSet)"
        if (-not $Apply) {
            Write-ActionRow -Action 'ResetOnPremPassword' -Target $ADIdentity -Before $before -After 'Reset twice' -Status 'Planned' -Path $LogPath
        }
        elseif ($PSCmdlet.ShouldProcess($ADIdentity, 'Reset on-premises password twice')) {
            try {
                $first = Read-ResetPassword -Value $TemporaryPassword -Prompt 'Temporary password (first reset)'
                $second = Read-ResetPassword -Value $NewPassword -Prompt 'Final password (second reset)'
                Set-ADAccountPassword -Identity $ADIdentity -Reset -NewPassword $first -ErrorAction Stop
                Set-ADAccountPassword -Identity $ADIdentity -Reset -NewPassword $second -ErrorAction Stop
                $after = 'PasswordLastSet={0}' -f (Get-ADUser -Identity $ADIdentity -Properties PasswordLastSet -ErrorAction Stop).PasswordLastSet
                Write-ActionRow -Action 'ResetOnPremPassword' -Target $ADIdentity -Before $before -After $after -Status 'Applied' -Path $LogPath
            }
            catch {
                Write-ActionRow -Action 'ResetOnPremPassword' -Target $ADIdentity -Before $before -Status ("Failed: {0}" -f $_.Exception.Message) -Path $LogPath
            }
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-AccountContainment -UserPrincipalName $UserPrincipalName -ADIdentity $ADIdentity `
            -RevokeSessions:$RevokeSessions -BlockMobileMail:$BlockMobileMail -BlockSignIn:$BlockSignIn `
            -ResetOnPremPassword:$ResetOnPremPassword -TemporaryPassword $TemporaryPassword -NewPassword $NewPassword `
            -Apply:$Apply -LogPath $LogPath
    }
    catch {
        Write-Error -Message ("Account containment failed: {0}" -f $_.Exception.Message) -ErrorAction Continue
        exit 1
    }
}
