#Requires -Version 5.1
<#
.SYNOPSIS
    Disables named inbox rules in a compromised mailbox and optionally clears mailbox
    forwarding. Preview by default; changes require -Apply.

.DESCRIPTION
    Rules are DISABLED, not deleted, so they remain available as evidence. Without
    -Apply the script only reports the current state and the planned change. With
    -Apply each change goes through ShouldProcess (so -WhatIf and -Confirm work) and the
    state is read again afterwards to log before and after values.

    Identify rules first with Get-MailboxPersistenceReport.ps1. Use the rule Identity
    when names are ambiguous (attackers often use names such as "." or "..").

.PARAMETER Mailbox
    Mailbox identity (UPN or primary SMTP address).

.PARAMETER RuleIdentity
    One or more inbox rule identities or names to disable.

.PARAMETER ClearMailboxForwarding
    Also clear ForwardingSmtpAddress and ForwardingAddress and set
    DeliverToMailboxAndForward to false.

.PARAMETER Apply
    Make the changes. Without it the script runs in preview mode.

.PARAMETER LogPath
    Optional CSV file that receives one row per action with before and after values.

.EXAMPLE
    .\Disable-SuspiciousInboxRule.ps1 -Mailbox alex.example@contoso.com -RuleIdentity '.'

    Preview: shows the rule and what would change.

.EXAMPLE
    .\Disable-SuspiciousInboxRule.ps1 -Mailbox alex.example@contoso.com -RuleIdentity '.', 'Move replies' -ClearMailboxForwarding -Apply -LogPath .\containment.csv

.NOTES
    Requires ExchangeOnlineManagement and an existing Connect-ExchangeOnline session
    with permission to manage the mailbox.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string]$Mailbox,

    [string[]]$RuleIdentity = @(),

    [switch]$ClearMailboxForwarding,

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

function Format-ForwardingState {
    <#
    .SYNOPSIS
        Formats mailbox forwarding properties as one string.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$MailboxObject
    )
    'ForwardingSmtpAddress={0}; ForwardingAddress={1}; DeliverToMailboxAndForward={2}' -f $MailboxObject.ForwardingSmtpAddress, $MailboxObject.ForwardingAddress, $MailboxObject.DeliverToMailboxAndForward
}

function Invoke-InboxRuleContainment {
    <#
    .SYNOPSIS
        Main workflow. See the script help for parameter descriptions.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string]$Mailbox,
        [string[]]$RuleIdentity = @(),
        [switch]$ClearMailboxForwarding,
        [switch]$Apply,
        [string]$LogPath
    )
    $ErrorActionPreference = 'Stop'
    if ($RuleIdentity.Count -eq 0 -and -not $ClearMailboxForwarding) {
        throw 'Nothing to do: specify -RuleIdentity and/or -ClearMailboxForwarding.'
    }
    if (-not $Apply) {
        Write-Warning 'Preview mode: no changes will be made. Re-run with -Apply to make the changes.'
    }

    foreach ($identity in $RuleIdentity) {
        try {
            $rule = Get-InboxRule -Mailbox $Mailbox -Identity $identity -ErrorAction Stop
        }
        catch {
            Write-ActionRow -Action 'DisableInboxRule' -Target $identity -Status ("NotFound: {0}" -f $_.Exception.Message) -Path $LogPath
            continue
        }
        $target = '{0} ({1})' -f $rule.Name, $rule.Identity
        $before = "Enabled=$($rule.Enabled)"
        if (-not $rule.Enabled) {
            Write-ActionRow -Action 'DisableInboxRule' -Target $target -Before $before -After $before -Status 'AlreadyDisabled' -Path $LogPath
            continue
        }
        if (-not $Apply) {
            Write-ActionRow -Action 'DisableInboxRule' -Target $target -Before $before -After 'Enabled=False' -Status 'Planned' -Path $LogPath
            continue
        }
        if ($PSCmdlet.ShouldProcess($target, "Disable inbox rule in $Mailbox")) {
            try {
                Disable-InboxRule -Mailbox $Mailbox -Identity $rule.Identity -Confirm:$false -ErrorAction Stop
                $after = Get-InboxRule -Mailbox $Mailbox -Identity $rule.Identity -ErrorAction Stop
                Write-ActionRow -Action 'DisableInboxRule' -Target $target -Before $before -After "Enabled=$($after.Enabled)" -Status 'Applied' -Path $LogPath
            }
            catch {
                Write-ActionRow -Action 'DisableInboxRule' -Target $target -Before $before -Status ("Failed: {0}" -f $_.Exception.Message) -Path $LogPath
            }
        }
    }

    if ($ClearMailboxForwarding) {
        $mbx = Get-Mailbox -Identity $Mailbox -ErrorAction Stop
        $before = Format-ForwardingState -MailboxObject $mbx
        $hasForwarding = [bool]($mbx.ForwardingSmtpAddress -or $mbx.ForwardingAddress -or $mbx.DeliverToMailboxAndForward)
        $planned = 'ForwardingSmtpAddress=; ForwardingAddress=; DeliverToMailboxAndForward=False'
        if (-not $hasForwarding) {
            Write-ActionRow -Action 'ClearMailboxForwarding' -Target $Mailbox -Before $before -After $before -Status 'AlreadyClear' -Path $LogPath
        }
        elseif (-not $Apply) {
            Write-ActionRow -Action 'ClearMailboxForwarding' -Target $Mailbox -Before $before -After $planned -Status 'Planned' -Path $LogPath
        }
        elseif ($PSCmdlet.ShouldProcess($Mailbox, 'Clear mailbox forwarding')) {
            try {
                Set-Mailbox -Identity $Mailbox -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false -Confirm:$false -ErrorAction Stop
                $after = Format-ForwardingState -MailboxObject (Get-Mailbox -Identity $Mailbox -ErrorAction Stop)
                Write-ActionRow -Action 'ClearMailboxForwarding' -Target $Mailbox -Before $before -After $after -Status 'Applied' -Path $LogPath
            }
            catch {
                Write-ActionRow -Action 'ClearMailboxForwarding' -Target $Mailbox -Before $before -Status ("Failed: {0}" -f $_.Exception.Message) -Path $LogPath
            }
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-InboxRuleContainment -Mailbox $Mailbox -RuleIdentity $RuleIdentity -ClearMailboxForwarding:$ClearMailboxForwarding -Apply:$Apply -LogPath $LogPath
    }
    catch {
        Write-Error -Message ("Inbox rule containment failed: {0}" -f $_.Exception.Message) -ErrorAction Continue
        exit 1
    }
}
