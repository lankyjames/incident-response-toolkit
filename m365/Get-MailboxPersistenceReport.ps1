#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only report of mailbox persistence after a suspected account compromise:
    inbox rules (including hidden rules) and mailbox-level forwarding.

.DESCRIPTION
    Attackers who take over a mailbox commonly add inbox rules that forward, delete or
    hide mail (for example moving replies to RSS Feeds or Conversation History and
    marking them read), or set mailbox forwarding to an external address.

    This script lists every inbox rule (Get-InboxRule -IncludeHidden) and the mailbox
    forwarding settings for each mailbox, and flags findings:
      ExternalForward, Forwards, MailboxForwarding, DeletesMessages,
      MovesToRarelyViewedFolder, HidesMessages (mark as read plus move or delete),
      SuspiciousName (punctuation-only or very short names), TargetsSensitiveKeywords
      (conditions on words like invoice, payment, password, security).

    Findings are leads for review, not proof. Nothing is changed. To disable rules,
    use Disable-SuspiciousInboxRule.ps1.

.PARAMETER Mailbox
    One or more mailbox identities (UPN or primary SMTP address).

.PARAMETER InternalDomain
    Domains treated as internal when classifying forwarding recipients. When omitted,
    the accepted domains of the organization are used (Get-AcceptedDomain).

.PARAMETER OutputPath
    Optional CSV path for the report.

.EXAMPLE
    Connect-ExchangeOnline -UserPrincipalName admin@contoso.com
    .\Get-MailboxPersistenceReport.ps1 -Mailbox alex.example@contoso.com -OutputPath .\persistence.csv

.EXAMPLE
    .\Get-MailboxPersistenceReport.ps1 -Mailbox alex.example@contoso.com | Where-Object IsSuspicious

.NOTES
    Requires the ExchangeOnlineManagement module and an existing Connect-ExchangeOnline
    session with permission to read mailboxes and inbox rules. The script does not
    connect or handle credentials itself.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string[]]$Mailbox,

    [string[]]$InternalDomain = @(),

    [string]$OutputPath
)

Set-StrictMode -Version Latest

$script:RarelyViewedFolderPattern = '(^|\\|:)(RSS Feeds|RSS Subscriptions|RSS|Conversation History|Archive|Junk Email|Junk E-mail|Deleted Items|Notes|Sync Issues)$'
$script:SensitiveKeywordPattern = 'invoice|payment|wire|bank|remit|password|security|mfa|verify|phish|hack|compromis|scam|spam|helpdesk|it support'
$script:SystemRulePattern = '^(Junk E-mail Rule|Microsoft\.Exchange\.OOF\..*)$'

function Get-SmtpAddressFromValue {
    <#
    .SYNOPSIS
        Extracts SMTP addresses from rule recipient values such as '"Name" [SMTP:alex.example@contoso.com]'.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()][object[]]$Value
    )
    foreach ($item in @($Value)) {
        if ($null -eq $item) {
            continue
        }
        foreach ($match in [regex]::Matches([string]$item, '[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}')) {
            $match.Value.ToLowerInvariant()
        }
    }
}

function Test-ExternalAddress {
    <#
    .SYNOPSIS
        Returns $true when an address is outside every internal domain (subdomains count as internal).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Address,
        [string[]]$InternalDomain = @()
    )
    $domain = ($Address -split '@')[-1].ToLowerInvariant()
    foreach ($internal in $InternalDomain) {
        $candidate = $internal.ToLowerInvariant().TrimStart('.')
        if ($domain -eq $candidate -or $domain.EndsWith(".$candidate")) {
            return $false
        }
    }
    return $true
}

function Get-InboxRuleFinding {
    <#
    .SYNOPSIS
        Returns the list of finding codes for one inbox rule.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Rule,
        [string[]]$InternalDomain = @()
    )
    $findings = New-Object System.Collections.Generic.List[string]
    $recipients = @(Get-SmtpAddressFromValue -Value (@($Rule.ForwardTo) + @($Rule.RedirectTo) + @($Rule.ForwardAsAttachmentTo)))
    if ($recipients.Count -gt 0) {
        $findings.Add('Forwards')
        if (@($recipients | Where-Object { Test-ExternalAddress -Address $_ -InternalDomain $InternalDomain }).Count -gt 0) {
            $findings.Add('ExternalForward')
        }
    }
    $isSystemRule = [string]$Rule.Name -match $script:SystemRulePattern
    if ($isSystemRule) {
        return $findings.ToArray()
    }
    if ($Rule.DeleteMessage) {
        $findings.Add('DeletesMessages')
    }
    $moveTo = [string]$Rule.MoveToFolder
    $movesHidden = $moveTo -and ($moveTo -match $script:RarelyViewedFolderPattern)
    if ($movesHidden) {
        $findings.Add('MovesToRarelyViewedFolder')
    }
    if ($Rule.MarkAsRead -and ($Rule.DeleteMessage -or $moveTo)) {
        $findings.Add('HidesMessages')
    }
    $name = ([string]$Rule.Name).Trim()
    if ($name.Length -le 2 -or $name -match '^[\W_]+$') {
        $findings.Add('SuspiciousName')
    }
    $conditionWords = (@($Rule.SubjectContainsWords) + @($Rule.BodyContainsWords) + @($Rule.SubjectOrBodyContainsWords)) -join ' '
    if ($conditionWords -match $script:SensitiveKeywordPattern) {
        $findings.Add('TargetsSensitiveKeywords')
    }
    return $findings.ToArray()
}

function Get-MailboxPersistenceRow {
    <#
    .SYNOPSIS
        Builds report rows for one mailbox: one row per inbox rule plus one forwarding row.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Identity,
        [string[]]$InternalDomain = @()
    )
    $rules = @(Get-InboxRule -Mailbox $Identity -IncludeHidden -ErrorAction Stop)
    foreach ($rule in $rules) {
        $findings = @(Get-InboxRuleFinding -Rule $rule -InternalDomain $InternalDomain)
        [pscustomobject]@{
            Mailbox             = $Identity
            ItemType            = 'InboxRule'
            Name                = [string]$rule.Name
            Identity            = [string]$rule.Identity
            Enabled             = $rule.Enabled
            Findings            = $findings -join ';'
            IsSuspicious        = ($findings.Count -gt 0)
            ForwardTo           = @($rule.ForwardTo) -join ';'
            RedirectTo          = @($rule.RedirectTo) -join ';'
            ForwardAsAttachment = @($rule.ForwardAsAttachmentTo) -join ';'
            MoveToFolder        = [string]$rule.MoveToFolder
            DeleteMessage       = $rule.DeleteMessage
            MarkAsRead          = $rule.MarkAsRead
            StopProcessingRules = $rule.StopProcessingRules
            Description         = ([string]$rule.Description -replace '\r?\n', ' ')
        }
    }

    $mbx = Get-Mailbox -Identity $Identity -ErrorAction Stop
    $forwardValues = @(@($mbx.ForwardingSmtpAddress, $mbx.ForwardingAddress) | Where-Object { $_ })
    $findings = New-Object System.Collections.Generic.List[string]
    if ($forwardValues.Count -gt 0) {
        $findings.Add('MailboxForwarding')
        $external = @(Get-SmtpAddressFromValue -Value $forwardValues | Where-Object { Test-ExternalAddress -Address $_ -InternalDomain $InternalDomain })
        if ($external.Count -gt 0) {
            $findings.Add('ExternalForward')
        }
    }
    [pscustomobject]@{
        Mailbox             = $Identity
        ItemType            = 'MailboxForwarding'
        Name                = 'Mailbox forwarding'
        Identity            = $Identity
        Enabled             = ($forwardValues.Count -gt 0)
        Findings            = $findings -join ';'
        IsSuspicious        = ($findings.Count -gt 0)
        ForwardTo           = $forwardValues -join ';'
        RedirectTo          = ''
        ForwardAsAttachment = ''
        MoveToFolder        = ''
        DeleteMessage       = $null
        MarkAsRead          = $null
        StopProcessingRules = $null
        Description         = "DeliverToMailboxAndForward=$($mbx.DeliverToMailboxAndForward)"
    }
}

function Invoke-MailboxPersistenceReport {
    <#
    .SYNOPSIS
        Main workflow. See the script help for parameter descriptions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Mailbox,
        [string[]]$InternalDomain = @(),
        [string]$OutputPath
    )
    $ErrorActionPreference = 'Stop'
    foreach ($command in 'Get-InboxRule', 'Get-Mailbox') {
        if (-not (Get-Command -Name $command -ErrorAction SilentlyContinue)) {
            throw "$command is not available. Install ExchangeOnlineManagement and run Connect-ExchangeOnline first."
        }
    }
    if ($InternalDomain.Count -eq 0) {
        $InternalDomain = @(Get-AcceptedDomain | ForEach-Object { [string]$_.DomainName })
        Write-Verbose ("Internal domains: {0}" -f ($InternalDomain -join ', '))
    }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($identity in $Mailbox) {
        try {
            foreach ($row in @(Get-MailboxPersistenceRow -Identity $identity -InternalDomain $InternalDomain)) {
                $rows.Add($row)
            }
        }
        catch {
            Write-Warning ("Could not read {0}: {1}" -f $identity, $_.Exception.Message)
        }
    }
    if ($OutputPath) {
        $rows | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
        Write-Verbose "Report written to $OutputPath"
    }
    $rows.ToArray()
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-MailboxPersistenceReport -Mailbox $Mailbox -InternalDomain $InternalDomain -OutputPath $OutputPath
    }
    catch {
        Write-Error -Message ("Mailbox persistence report failed: {0}" -f $_.Exception.Message) -ErrorAction Continue
        exit 1
    }
}
