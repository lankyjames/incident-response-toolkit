#Requires -Version 5.1
<#
.SYNOPSIS
    Pester tests for the m365/ scripts with stubbed Exchange Online, Microsoft Graph and
    ActiveDirectory cmdlets. All identities are fictional (contoso.com / fabrikam.example).
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestStubs.ps1')
    $script:M365 = Join-Path -Path $PSScriptRoot -ChildPath '../m365'
    $script:User = 'alex.example@contoso.com'

    function Get-FakeRule {
        <#
        .SYNOPSIS
            Returns an object shaped like Get-InboxRule output.
        #>
        param([hashtable]$Property = @{})
        $rule = [ordered]@{
            Name = 'Example rule'; Identity = 'alex.example\1234'; Enabled = $true; Priority = 1
            ForwardTo = $null; RedirectTo = $null; ForwardAsAttachmentTo = $null
            MoveToFolder = $null; DeleteMessage = $false; MarkAsRead = $false; StopProcessingRules = $false
            SubjectContainsWords = $null; BodyContainsWords = $null; SubjectOrBodyContainsWords = $null
            Description = 'If the message...'
        }
        foreach ($key in $Property.Keys) {
            $rule[$key] = $Property[$key]
        }
        [pscustomobject]$rule
    }
}

Describe 'Get-MailboxPersistenceReport' {
    BeforeAll {
        . (Join-Path -Path $script:M365 -ChildPath 'Get-MailboxPersistenceReport.ps1') -Mailbox $script:User
        $script:Internal = @('contoso.com', 'corp.example')
    }

    Context 'address helpers' {
        It 'extracts SMTP addresses from rule recipient strings' {
            @(Get-SmtpAddressFromValue -Value @('"Mallory Example" [SMTP:Mallory@Fabrikam.example]', 'ops@contoso.com')) | Should -Be @('mallory@fabrikam.example', 'ops@contoso.com')
        }
        It 'classifies <Address> as external=<External>' -ForEach @(
            @{ Address = 'a@contoso.com'; External = $false },
            @{ Address = 'a@mail.contoso.com'; External = $false },
            @{ Address = 'a@notcorp.example'; External = $true },
            @{ Address = 'a@fabrikam.example'; External = $true }
        ) {
            Test-ExternalAddress -Address $Address -InternalDomain $script:Internal | Should -Be $External
        }
    }

    Context 'rule findings' {
        It 'flags external forwarding' {
            $rule = Get-FakeRule @{ ForwardTo = @('"X" [SMTP:x@fabrikam.example]') }
            Get-InboxRuleFinding -Rule $rule -InternalDomain $script:Internal | Should -Be @('Forwards', 'ExternalForward')
        }
        It 'does not flag internal forwarding as external' {
            $rule = Get-FakeRule @{ RedirectTo = @('team@contoso.com') }
            Get-InboxRuleFinding -Rule $rule -InternalDomain $script:Internal | Should -Be @('Forwards')
        }
        It 'flags a punctuation-named rule that hides mail in RSS Feeds' {
            $rule = Get-FakeRule @{ Name = '.'; MoveToFolder = 'alex.example:\RSS Feeds'; MarkAsRead = $true; StopProcessingRules = $true }
            $findings = Get-InboxRuleFinding -Rule $rule -InternalDomain $script:Internal
            $findings | Should -Contain 'MovesToRarelyViewedFolder'
            $findings | Should -Contain 'HidesMessages'
            $findings | Should -Contain 'SuspiciousName'
        }
        It 'flags rules that delete mail about invoices' {
            $rule = Get-FakeRule @{ Name = 'Cleanup'; DeleteMessage = $true; SubjectOrBodyContainsWords = @('invoice', 'payment') }
            $findings = Get-InboxRuleFinding -Rule $rule -InternalDomain $script:Internal
            $findings | Should -Contain 'DeletesMessages'
            $findings | Should -Contain 'TargetsSensitiveKeywords'
        }
        It 'does not flag an ordinary filing rule' {
            $rule = Get-FakeRule @{ Name = 'Project updates'; MoveToFolder = 'alex.example:\Inbox\Projects' }
            @(Get-InboxRuleFinding -Rule $rule -InternalDomain $script:Internal).Count | Should -Be 0
        }
        It 'does not flag built-in hidden rules unless they forward' {
            $rule = Get-FakeRule @{ Name = 'Junk E-mail Rule'; MoveToFolder = 'Junk Email' }
            @(Get-InboxRuleFinding -Rule $rule -InternalDomain $script:Internal).Count | Should -Be 0
        }
    }

    Context 'report' {
        BeforeEach {
            Mock Get-InboxRule {
                Get-FakeRule @{ Name = 'Project updates'; MoveToFolder = 'Inbox\Projects' }
                Get-FakeRule @{ Name = '..'; Identity = 'alex.example\5678'; MoveToFolder = 'Conversation History'; MarkAsRead = $true }
            }
            Mock Get-Mailbox { [pscustomobject]@{ ForwardingSmtpAddress = 'smtp:collector@fabrikam.example'; ForwardingAddress = $null; DeliverToMailboxAndForward = $true } }
            Mock Get-AcceptedDomain { [pscustomobject]@{ DomainName = 'contoso.com' } }
        }
        It 'returns one row per rule plus a forwarding row, flagging suspicious items' {
            $rows = @(Invoke-MailboxPersistenceReport -Mailbox $script:User)
            $rows.Count | Should -Be 3
            @($rows | Where-Object IsSuspicious).Count | Should -Be 2
            ($rows | Where-Object ItemType -EQ 'MailboxForwarding').Findings | Should -Be 'MailboxForwarding;ExternalForward'
            Should -Invoke Get-InboxRule -ParameterFilter { $IncludeHidden }
        }
        It 'uses accepted domains when no internal domain is given, and writes CSV' {
            $csv = Join-Path -Path $TestDrive -ChildPath 'persistence.csv'
            $null = Invoke-MailboxPersistenceReport -Mailbox $script:User -OutputPath $csv
            Should -Invoke Get-AcceptedDomain -Times 1 -Exactly
            @(Import-Csv -LiteralPath $csv).Count | Should -Be 3
        }
        It 'continues with the next mailbox when one cannot be read' {
            Mock Get-InboxRule -ParameterFilter { $Mailbox -eq 'missing@contoso.com' } { throw 'Mailbox not found' }
            $rows = @(Invoke-MailboxPersistenceReport -Mailbox 'missing@contoso.com', $script:User -InternalDomain 'contoso.com' -WarningAction SilentlyContinue)
            $rows.Count | Should -Be 3
        }
    }
}

Describe 'Disable-SuspiciousInboxRule' {
    BeforeAll {
        . (Join-Path -Path $script:M365 -ChildPath 'Disable-SuspiciousInboxRule.ps1') -Mailbox $script:User
    }
    BeforeEach {
        $script:RuleEnabled = $true
        Mock Get-InboxRule { Get-FakeRule @{ Name = '.'; Identity = 'alex.example\1111'; Enabled = $script:RuleEnabled } }
        Mock Disable-InboxRule { $script:RuleEnabled = $false }
        $script:Forwarding = 'smtp:collector@fabrikam.example'
        Mock Get-Mailbox { [pscustomobject]@{ ForwardingSmtpAddress = $script:Forwarding; ForwardingAddress = $null; DeliverToMailboxAndForward = [bool]$script:Forwarding } }
        Mock Set-Mailbox { $script:Forwarding = $null }
    }

    It 'requires something to do' {
        { Invoke-InboxRuleContainment -Mailbox $script:User } | Should -Throw '*Nothing to do*'
    }
    It 'previews without changing anything when -Apply is absent' {
        $rows = @(Invoke-InboxRuleContainment -Mailbox $script:User -RuleIdentity '.' -ClearMailboxForwarding -WarningAction SilentlyContinue)
        $rows.Status | Should -Be @('Planned', 'Planned')
        Should -Invoke Disable-InboxRule -Times 0
        Should -Invoke Set-Mailbox -Times 0
    }
    It 'disables the rule and clears forwarding with -Apply, logging before and after' {
        $log = Join-Path -Path $TestDrive -ChildPath 'rules.csv'
        $rows = @(Invoke-InboxRuleContainment -Mailbox $script:User -RuleIdentity '.' -ClearMailboxForwarding -Apply -LogPath $log -Confirm:$false)
        Should -Invoke Disable-InboxRule -Times 1 -Exactly -ParameterFilter { $Identity -eq 'alex.example\1111' -and $Mailbox -eq $script:User }
        Should -Invoke Set-Mailbox -Times 1 -Exactly
        $rows[0].Before | Should -Be 'Enabled=True'
        $rows[0].After | Should -Be 'Enabled=False'
        $rows[1].After | Should -BeLike 'ForwardingSmtpAddress=;*DeliverToMailboxAndForward=False'
        @(Import-Csv -LiteralPath $log).Status | Should -Be @('Applied', 'Applied')
    }
    It 'changes nothing with -Apply -WhatIf' {
        $null = Invoke-InboxRuleContainment -Mailbox $script:User -RuleIdentity '.' -ClearMailboxForwarding -Apply -WhatIf
        Should -Invoke Disable-InboxRule -Times 0
        Should -Invoke Set-Mailbox -Times 0
    }
    It 'skips a rule that is already disabled' {
        $script:RuleEnabled = $false
        (Invoke-InboxRuleContainment -Mailbox $script:User -RuleIdentity '.' -Apply -Confirm:$false).Status | Should -Be 'AlreadyDisabled'
        Should -Invoke Disable-InboxRule -Times 0
    }
    It 'reports a rule that does not exist' {
        Mock Get-InboxRule { throw 'The rule could not be found' }
        (Invoke-InboxRuleContainment -Mailbox $script:User -RuleIdentity 'missing' -Apply -Confirm:$false).Status | Should -BeLike 'NotFound*'
    }
}

Describe 'Invoke-AccountContainment' {
    BeforeAll {
        . (Join-Path -Path $script:M365 -ChildPath 'Invoke-AccountContainment.ps1') -UserPrincipalName $script:User
    }
    BeforeEach {
        $script:Cas = [pscustomobject]@{ ActiveSyncEnabled = $true; OutlookMobileEnabled = $true }
        Mock Revoke-MgUserSignInSession { }
        Mock Get-CASMailbox { $script:Cas }
        Mock Set-CASMailbox { $script:Cas = [pscustomobject]@{ ActiveSyncEnabled = $false; OutlookMobileEnabled = $false } }
        Mock Get-MgUser { [pscustomobject]@{ AccountEnabled = $true; OnPremisesSyncEnabled = $null } }
        Mock Update-MgUser { }
        Mock Get-ADUser { [pscustomobject]@{ Enabled = $true; PasswordLastSet = [datetime]'2026-01-01' } }
        Mock Disable-ADAccount { }
        Mock Set-ADAccountPassword { }
        Mock Read-Host { throw 'tests must not prompt' }
    }

    It 'requires at least one action' {
        { Invoke-AccountContainment -UserPrincipalName $script:User } | Should -Throw '*No action selected*'
    }
    It 'previews revoke and mobile block without changing anything' {
        $rows = @(Invoke-AccountContainment -UserPrincipalName $script:User -RevokeSessions -BlockMobileMail -WarningAction SilentlyContinue)
        $rows.Status | Should -Be @('Planned', 'Planned')
        $rows[1].Before | Should -Be 'ActiveSyncEnabled=True; OutlookMobileEnabled=True'
        Should -Invoke Revoke-MgUserSignInSession -Times 0
        Should -Invoke Set-CASMailbox -Times 0
    }
    It 'revokes sessions and blocks mobile mail with -Apply' {
        $rows = @(Invoke-AccountContainment -UserPrincipalName $script:User -RevokeSessions -BlockMobileMail -Apply -Confirm:$false)
        Should -Invoke Revoke-MgUserSignInSession -Times 1 -Exactly -ParameterFilter { $UserId -eq $script:User }
        Should -Invoke Set-CASMailbox -Times 1 -Exactly -ParameterFilter { $ActiveSyncEnabled -eq $false -and $OutlookMobileEnabled -eq $false }
        $rows[1].After | Should -Be 'ActiveSyncEnabled=False; OutlookMobileEnabled=False'
    }
    It 'changes nothing with -Apply -WhatIf' {
        $null = Invoke-AccountContainment -UserPrincipalName $script:User -RevokeSessions -BlockMobileMail -BlockSignIn -Apply -WhatIf
        Should -Invoke Revoke-MgUserSignInSession -Times 0
        Should -Invoke Set-CASMailbox -Times 0
        Should -Invoke Update-MgUser -Times 0
    }
    It 'blocks cloud sign-in for a cloud-only account' {
        $null = Invoke-AccountContainment -UserPrincipalName $script:User -BlockSignIn -Apply -Confirm:$false
        Should -Invoke Update-MgUser -Times 1 -Exactly
        Should -Invoke Disable-ADAccount -Times 0
    }
    It 'requires -ADIdentity to block a synchronized account' {
        Mock Get-MgUser { [pscustomobject]@{ AccountEnabled = $true; OnPremisesSyncEnabled = $true } }
        { Invoke-AccountContainment -UserPrincipalName $script:User -BlockSignIn -Apply -Confirm:$false } | Should -Throw '*-ADIdentity*'
    }
    It 'disables a synchronized account in AD, not in the cloud' {
        Mock Get-MgUser { [pscustomobject]@{ AccountEnabled = $true; OnPremisesSyncEnabled = $true } }
        $null = Invoke-AccountContainment -UserPrincipalName $script:User -ADIdentity 'aexample' -BlockSignIn -Apply -Confirm:$false
        Should -Invoke Disable-ADAccount -Times 1 -Exactly -ParameterFilter { $Identity -eq 'aexample' }
        Should -Invoke Update-MgUser -Times 0
    }
    It 'resets the on-premises password twice and never logs the passwords' {
        $log = Join-Path -Path $TestDrive -ChildPath 'containment.csv'
        $first = ConvertTo-TestSecureString -Text 'Synthetic-Temp-Value-1'
        $second = ConvertTo-TestSecureString -Text 'Synthetic-Final-Value-2'
        $null = Invoke-AccountContainment -UserPrincipalName $script:User -ADIdentity 'aexample' -ResetOnPremPassword -TemporaryPassword $first -NewPassword $second -Apply -LogPath $log -Confirm:$false
        Should -Invoke Set-ADAccountPassword -Times 2 -Exactly -ParameterFilter { $Reset -and $Identity -eq 'aexample' }
        Should -Invoke Read-Host -Times 0
        $content = Get-Content -LiteralPath $log -Raw
        $content | Should -Not -Match 'Synthetic-Temp-Value-1'
        $content | Should -Not -Match 'Synthetic-Final-Value-2'
        $content | Should -Match 'Applied'
    }
    It 'requires -ADIdentity for a password reset' {
        { Invoke-AccountContainment -UserPrincipalName $script:User -ResetOnPremPassword } | Should -Throw '*-ADIdentity*'
    }
    It 'reports mobile mail that is already blocked' {
        $script:Cas = [pscustomobject]@{ ActiveSyncEnabled = $false; OutlookMobileEnabled = $false }
        (Invoke-AccountContainment -UserPrincipalName $script:User -BlockMobileMail -Apply -Confirm:$false).Status | Should -Be 'AlreadyBlocked'
        Should -Invoke Set-CASMailbox -Times 0
    }
    It 'records a failed action instead of stopping' {
        Mock Revoke-MgUserSignInSession { throw 'Insufficient privileges' }
        (Invoke-AccountContainment -UserPrincipalName $script:User -RevokeSessions -Apply -Confirm:$false).Status | Should -BeLike 'Failed: Insufficient privileges*'
    }
}
