# Microsoft 365 account compromise runbook

A working checklist for a suspected compromise of a Microsoft 365 user account that is
cloud-only or synchronized from on-premises Active Directory (hybrid). Typical trigger:
the account sent spam or phishing, a user reports an unexpected MFA prompt, or an alert
fires on a risky sign-in.

Work through the phases in order. Record every action with a timestamp. The
containment scripts in `m365/` log before and after values to CSV when you pass `-LogPath`.

> Microsoft's preferred response to a confirmed compromise is to disable the account
> until the investigation is complete. If the business needs the user working, use the
> narrower containment below (session revocation, credential reset, mobile block) and
> record that decision.

## Prerequisites

| Need | For |
|---|---|
| Microsoft Graph PowerShell (`Microsoft.Graph.Users`, `Microsoft.Graph.Users.Actions`) with `User.ReadWrite.All` and `User.RevokeSessions.All` | Session revocation, cloud sign-in block |
| ExchangeOnlineManagement and an admin role that can manage mailboxes | Mobile block, inbox rules, forwarding |
| ActiveDirectory module and rights to reset passwords (hybrid accounts) | On-premises password reset or disable |
| Entra ID sign-in logs (portal, Log Analytics, or Defender XDR) | Investigation |
| Purview Audit (Standard or Premium) | Mailbox and admin activity |

Connect with your own admin account. The scripts never connect or store credentials:

```powershell
Connect-MgGraph -Scopes 'User.ReadWrite.All','User.RevokeSessions.All'
Connect-ExchangeOnline -UserPrincipalName admin@contoso.com
```

## Phase 1: Contain

1. **Preview the containment plan.** Nothing changes without `-Apply`:

   ```powershell
   .\m365\Invoke-AccountContainment.ps1 -UserPrincipalName alex.example@contoso.com `
       -ADIdentity aexample -RevokeSessions -BlockMobileMail -ResetOnPremPassword
   ```

2. **Apply it**, with a log:

   ```powershell
   .\m365\Invoke-AccountContainment.ps1 -UserPrincipalName alex.example@contoso.com `
       -ADIdentity aexample -RevokeSessions -BlockMobileMail -ResetOnPremPassword `
       -Apply -LogPath .\IR-containment.csv
   ```

   - **Revoke sessions** invalidates refresh tokens and browser sessions. Some access
     tokens stay valid until they expire (typically up to an hour), unless the
     application supports continuous access evaluation.
   - **Reset the password twice** for synchronized accounts, at the on-premises source,
     then confirm that the change has synchronized.
   - **Block mobile mail** disables Exchange ActiveSync and Outlook mobile. To block
     every Microsoft 365 app on phones, also create a temporary Conditional Access
     policy for the user: device platforms Android and iOS, all resources, block.
   - Use `-BlockSignIn` to disable the account outright. For synchronized accounts this
     disables the account in AD, because a cloud-side change would be overwritten by
     the next sync.

3. **Review authentication methods** in the Entra admin center (user > Authentication
   methods). Remove any phone number, Authenticator registration, FIDO2 key or email
   method the user cannot account for. Then require MFA re-registration from a
   known-good device.

## Phase 2: Remove persistence

1. **Inbox rules and forwarding** (read-only report):

   ```powershell
   .\m365\Get-MailboxPersistenceReport.ps1 -Mailbox alex.example@contoso.com -OutputPath .\IR-persistence.csv
   ```

   Look at every row with `IsSuspicious = True`. Common attacker patterns include rules
   named `.` or `..`, moves to RSS Feeds, Conversation History or Archive combined with
   mark-as-read, deletion of replies or security notices, and forwarding to external
   addresses.

2. **Disable the malicious rules** (preview first, then `-Apply`). Rules are disabled,
   not deleted, so they remain available as evidence:

   ```powershell
   .\m365\Disable-SuspiciousInboxRule.ps1 -Mailbox alex.example@contoso.com -RuleIdentity '.' -ClearMailboxForwarding
   .\m365\Disable-SuspiciousInboxRule.ps1 -Mailbox alex.example@contoso.com -RuleIdentity '.' -ClearMailboxForwarding -Apply -LogPath .\IR-containment.csv
   ```

3. **OAuth applications and consents.** In the Entra admin center (user > Applications),
   review the apps the user has consented to. Remove anything unknown after checking
   with the user. A password reset does not revoke an OAuth grant.

4. **Mailbox delegation.** Check `Get-MailboxPermission` and `Get-RecipientPermission`
   for grants the user did not make.

## Phase 3: Investigate and scope

Establish the compromise window, find how access was obtained, and determine what the
attacker did. Use the queries in [`kql/m365-account-compromise/`](../kql/m365-account-compromise/).

1. **Sign-in history.** Start with `03-signin-ip-summary-log-analytics.kql`, or the
   portal sign-in logs with interactive and non-interactive views. Note the earliest
   suspicious *successful* sign-in, plus any failures just before it. Look for an
   unusual IP, country, user agent, client app or authentication requirement. Also look
   for MFA satisfied "by claim in the token", which points to a replayed session rather
   than a fresh MFA prompt.
2. **Session trace.** Take the SessionId of the suspicious sign-in and run
   `01-...advanced-hunting.kql` or `02-...log-analytics.kql`. The oldest row in the
   session is where the session was established, within the retention period. Use
   `04-signin-request-lineage-log-analytics.kql` to follow a single request through
   `CorrelationId` and `OriginalRequestId`.
3. **Email vector.** Run `05-email-url-clicks-with-delivery-advanced-hunting.kql` and
   `06-email-received-urls-advanced-hunting.kql` over the days before the first
   suspicious sign-in. A click on a credential-harvesting or adversary-in-the-middle
   page shortly before the session started is the most common root cause.
4. **Endpoint.** If the user's device has EDR coverage, run
   `07-endpoint-browser-activity-advanced-hunting.kql` around the suspected click.
5. **Mailbox and admin activity (Purview Audit).** Search the user's activity from a
   little before the first suspicious sign-in until now. Start with no operation
   filter, then focus on:

   | Operation | Why |
   |---|---|
   | `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules` | Persistence via rules |
   | `Set-Mailbox` | Forwarding changes |
   | `Add-MailboxPermission`, `Add-RecipientPermission` | Delegation |
   | `Send`, `SendAs`, `SendOnBehalf` | What was sent and when |
   | `MailItemsAccessed` | What was read (licence and audit-configuration dependent) |
   | `SoftDelete`, `HardDelete`, `MoveToDeletedItems` | Covering tracks |

   Queries 08 and 09 return the same information from Defender XDR or Sentinel.
6. **Outbound mail.** Run a message trace for the user as sender over the compromise
   window. It gives the number of messages, the recipients and delivery status.
   Don't rely on Sent Items, because the attacker may have deleted messages.
7. **Restricted entities.** If the account sent spam, Microsoft may have blocked it
   from sending. Check Defender > Email & collaboration > Review > Restricted entities.
   Remove the restriction only after remediation is complete.

## Phase 4: Recover

- Re-enable whatever was blocked once the account is clean: delete the temporary
  Conditional Access policy, and if appropriate run
  `Set-CASMailbox -ActiveSyncEnabled $true -OutlookMobileEnabled $true`.
- Have the user re-register MFA, preferably with a phishing-resistant method.
- Notify recipients of phishing sent from the account, and consider blocking the
  phishing URLs and sender infrastructure in your mail and web filters.

## Phase 5: Close

Write the record with impersonal wording. Include the confirmed facts (first malicious
activity, access method, actions taken by the attacker), the containment and
remediation steps with timestamps, open questions (for example, an initial access
point that could not be established because it was outside log retention), and the
follow-up actions.

## Evidence handling

Exports from sign-in logs, audit searches and these scripts contain personal data and
security-sensitive details. Store them in the case location only. Do not paste them into
tickets or chat, and delete working copies when the case closes.
