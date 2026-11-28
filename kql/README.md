# KQL query packs

Read-only Kusto queries for incident investigation. Every query starts with `let`
parameters (user, session, time window, address ranges) holding fictional placeholder
values. Replace them before running.

**Testing status: Statically validated.** The queries were written against the published
table schemas and reviewed. The Azure Firewall message parser was also checked against
synthetic log messages. None of the queries has been run against a live tenant or
workspace. Column availability depends on licensing, connectors and diagnostic
settings, so check the schema in your environment first.

## M365 account compromise (`m365-account-compromise/`)

Use these with [docs/m365-account-compromise-runbook.md](../docs/m365-account-compromise-runbook.md).

| File | Tables | Where it runs / licensing | Purpose |
|---|---|---|---|
| `01-signin-session-trace-advanced-hunting.kql` | EntraIdSignInEvents | Defender XDR advanced hunting; Entra ID P2 | All interactive and non-interactive sign-ins sharing one SessionId, oldest first |
| `02-signin-session-trace-log-analytics.kql` | SigninLogs, AADNonInteractiveUserSignInLogs | Log Analytics / Sentinel with Entra ID diagnostics | Same trace, in a Log Analytics workspace |
| `03-signin-ip-summary-log-analytics.kql` | SigninLogs, AADNonInteractiveUserSignInLogs | Log Analytics / Sentinel | Every IP a user signed in from in a window, with first and last seen times, results and apps |
| `04-signin-request-lineage-log-analytics.kql` | SigninLogs, AADNonInteractiveUserSignInLogs | Log Analytics / Sentinel | Events linked by request ID, OriginalRequestId or CorrelationId |
| `05-email-url-clicks-with-delivery-advanced-hunting.kql` | UrlClickEvents, EmailEvents | Defender XDR; Defender for Office 365 (Safe Links, Plan 2) | The user's link clicks, joined to the email that delivered each link |
| `06-email-received-urls-advanced-hunting.kql` | EmailEvents, EmailUrlInfo | Defender XDR; Defender for Office 365 | Received messages with their URLs, optionally only phish or malware verdicts |
| `07-endpoint-browser-activity-advanced-hunting.kql` | DeviceProcessEvents, DeviceNetworkEvents | Defender XDR; Defender for Endpoint | Processes launched by, and connections made from, the browser on the user's device |
| `08-mailbox-persistence-changes-advanced-hunting.kql` | CloudAppEvents | Defender XDR; Microsoft 365 app connector | Inbox rule, forwarding and mailbox permission changes |
| `09-mailbox-persistence-changes-log-analytics.kql` | OfficeActivity | Sentinel with the Microsoft 365 connector | The same changes plus sends and deletions from the unified audit log |

Tips:

- Each sign-in row carries its own `UniqueTokenId` / `UniqueTokenIdentifier`. To link
  activity, use `SessionId`; to follow the requests within one sign-in, use
  `CorrelationId` and `OriginalRequestId`.
- The earliest row in a session trace only proves the earliest activity that is still
  inside the log retention period. Older activity may have aged out.
- Without Defender for Office 365 or Defender for Endpoint, queries 05-08 return
  nothing. Use message trace, the Purview audit log and your own endpoint tooling
  instead.

## Azure Firewall (`azure-firewall/`)

| File | Mode / tables | Purpose |
|---|---|---|
| `network-rule-traffic-azurediagnostics.kql` | Legacy diagnostics: AzureDiagnostics (`AzureFirewallNetworkRule`) | Parses `msg_s` into protocol, IPs, ports, action, DNAT target, policy and rule names, then filters traffic between two CIDR sets (optionally both directions, optionally deny only) |
| `network-rule-traffic-resource-specific.kql` | Structured logs: AZFWNetworkRule, AZFWNatRule | The same filter on the structured tables, with no parsing |
| `denied-flows-summary-resource-specific.kql` | AZFWNetworkRule | Denied flows from a source range, summarized by destination and port |

Use the resource-specific queries if the firewall's diagnostic setting uses the
resource-specific destination tables. The legacy query is only for firewalls that still
log to `AzureDiagnostics`.

### Credit

The legacy-mode parser follows the message layout used by Microsoft's **"Network rule
log data"** sample query for the `AzureDiagnostics` table, published on Microsoft Learn
under [Queries for the AzureDiagnostics table](https://learn.microsoft.com/azure/azure-monitor/reference/queries/azurediagnostics).
The query here is written independently, using regular-expression extraction plus
address-range, direction and action filters. Table and column names for the structured
logs come from the
[AZFWNetworkRule](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azfwnetworkrule)
and [AZFWNatRule](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azfwnatrule)
reference pages.
