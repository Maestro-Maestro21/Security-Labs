# Lab 01: Active Directory Security Audit

> **Week of 19 December 2026** · Script: [`Invoke-ADSecurityAudit.ps1`](./Invoke-ADSecurityAudit.ps1) · Difficulty: Intermediate

## Why this lab

In most Windows networks, Active Directory is the main target. Attackers rarely need a zero-day to get in. They look for the same handful of misconfigurations that build up over years of normal administration: a service account with an old password and an SPN, a test account nobody disabled, a server that was given unconstrained delegation "temporarily".

This lab turns those checks into one **read-only** PowerShell script. It runs as any ordinary domain user and produces a report that a sysadmin can act on and a manager can read.

## What it checks

| # | Check | Severity if found | MITRE ATT&CK |
|---|-------|-------------------|--------------|
| 1 | Stale accounts that are still enabled (no logon in 90+ days) | Medium | T1078.002 |
| 2 | Passwords set to never expire | Medium | T1078.002 |
| 3 | Password not required (`PASSWD_NOTREQD`) | High | T1078.002 |
| 4 | Reversible password encryption | High | T1003.006 |
| 5 | Kerberoastable users (enabled users with an SPN) | High | T1558.003 |
| 6 | Kerberos pre-authentication disabled (AS-REP roastable) | High | T1558.004 |
| 7 | Unconstrained delegation on non-DC computers or users | Critical | T1558 |
| 8 | Members of privileged groups (resolved recursively, found by SID) | Info | T1078.002 |
| 9 | `krbtgt` password older than 180 days | High | T1558.001 |
| 10 | Weak default domain password policy | Medium | T1110 |

## How the attacks work (in brief)

**Kerberoasting (T1558.003).** Any authenticated user can ask a domain controller for a Kerberos service ticket for any account with a Service Principal Name. Part of that ticket is encrypted with the service account's password hash, so it can be taken offline and cracked with no lockouts and no further traffic to the domain. Service accounts often have weak, old passwords and high privileges, which makes this one of the most common routes to Domain Admin.

**AS-REP roasting (T1558.004).** When pre-authentication is turned off for an account, the domain controller will return data encrypted with that account's key to *anyone who asks*, with no password needed. The attacker then cracks it offline, just as with Kerberoasting.

**Unconstrained delegation (T1558).** A host trusted for unconstrained delegation receives a copy of the Kerberos TGT of every user who authenticates to it. If an attacker compromises that host and can make a Domain Admin, or a domain controller's machine account, connect to it, they can reuse that ticket to act as that identity anywhere in the domain.

**Golden tickets (T1558.001).** The `krbtgt` account's key signs every TGT in the domain. If its hash is ever stolen, for example through DCSync, the attacker can forge tickets for any user. Those tickets keep working until the `krbtgt` password has been reset **twice**.

## Running it

**Requirements:** Windows PowerShell 5.1 or PowerShell 7, the RSAT ActiveDirectory module, and a normal domain user account.

```powershell
# Default: 90-day stale threshold, report folder created in the current directory
.\Invoke-ADSecurityAudit.ps1

# Custom threshold, output folder and domain controller
.\Invoke-ADSecurityAudit.ps1 -StaleDays 60 -OutputPath C:\Audits\Dec -Server dc01.lab.local
```

**Output:**

- `ADAudit_Summary.html`: one table, sorted by severity, with the reason each finding matters and how to fix it
- One CSV for each check that found something, for filtering and tracking remediation

## Building a practice lab

Get authorisation in writing before you run this on a production domain. To practise first:

1. Build a Windows Server evaluation VM (180-day trial) and promote it to a domain controller for `lab.local`.
2. Join a Windows 10/11 client to the domain.
3. Seed some weaknesses so every check has something to find:

```powershell
# Kerberoastable service account
New-ADUser svc_sql -AccountPassword (Read-Host -AsSecureString) -Enabled $true
Set-ADUser svc_sql -ServicePrincipalNames @{Add='MSSQLSvc/sql01.lab.local:1433'}

# AS-REP roastable user
New-ADUser j.doe -AccountPassword (Read-Host -AsSecureString) -Enabled $true
Set-ADAccountControl j.doe -DoesNotRequirePreAuth $true

# Password never expires
Set-ADUser j.doe -PasswordNeverExpires $true

# Unconstrained delegation on a member server
Set-ADComputer SRV01 -TrustedForDelegation $true
```

4. Run the script, read the report, fix each finding, then run it again and confirm the count drops to zero.

## Fixing what it finds

| Finding | Recommended fix |
|---------|-----------------|
| Kerberoastable service accounts | Move to **group Managed Service Accounts (gMSA)**. If that isn't possible, use random passwords of 25+ characters and allow AES only. |
| Pre-auth disabled | `Set-ADAccountControl <user> -DoesNotRequirePreAuth $false` |
| Unconstrained delegation | Replace with constrained or resource-based constrained delegation. Mark admin accounts *Account is sensitive and cannot be delegated*, or add them to **Protected Users**. |
| Stale accounts | Disable them, move them to a quarantine OU, and delete after an agreed retention period. |
| Old `krbtgt` password | Reset it twice, letting replication finish between the two resets. |
| Privileged groups | Keep membership small and named. Use separate admin accounts and tiered administration. Review every quarter. |

## Mapping to CISSP domains

- **Domain 5: Identity and Access Management.** Account lifecycle, provisioning and deprovisioning, Kerberos, least privilege.
- **Domain 6: Security Assessment and Testing.** Automated configuration review, and acting on the results.
- **Domain 7: Security Operations.** Privileged account management, and periodic access reviews.

## Limitations

- `LastLogonDate` comes from `lastLogonTimestamp`, which can lag by up to about 14 days. That is fine for a 90-day threshold, but not for precise forensics.
- This is a configuration review, not a full assessment. It does not analyse ACL-based attack paths. Tools such as BloodHound or PingCastle cover that.
- Check every finding before you change it. Some flags exist for documented legacy reasons.

## References

- MITRE ATT&CK: [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/), [T1558.004 AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/), [T1558.001 Golden Ticket](https://attack.mitre.org/techniques/T1558/001/)
- Microsoft Learn: [Group Managed Service Accounts overview](https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview)
- Microsoft Learn: [Protected Users security group](https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/protected-users-security-group)
