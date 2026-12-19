<#
.SYNOPSIS
    Read-only Active Directory security audit.

.DESCRIPTION
    Checks an Active Directory domain for common, high-impact misconfigurations
    that attackers routinely abuse:

      1. Stale but still-enabled user accounts
      2. Accounts whose passwords never expire
      3. Accounts allowed to have an empty password (PASSWD_NOTREQD)
      4. Accounts storing passwords with reversible encryption
      5. Kerberoastable user accounts (users with an SPN)
      6. AS-REP roastable accounts (Kerberos pre-authentication disabled)
      7. Computers and users trusted for unconstrained delegation (excluding DCs)
      8. Members of highly privileged groups (resolved recursively)
      9. Age of the krbtgt account password
     10. The default domain password policy

    The script only READS from the directory. It makes no changes.
    Results are written to one CSV per check plus a single HTML summary.

.PARAMETER StaleDays
    Number of days without a logon after which an enabled account is
    considered stale. Default: 90.

.PARAMETER OutputPath
    Folder for the reports. Created if it does not exist.
    Default: .\ADAuditReport_<yyyyMMdd_HHmm>

.PARAMETER Server
    Optional domain controller or domain name to query. Defaults to the
    domain of the current user.

.EXAMPLE
    .\Invoke-ADSecurityAudit.ps1

.EXAMPLE
    .\Invoke-ADSecurityAudit.ps1 -StaleDays 60 -OutputPath C:\Audits\Dec -Server dc01.lab.local

.NOTES
    Requirements : Windows PowerShell 5.1+ or PowerShell 7+, RSAT ActiveDirectory module,
                   any authenticated domain user (Domain Admin is NOT required).
    Use only on domains you own or are explicitly authorised to assess.
    Author       : Ebenezer Kletch Kofi Arthur (Maestro-Maestro21)
#>

[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$StaleDays = 90,

    [string]$OutputPath = (Join-Path -Path (Get-Location) -ChildPath ("ADAuditReport_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm'))),

    [string]$Server
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    throw "The ActiveDirectory module is not installed. Install RSAT: Active Directory DS and LDS Tools, then re-run."
}
Import-Module ActiveDirectory

# Splat -Server only when the caller supplied one
$adParams = @{}
if ($Server) { $adParams['Server'] = $Server }

$domain     = Get-ADDomain @adParams
$staleDate  = (Get-Date).AddDays(-$StaleDays)
$findings   = [System.Collections.Generic.List[object]]::new()

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
Write-Host "Auditing domain $($domain.DNSRoot). Reports -> $OutputPath" -ForegroundColor Cyan

# Attributes pulled once for all user checks (one LDAP query instead of many)
$userProps = @(
    'SamAccountName', 'DisplayName', 'Enabled', 'LastLogonDate', 'PasswordLastSet',
    'PasswordNeverExpires', 'PasswordNotRequired', 'AllowReversiblePasswordEncryption',
    'DoesNotRequirePreAuth', 'ServicePrincipalName', 'TrustedForDelegation',
    'AdminCount', 'WhenCreated'
)
$users = Get-ADUser -Filter * -Properties $userProps @adParams

function Add-Finding {
    <# Records one check's result and writes its CSV. #>
    param(
        [Parameter(Mandatory)][string]$Check,
        [Parameter(Mandatory)][ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity,
        [Parameter(Mandatory)][string]$Why,
        [Parameter(Mandatory)][string]$Fix,
        [AllowNull()][object[]]$Items,
        [string]$Attack = '-'
    )
    $count = @($Items | Where-Object { $_ }).Count
    $file  = '{0:D2}_{1}.csv' -f ($findings.Count + 1), ($Check -replace '[^A-Za-z0-9]+', '_')
    if ($count -gt 0) {
        $Items | Export-Csv -Path (Join-Path $OutputPath $file) -NoTypeInformation -Encoding UTF8
    }
    $findings.Add([pscustomobject]@{
        Check    = $Check
        Severity = if ($count -gt 0) { $Severity } else { 'Pass' }
        Count    = $count
        Why      = $Why
        Fix      = $Fix
        Attack   = $Attack
        Csv      = if ($count -gt 0) { $file } else { '' }
    })
    $colour = if ($count -gt 0) { 'Yellow' } else { 'Green' }
    Write-Host ("  [{0,-8}] {1}: {2}" -f $(if ($count) { $Severity } else { 'Pass' }), $Check, $count) -ForegroundColor $colour
}

$userView = 'SamAccountName', 'DisplayName', 'Enabled', 'LastLogonDate', 'PasswordLastSet', 'WhenCreated'

# ---------------------------------------------------------------------------
# 1. Stale enabled accounts
#    LastLogonDate comes from lastLogonTimestamp, which replicates but can lag
#    by up to ~14 days, so it is fine for a 90-day threshold.
# ---------------------------------------------------------------------------
$stale = $users | Where-Object {
    $_.Enabled -and (
        ($_.LastLogonDate -and $_.LastLogonDate -lt $staleDate) -or
        (-not $_.LastLogonDate -and $_.WhenCreated -lt $staleDate)
    )
} | Select-Object $userView

Add-Finding -Check 'Stale enabled accounts' -Severity 'Medium' -Items $stale `
    -Why "Enabled accounts unused for $StaleDays+ days are rarely monitored; a leaked password goes unnoticed." `
    -Fix 'Confirm with the account owner or HR, then disable and move to a quarantine OU before deletion.' `
    -Attack 'T1078.002 Valid Accounts: Domain'

# ---------------------------------------------------------------------------
# 2. Passwords that never expire
# ---------------------------------------------------------------------------
$neverExpire = $users | Where-Object { $_.Enabled -and $_.PasswordNeverExpires } | Select-Object $userView
Add-Finding -Check 'Password never expires' -Severity 'Medium' -Items $neverExpire `
    -Why 'Long-lived passwords stay valid long after they may have been exposed.' `
    -Fix 'Remove the flag for people; move service accounts to gMSAs, which rotate passwords automatically.' `
    -Attack 'T1078.002 Valid Accounts: Domain'

# ---------------------------------------------------------------------------
# 3. Password not required
# ---------------------------------------------------------------------------
$notRequired = $users | Where-Object { $_.Enabled -and $_.PasswordNotRequired } | Select-Object $userView
Add-Finding -Check 'Password not required' -Severity 'High' -Items $notRequired `
    -Why 'PASSWD_NOTREQD lets an account be set with an empty password, bypassing the password policy.' `
    -Fix 'Set-ADUser <name> -PasswordNotRequired $false, then force a password reset.' `
    -Attack 'T1078.002 Valid Accounts: Domain'

# ---------------------------------------------------------------------------
# 4. Reversible encryption
# ---------------------------------------------------------------------------
$reversible = $users | Where-Object { $_.AllowReversiblePasswordEncryption } | Select-Object $userView
Add-Finding -Check 'Reversible password encryption' -Severity 'High' -Items $reversible `
    -Why 'Passwords are stored in a form that can be decrypted to plain text by anyone who dumps the AD database.' `
    -Fix 'Clear the flag and reset the password; check no legacy app (e.g. old CHAP/Digest auth) still needs it.' `
    -Attack 'T1003.006 OS Credential Dumping: DCSync'

# ---------------------------------------------------------------------------
# 5. Kerberoastable accounts (enabled users with an SPN; krbtgt excluded)
# ---------------------------------------------------------------------------
$kerberoastable = $users | Where-Object {
    $_.Enabled -and $_.ServicePrincipalName -and $_.SamAccountName -ne 'krbtgt'
} | Select-Object SamAccountName, DisplayName, PasswordLastSet, AdminCount,
    @{ n = 'SPNs'; e = { $_.ServicePrincipalName -join '; ' } }

Add-Finding -Check 'Kerberoastable accounts' -Severity 'High' -Items $kerberoastable `
    -Why 'Any domain user can request a service ticket for these accounts and crack it offline to recover the password.' `
    -Fix 'Use gMSAs, or 25+ character random passwords; enforce AES-only Kerberos; prioritise any with AdminCount=1.' `
    -Attack 'T1558.003 Kerberoasting'

# ---------------------------------------------------------------------------
# 6. AS-REP roastable accounts
# ---------------------------------------------------------------------------
$asrep = $users | Where-Object { $_.Enabled -and $_.DoesNotRequirePreAuth } | Select-Object $userView
Add-Finding -Check 'Pre-authentication disabled' -Severity 'High' -Items $asrep `
    -Why 'Without Kerberos pre-auth, an attacker needs no password at all to obtain crackable material for these accounts.' `
    -Fix 'Set-ADAccountControl <name> -DoesNotRequirePreAuth $false.' `
    -Attack 'T1558.004 AS-REP Roasting'

# ---------------------------------------------------------------------------
# 7. Unconstrained delegation (domain controllers legitimately have it)
# ---------------------------------------------------------------------------
$dcNames = (Get-ADDomainController -Filter * @adParams).Name
$unconstrainedComputers = Get-ADComputer -Filter 'TrustedForDelegation -eq $true' `
    -Properties TrustedForDelegation, OperatingSystem, LastLogonDate @adParams |
    Where-Object { $dcNames -notcontains $_.Name } |
    Select-Object Name, DNSHostName, OperatingSystem, LastLogonDate, @{ n = 'Type'; e = { 'Computer' } }
$unconstrainedUsers = $users | Where-Object { $_.TrustedForDelegation } |
    Select-Object @{ n = 'Name'; e = { $_.SamAccountName } }, @{ n = 'DNSHostName'; e = { '' } },
    @{ n = 'OperatingSystem'; e = { '' } }, LastLogonDate, @{ n = 'Type'; e = { 'User' } }
$unconstrained = @($unconstrainedComputers) + @($unconstrainedUsers)

Add-Finding -Check 'Unconstrained delegation' -Severity 'Critical' -Items $unconstrained `
    -Why 'Any account that authenticates to these hosts leaves a reusable TGT in memory, including Domain Admins.' `
    -Fix 'Switch to constrained or resource-based constrained delegation; mark admin accounts "sensitive and cannot be delegated".' `
    -Attack 'T1558 Steal or Forge Kerberos Tickets'

# ---------------------------------------------------------------------------
# 8. Privileged group membership (recursive). Groups found by well-known SID
#    so the check also works on non-English domains.
# ---------------------------------------------------------------------------
$privilegedSids = @(
    "$($domain.DomainSID)-512",   # Domain Admins
    "$($domain.DomainSID)-518",   # Schema Admins (root domain only)
    "$($domain.DomainSID)-519",   # Enterprise Admins (root domain only)
    'S-1-5-32-544',               # Administrators
    'S-1-5-32-548',               # Account Operators
    'S-1-5-32-549',               # Server Operators
    'S-1-5-32-551'                # Backup Operators
)
$privileged = foreach ($sid in $privilegedSids) {
    $group = Get-ADGroup -Filter "SID -eq '$sid'" @adParams
    if (-not $group) { continue }
    Get-ADGroupMember -Identity $group -Recursive @adParams |
        Where-Object objectClass -eq 'user' |
        ForEach-Object {
            $u = $users | Where-Object SamAccountName -eq $_.SamAccountName | Select-Object -First 1
            [pscustomobject]@{
                Group           = $group.Name
                SamAccountName  = $_.SamAccountName
                Enabled         = $u.Enabled
                LastLogonDate   = $u.LastLogonDate
                PasswordLastSet = $u.PasswordLastSet
            }
        }
}

Add-Finding -Check 'Privileged group members' -Severity 'Info' -Items $privileged `
    -Why 'Every member here can take over the domain. The list should be short, named and reviewed every quarter.' `
    -Fix 'Remove anyone without a current need; use separate admin accounts; add admins to Protected Users.' `
    -Attack 'T1078.002 Valid Accounts: Domain'

# ---------------------------------------------------------------------------
# 9. krbtgt password age
# ---------------------------------------------------------------------------
$krbtgt = Get-ADUser -Identity krbtgt -Properties PasswordLastSet @adParams
$krbAge = [int]((Get-Date) - $krbtgt.PasswordLastSet).TotalDays
$krbItem = if ($krbAge -gt 180) {
    [pscustomobject]@{ Account = 'krbtgt'; PasswordLastSet = $krbtgt.PasswordLastSet; AgeDays = $krbAge }
}
Add-Finding -Check 'krbtgt password older than 180 days' -Severity 'High' -Items $krbItem `
    -Why 'If the krbtgt hash was ever stolen, forged "golden tickets" keep working until this password is reset twice.' `
    -Fix 'Reset krbtgt twice, waiting for full replication between resets (Microsoft publishes a reset script).' `
    -Attack 'T1558.001 Golden Ticket'

# ---------------------------------------------------------------------------
# 10. Default domain password policy
# ---------------------------------------------------------------------------
$policy = Get-ADDefaultDomainPasswordPolicy @adParams
$policyIssues = @()
if ($policy.MinPasswordLength -lt 14)  { $policyIssues += [pscustomobject]@{ Setting = 'MinPasswordLength';  Value = $policy.MinPasswordLength;  Recommended = '14 or more' } }
if (-not $policy.ComplexityEnabled)    { $policyIssues += [pscustomobject]@{ Setting = 'ComplexityEnabled';  Value = $policy.ComplexityEnabled;  Recommended = 'True (or long passphrases plus banned-password list)' } }
if ($policy.LockoutThreshold -eq 0)    { $policyIssues += [pscustomobject]@{ Setting = 'LockoutThreshold';   Value = 0;                           Recommended = '5-10 attempts' } }
if ($policy.ReversibleEncryptionEnabled) { $policyIssues += [pscustomobject]@{ Setting = 'ReversibleEncryptionEnabled'; Value = $true; Recommended = 'False' } }

Add-Finding -Check 'Weak default password policy' -Severity 'Medium' -Items $policyIssues `
    -Why 'The default policy is the floor for every account that has no fine-grained policy applied.' `
    -Fix 'Edit the Default Domain Policy GPO; use fine-grained password policies for admins and service accounts.' `
    -Attack 'T1110 Brute Force'

# ---------------------------------------------------------------------------
# HTML summary
# ---------------------------------------------------------------------------
$sevOrder = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4; Pass = 5 }
$sorted   = $findings | Sort-Object { $sevOrder[$_.Severity] }, Check

$enc  = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
$rows = foreach ($f in $sorted) {
    "<tr class='$($f.Severity.ToLower())'><td>$(& $enc $f.Severity)</td><td>$(& $enc $f.Check)</td><td>$($f.Count)</td>" +
    "<td>$(& $enc $f.Why)</td><td>$(& $enc $f.Fix)</td><td>$(& $enc $f.Attack)</td><td>$(& $enc $f.Csv)</td></tr>"
}

$html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>AD Security Audit - $(& $enc $domain.DNSRoot)</title>
<style>
 body{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#1b1b1b}
 table{border-collapse:collapse;width:100%;font-size:.9rem}
 th,td{border:1px solid #ddd;padding:.5rem;vertical-align:top;text-align:left}
 th{background:#1f2937;color:#fff}
 tr.critical td:first-child{background:#7f1d1d;color:#fff}
 tr.high td:first-child{background:#dc2626;color:#fff}
 tr.medium td:first-child{background:#f59e0b}
 tr.info td:first-child{background:#3b82f6;color:#fff}
 tr.pass td:first-child{background:#16a34a;color:#fff}
</style></head><body>
<h1>Active Directory Security Audit</h1>
<p><b>Domain:</b> $(& $enc $domain.DNSRoot) &nbsp; <b>Run:</b> $(Get-Date -Format 'yyyy-MM-dd HH:mm') &nbsp;
<b>Users scanned:</b> $(@($users).Count) &nbsp; <b>Stale threshold:</b> $StaleDays days</p>
<table><tr><th>Severity</th><th>Check</th><th>Count</th><th>Why it matters</th><th>Fix</th><th>MITRE ATT&amp;CK</th><th>Details</th></tr>
$($rows -join "`n")
</table>
<p>Read-only scan. Validate every finding before changing production accounts.</p>
</body></html>
"@

$htmlPath = Join-Path $OutputPath 'ADAudit_Summary.html'
$html | Out-File -FilePath $htmlPath -Encoding UTF8

Write-Host "`nDone. Summary: $htmlPath" -ForegroundColor Cyan
$sorted | Select-Object Severity, Check, Count | Format-Table -AutoSize
