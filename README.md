# Security-Labs

Hands-on security labs and practical sysadmin and security scripts, with one new lab added every week.

Each lab pairs a **working tool** with a **write-up**: why the issue matters, how attackers abuse it, how to find it, and how to fix it. Where they apply, labs are mapped to **MITRE ATT&CK** techniques and **CISSP** domains.

I'm an IT professional with about 10 years in system and network administration and government land-administration systems, and I'm working towards security leadership. This repo is where I build and document what I'm learning.

## Labs

| # | Lab | Focus | Tooling | ATT&CK |
|---|-----|-------|---------|--------|
| 01 | [Active Directory Security Audit](./labs/01-ad-security-audit/) | Identity & access | PowerShell | T1558.003, T1558.004, T1558.001, T1078.002 |

## How the repo is organised

```
labs/
  NN-short-name/
    README.md      # write-up: context, attack, detection, remediation, references
    <script>       # the tool for the lab (read-only by default)
```

## Ground rules

- **Read-only by default.** Scripts audit and report. Anything that changes a system is clearly labelled and asks for confirmation first.
- **Authorised use only.** Run these only on systems you own or have written permission to assess.
- **Test in a lab first.** Each write-up includes steps to build a safe practice environment.

## Connect

Feedback and suggestions for topics are welcome. Please open an issue.
