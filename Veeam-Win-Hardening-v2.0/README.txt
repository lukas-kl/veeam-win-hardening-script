VEEAM WINDOWS HARDENING v2.0
============================

Hardening of Veeam components and PAWs/jump hosts on Windows Server 2025 according to DISA STIG
(V1R4, all automatable rules), CIS (Stand-alone Benchmark v2.0.0, Level 2; a few settings from the
Member Server Benchmark v2.1.1) and the recommendations of the Veeam Security & Compliance Analyzer.

Version: 2.0. Test in a lab or on a VM with a snapshot before production use.
Author: Lukas Klostermann. Provided as is, without warranty. Use at your own risk.


CONCEPT: ONE PROFILE, NO CUSTOMIZATION
--------------------------------------

Like the Veeam Software Appliance, the hardening profile is fixed. The only choice is the role of
the server; everything else is applied together at the strictest automatable level:

  - OS hardening: DISA STIG + CIS Level 2 + Veeam SCA (registry, security policy, audit policy,
    user rights, services, features)
  - Microsoft Defender: real-time protection, exclusions per Veeam component (Veeam KBs),
    ASR rules; cloud protection (MAPS) off
  - Windows Defender Firewall: checks the Veeam rules; optional own rules restricted to your
    remote addresses
  - Base setup: volume label, NTP, power plan
  - Accounts: local administrators, optional service accounts (Veeam, MSSQL or other software).
    The built-in Administrator gets a new password and is disabled (network, batch and service
    logon are denied as well).
  - WinRE removal (asks for consent, irreversible)


CONTENTS
--------

  Veeam-Win-Hardening-v2.0.ps1   Script (engine, questions, report)
  README.txt                     This file
  catalog\manifest.json          SHA-256 of all catalog files (integrity check)
  catalog\os-hardening.json      504 settings (registry, secedit, auditpol, services, special cases)
                                 (5 of them are CIS values that stricter STIG values replace)
  catalog\defender-exclusions.json  Exclusions per Veeam component (KB1999 and others)
  catalog\firewall.json          Optional restricted inbound rules
  catalog\deviations.json        Deviation register (DEV-001 ff.)

The script creates the subfolder "reports" next to itself on the first run.


USAGE
-----

1. Extract the ZIP as an administrator to C:\Install, so that the folder
   C:\Install\Veeam-Win-Hardening-v2.0 is created (keep the folder
   structure, do not change the files).
2. Open Windows PowerShell 5.1 or PowerShell 7 as administrator:

     Set-Location C:\Install\Veeam-Win-Hardening-v2.0
     Get-ChildItem -Recurse -File | Unblock-File
     Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

     .\Veeam-Win-Hardening-v2.0.ps1 -SelfTest    # pre-flight check, no changes
     .\Veeam-Win-Hardening-v2.0.ps1 -AuditOnly   # select the roles, check only, write the report
     .\Veeam-Win-Hardening-v2.0.ps1              # questions, summary, apply, restart question

There are no other parameters. Under PowerShell 7 the script runs itself in Windows PowerShell 5.1
with the same parameters and execution policy.

The script asks all questions at the start and then runs without further prompts:

  1. Roles     Numbered list, several separated by commas (e.g. 2,8); detected roles are the
               default (Enter). PAW (jump host) can only be combined with the Console.
  2. Settings  NTP servers, optional remote addresses for own restricted firewall rules, new names
               for the built-in Administrator and Guest accounts (asked only while they have their
               default name in English, German, French, Spanish or Italian), WinRE removal.
  3. Accounts  New local administrator (required if no other enabled administrator exists),
               optional service accounts (several; each optionally in Administrators, which is
               required for accounts that run Veeam Backup & Replication services),
               "password never expires" (DEV-007), new password for the built-in Administrator.
               Passwords are checked against the policy that the hardening sets: at least
               15 characters, 3 of 4 character classes, must not contain the account name.
  4. Summary   Start with Enter. At the end the script offers a restart in 30 seconds.

All yes/no questions show (y/n, default: ...); Enter takes the default.

Additional Defender exclusions (e.g. repository folders, WAN or CDP cache on other volumes) are
added afterwards in Windows Security.

There is no automatic rollback: revert to a snapshot, or use journal.json (every change with its
previous value) and backup\ of the run for manual changes.


RESULTS
-------

Every run stores in reports\<timestamp>-<mode>\ (next to the script):

  report.html     Report for the browser
  report.csv      Semicolon separated, for Excel
  summary.json    Summary
  log.txt         Log (log.jsonl: the same as JSON lines)
  transcript.txt  PowerShell transcript
  journal.json    Every change with its previous value
  backup\         secedit, auditpol, Defender and firewall exports before the changes

The reports folder is accessible to Administrators and SYSTEM only. The script aborts if the
reports folder or one of its parent folders could be deleted, renamed or re-permissioned by
non-administrators (for example a folder created
or extracted by a standard user). Folders owned by Administrators or by one of its members are fine.

Exit codes: 0 = ok, 1 = aborted, 2 = at least one setting failed.


BEFORE OR AFTER THE VEEAM INSTALLATION
-------------------------------------

The script can run on a fresh server before Veeam is installed and on existing installations.
A second run only changes what is not compliant.

  - Before the installation: select the roles that will be installed. Folder exclusions are set
    from the KBs for folders that already exist; folders created by the setup, paths from the
    Veeam registry and the process exclusions named in the KBs need the installed product, and
    the Veeam firewall rules are created by the setup. Run the script again after the
    installation (and after Veeam upgrades).
  - Existing installations: services that run as the built-in Administrator are detected and
    the script asks before disabling it. Credentials stored in Veeam for managed servers
    (e.g. .\Administrator) are not detected: change them to the new administrator.


IMPORTANT NOTES
---------------

  - Workgroup is the target scenario. In a domain, GPOs may override local values.
  - SMB: minimum version 3.1.1 and mandatory encryption (client and server) can lock out older
    NAS/SMB repositories.
  - WinRM and the Remote Registry are disabled (SCA): remote PowerShell is no longer possible.
    RDP stays enabled (DEV-001), limited to the group Remote Desktop Users.
  - IPv6 is disabled (effective after restart).
  - LocalAccountTokenFilterPolicy = 1 on all roles (DEV-003, deviation from CIS 18.4.1 and
    STIG WN25-MS-000020): Local administrators other than the built-in Administrator keep their
    full token on network logons. Required in a workgroup to add managed servers with a local
    account (KB4185) and to deploy agents of Veeam Recovery Orchestrator, Veeam ONE and VSPC to
    the VBR server.
  - Agent accounts (Veeam Recovery Orchestrator, Veeam ONE, VSPC): Use a service account created
    by the script and add it to Administrators. Interactive administrators created by the
    script are denied "log on as a service" (DEV-011), so agents cannot run under them.
  - "Allow log on locally" is limited to Administrators: Veeam ONE users without administrator
    rights cannot sign in to the Veeam ONE clients.
  - The built-in Administrator and Guest accounts are renamed at the end of the run. After the
    restart, sign in with the new administrator.
  - ASR: 15 rules (13 block, 2 audit). Review events 1121 (block) and 1122 (audit) in
    Microsoft-Windows-Windows Defender/Operational.
  - Defender: Folders and file extensions are excluded as listed in the Veeam KBs. Process
    exclusions are set with the full path only, only for programs that a KB names (Veeam Agent
    for Windows, VSPC management agent) and only if file and folder are writable by
    administrators only. Unlike the AV script v1.1, the script does not add every .exe in the
    Veeam folders by name: A name-only process exclusion applies to any process with that name,
    wherever it runs from.
  - Firewall: the remote addresses question rejects keywords such as Any/Internet and networks
    larger than /8 (IPv4) or /16 (IPv6).
  - Per-user exclusions are set for all existing local profiles; profiles created later need
    another run.
  - The location C:\Install\Veeam-Win-Hardening-v2.0 inherits write permissions for authenticated
    users. The script reports this as deviation DEV-010 and continues.
  - The catalog files are protected by SHA-256 hashes. Do not edit them and do not convert line
    endings; otherwise the script does not start.
  - A restart is required after applying. The WinRE removal is irreversible.
