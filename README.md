## Disclaimer:
I do not guarantee that the script runs error-free in every environment. The tests are not complete, and the hardening settings do not fit every environment. The script is meant to simplify and standardize the hardening of Veeam systems on Windows. Please review the script and the catalog, test it in a lab and use it at your own risk. There is no automatic rollback.

## Overview:
One script to harden Veeam components and Privileged Access Workstations (PAWs) on Windows Server 2025. It replaces the Hardening script, the PAW script and the AV script of the v1.x line. Like the Veeam Software Appliance, the profile is fixed: You only select the role of the server.

- DISA STIG for Windows Server 2025 (V1R4, all automatable rules), CIS Level 2 (Stand-alone Benchmark v2.0.0, plus a few rules from the Member Server Benchmark v2.1.1) and the recommendations of the Veeam Security & Compliance Analyzer – 504 settings in a JSON catalog
- Microsoft Defender exclusions per Veeam component (Veeam KBs, no wildcards) and 15 ASR rules
- Windows Defender Firewall: Profiles on with logging, Veeam rules checked, optional restricted rules for your remote addresses
- Audit mode with HTML and CSV report, and a register of the deliberate deviations from CIS/STIG

## Requirements and procedure:
- Windows Server 2025 (build 26100 or later)
- Tested with Veeam Data Platform (VDP) v13.2
- Windows PowerShell 5.1 or PowerShell 7 (the script continues in Windows PowerShell 5.1)
- Administrator rights. The target is a workgroup server; in a domain, GPOs can override the local values.
- For new and existing installations, before or after the Veeam installation (see ReadMe)
  1.	Download the release ZIP and extract it as administrator to C:\Install.
  2.	Open Windows PowerShell as administrator and run:
      Set-Location C:\Install\Veeam-Win-Hardening-v2.0
      Get-ChildItem -Recurse -File | Unblock-File
      Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
 
      .\Veeam-Win-Hardening-v2.0.ps1 -SelfTest    # pre-flight check, no changes
      .\Veeam-Win-Hardening-v2.0.ps1 -AuditOnly   # check only, writes the report
      .\Veeam-Win-Hardening-v2.0.ps1              # questions, summary, apply, restart

  3.	Select the roles. Several roles can be combined; a PAW only with the Veeam console.
  4.	Answer the questions: NTP servers, optional firewall remote addresses (not for a PAW) and, on a backup server with own rules, whether it is connected to Veeam Recovery Orchestrator, two optional Defender exclusions if Defender is the active antivirus (C:\VeeamFLR\ and, on a backup or Cloud Connect server, the repository file extensions if it holds a local Windows repository), new names for the built-in Administrator and Guest (only if they still have the default name), WinRE removal (only if WinRE exists), new local administrator, optional service accounts (not for a PAW), “password never expires” for the new accounts and the new password for the built-in Administrator.
  5.	Check the summary and start. Restart the server when the script asks.

## Test the script on a VM with a snapshot first.

## Additional information:
- Every run creates reports\<timestamp>-apply\ or reports\<timestamp>-auditonly\ next to the script with report.html, report.csv, summary.json, the log files, a transcript, journal.json (every change with its previous value) and backup\.
- Exit codes: 0 ok, 1 aborted, 2 at least one setting failed.
- The built-in Administrator is disabled. Sign in with the new administrator after the restart.
- Important: SMB 3.1.1 with mandatory encryption can lock out older NAS/SMB repositories. WinRM and Remote Registry are disabled. RDP stays enabled (DEV-001).
- Important: LocalAccountTokenFilterPolicy is set to 1 on all roles (DEV-003). Local administrators keep their full token on network logons, so managed servers can be added with a local account and agents can be deployed to the VBR server.
- Important: Credential Guard, memory integrity (HVCI) and the protected LSASS are configured with UEFI lock and cannot be turned off via the registry or GPO afterwards. They need VBS-capable hardware or VM settings; check the drivers first (older tape, Fibre Channel or agent drivers may not load), especially on Direct SAN proxies. PowerShell script block logging and transcription are switched on.
- Important: WinRE removal is irreversible and only done after your consent.
- Run the script again after the Veeam installation and after Veeam upgrades.
- Recommendation: Set the DNS suffix in both places: In the network settings of the adapter and under Computer Name/Domain Changes > More (Primary DNS suffix of this computer). Use the same DNS name in both, so that the server has a full FQDN.
- Deliberate deviations (DEV-001 to DEV-012) are listed in the report where they apply.
- The 504 settings and the firewall rules are listed in the appendix of the ReadMe, the Defender exclusions per role as counts. The complete lists are in the catalog\ folder.

## Documentation:
- ReadMe v2.0 (PDF) and change log (PDF)
- Blog post: https://disaster-und-recovery.de/29-veeam-windows-hardening-script-v2-0/
