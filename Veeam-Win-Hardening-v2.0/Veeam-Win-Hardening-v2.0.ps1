#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Veeam Win Hardening v2.0 - hardening of Veeam components and PAWs on Windows Server 2025.

.DESCRIPTION
    Combines the scripts "Veeam Win Hardening Script v1.3", "... PAW v1.3" and "Veeam Win AV Script v1.1".
    The settings live in the JSON catalog (subfolder "catalog"); this script contains the engine, menu and report.

    Like the Veeam Software Appliance, the hardening profile is fixed and not customizable:
    - Baseline: DISA STIG plus CIS Level 2 (strictest automatable level), Veeam SCA recommendations.
    - Everything is applied together: base setup, OS hardening, accounts, Microsoft Defender (exclusions, ASR),
      Windows Defender Firewall and WinRE removal (irreversible, asks for consent).
    - The built-in Administrator gets a new password and is disabled at the end (a new local administrator is created
      first if needed); network, batch and service logon are denied for it as well.

    How it works: the script asks all questions at the start (roles, NTP servers, firewall remote addresses, connection to
    Veeam Recovery Orchestrator, Defender options for C:\VeeamFLR\ and the repository file extensions, new names for the
    built-in accounts, WinRE, administrators, service accounts and passwords), shows a summary and then runs without
    further prompts. At the end it offers a restart.

    There is no automatic rollback. Every run folder contains journal.json (every change with its previous
    value) and backup\ (secedit, auditpol, Defender and firewall exports) for reference.

.PARAMETER AuditOnly
    Check only and write the report, change nothing. Asks for the roles only.

.PARAMETER SelfTest
    Pre-flight check only, no changes: PowerShell version and edition, 64-bit, admin, build, cmdlets, system programs,
    catalog, permissions on script, catalog and output folders. Exit code 0 = ready, 1 = errors.

.EXAMPLE
    .\Veeam-Win-Hardening-v2.0.ps1
    Answer the questions, confirm the summary, the hardening runs.

.EXAMPLE
    .\Veeam-Win-Hardening-v2.0.ps1 -AuditOnly
    Select the roles, the script checks everything and writes the report.

.NOTES
    Author  : Lukas Klostermann
    Version : 2.0
    Target  : Windows Server 2025, Windows PowerShell 5.1 (can be started from PowerShell 7, then runs in 5.1), Veeam Backup & Replication v13
    Output  : reports\<timestamp>-apply\ or reports\<timestamp>-auditonly\ next to the script (e.g. C:\Install\Veeam-Win-Hardening-v2.0\reports\...)
    Exit    : 0 = done, 1 = aborted (or self-test errors), 2 = at least one setting failed (see the report)
    Test in a lab environment before production use.
#>
[CmdletBinding()]
param(
    [switch]$AuditOnly,

    [switch]$SelfTest
)

# Under PowerShell 7 (Core) the script continues in Windows PowerShell 5.1: LocalAccounts, ServerManager and others are only
# available through the compatibility layer in PowerShell 7 (deserialized objects). Parameters are passed unchanged,
# the execution policy of the calling session is kept and the exit code is passed through.
if ($PSVersionTable.PSEdition -eq 'Core') {
    $winPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not $IsWindows -or -not (Test-Path -LiteralPath $winPs)) { Write-Host 'Windows PowerShell 5.1 not found. The script requires Windows Server.' -ForegroundColor Red; exit 1 }
    $bound = @{}
    foreach ($k in $PSBoundParameters.Keys) {
        $v = $PSBoundParameters[$k]
        if ($v -is [System.Management.Automation.SwitchParameter]) { $v = $v.IsPresent }
        $bound[$k] = $v
    }
    # Pass parameters and path as Base64: no quotes in the command, so parameter values cannot inject code.
    $b64 = { param([string]$Text) [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Text)) }
    $jsonB64 = & $b64 (ConvertTo-Json -InputObject $bound -Depth 4 -Compress)
    $selfB64 = & $b64 $PSCommandPath
    $dec = '[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(''{0}''))'
    $cmd = ('$p = ConvertFrom-Json ({0}); $s = {1}; $h = @{{}}; foreach ($x in $p.PSObject.Properties) {{ $h[$x.Name] = $x.Value }}; & $s @h; exit $LASTEXITCODE' -f ($dec -f $jsonB64), ($dec -f $selfB64))
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($cmd))
    $policy = [string](Get-ExecutionPolicy)
    Write-Host ('PowerShell {0} detected - running in Windows PowerShell 5.1 (execution policy {1}).' -f $PSVersionTable.PSVersion, $policy) -ForegroundColor Cyan
    & $winPs -NoLogo -NoProfile -ExecutionPolicy $policy -EncodedCommand $encoded
    exit $LASTEXITCODE
}

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Script:ToolVersion = '2.0'
$CatalogPath = Join-Path -Path $PSScriptRoot -ChildPath 'catalog'

# Fixed hardening profile (not customizable, like the Veeam Software Appliance):
# strictest automatable level, every module, cloud protection (MAPS) off, no folder-wide process exclusions.
$Baseline = 'STIG'
$Modules = @('BaseSetup', 'OSHardening', 'Accounts', 'Defender', 'Firewall', 'WinRE')
$Mode = 'Apply'
if ($AuditOnly) { $Mode = 'Audit' }
$SystemType = 'Veeam'
# Reports, journal and backups: subfolder "reports" next to the script (created and protected on the first run).
$OutputRoot = Join-Path -Path $PSScriptRoot -ChildPath 'reports'
$VolumeLabel = 'OSDisk'
# Logon notice: neutral text, no DoD text (DEV-005)
$LogonBannerTitle = 'Authorized use only'
$LogonBannerText = 'This system is for authorized use only. Activity is logged and may be monitored. Unauthorized access is prohibited.'

# Answers from the questions at the start (Show-VwhMenu)
[string[]]$Components = @()
[string[]]$NtpServers = @()
[string[]]$FirewallRemoteAddress = @()
$RenameAdministratorTo = ''
$RenameGuestTo = ''
$Script:WinReConsent = $false
# Own firewall rules for the deployment of the Veeam Recovery Orchestrator agent (backup server only, asked at the start).
$Script:VroConnected = $false
# Defender options (asked at the start of an apply run, default no; see defender-exclusions.json, "rules").
# C:\VeeamFLR\ (KB1999 optional): an excluded folder is also skipped by on-demand malware scans of mounted backups.
$Script:DefenderExcludeFlr = $false
# Repository file extensions on the backup server / Cloud Connect server (exclusions apply to the whole system).
$Script:DefenderLocalRepository = $false
# Result of the control file of Test-VwhDefenderExtensionExclusion (determined once per run).
$Script:DefenderControlState = $null
$Script:NewAccounts = New-Object System.Collections.Generic.List[object]
$Script:BuiltinAdminPassword = $null
$Script:DisableBuiltinAdmin = $true
$Script:PasswordNeverExpires = $false
$Script:MinPasswordLength = 15

#region ---------------------------------------------------------------- Constants
$Script:LevelRank    = @{ 'Core' = 0; 'L1' = 1; 'L2' = 2; 'STIG' = 3 }
$Script:BaselineRank = @{ 'CIS-L1' = 1; 'CIS-L2' = 2; 'STIG' = 3 }
$Script:SidAdministrators      = 'S-1-5-32-544'
$Script:SidRemoteDesktopUsers  = 'S-1-5-32-555'
$Script:SidGuests              = 'S-1-5-32-546'
$Script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$Script:CatalogCache = @{}
$Script:TrustedSidCache = $null
# Always call system programs with their full path (no hijacking through PATH)
$Script:Sys32 = Join-Path $env:SystemRoot 'System32'
# Order = execution order. OSHardening runs before Accounts so that new passwords are already subject to the policy (length, complexity).
$Script:AllModules = $Modules
$Script:PendingRenames = New-Object System.Collections.Generic.List[object]
# Account checks of the OS catalog run after the Accounts module, so the report shows the state after the account changes.
$Script:DeferredAccountChecks = New-Object System.Collections.Generic.List[object]
# Descriptions of the accounts the script creates (also used to detect them in later runs, see DEV-002/DEV-007).
$Script:DescAdmin = 'Local administrator (Veeam Win Hardening)'
$Script:DescService = 'Service account (Veeam Win Hardening)'
# Descriptions used by earlier versions of the script (still recognized).
$Script:DescAdminLegacy = 'Local administrator (Veeam Windows Hardening)'
$Script:DescServiceLegacy = 'Service account (Veeam Windows Hardening)'
$Script:AccountCheckFunctions = @('PasswordRequired', 'PasswordExpiryCheck', 'BuiltinAdminPasswordAge')
$Script:DevFlags = @{ ServiceAccount = $false; PasswordNeverExpires = $false; ServiceSidsKept = $false; RdpRestricted = $false; UntrustedLocation = $false }
#endregion

#region ---------------------------------------------------------------- Logging and results
$Script:Ctx = [ordered]@{
    RunId       = (Get-Date).ToString('yyyyMMdd-HHmmss')
    RunDir      = $null
    LogFile     = $null
    JsonlFile   = $null
    Journal     = New-Object System.Collections.Generic.List[object]
    Results     = New-Object System.Collections.Generic.List[object]
    System      = $null
    Errors      = 0
    Changes     = 0
}

function Write-VwhLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('info', 'success', 'warn', 'error')][string]$Level = 'info',
        [string]$Component = '',
        [string]$Id = ''
    )
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff zzz')
    $prefix = ''
    if ($Component) { $prefix += "[$Component] " }
    if ($Id) { $prefix += "[$Id] " }
    $line = '{0} [{1}] {2}{3}' -f $ts, $Level.ToUpper(), $prefix, $Message
    switch ($Level) {
        'success' { Write-Host $line -ForegroundColor Green }
        'warn'    { Write-Host $line -ForegroundColor Yellow }
        'error'   { Write-Host $line -ForegroundColor Red }
        default   { Write-Host $line }
    }
    if ($Script:Ctx.LogFile) {
        [System.IO.File]::AppendAllText($Script:Ctx.LogFile, $line + "`r`n", $Script:Utf8NoBom)
        $obj = [ordered]@{ timestamp = $ts; level = $Level; component = $Component; id = $Id; message = $Message }
        [System.IO.File]::AppendAllText($Script:Ctx.JsonlFile, ((New-Object PSObject -Property $obj) | ConvertTo-Json -Compress) + "`r`n", $Script:Utf8NoBom)
    }
}

function Get-VwhErrorText {
    # Error message with the script line that raised it (for the log of the main block and the post-module steps).
    param($ErrorRecord)
    $text = [string]$ErrorRecord
    try {
        if ($ErrorRecord.Exception) { $text = [string]$ErrorRecord.Exception.Message }
        $inv = $ErrorRecord.InvocationInfo
        if ($inv -and $inv.ScriptLineNumber -gt 0) {
            $src = ([string]$inv.Line).Trim()
            if ($src.Length -gt 200) { $src = $src.Substring(0, 200) + '...' }
            $text += (' (line {0}: {1})' -f $inv.ScriptLineNumber, $src)
        }
    } catch { }
    return $text
}

function Add-VwhResult {
    param(
        [string]$Module, [string]$Id, [string]$Title, [string]$Category = '', [string]$Type = '', [string]$Level = '',
        [string]$Cis = '', [string]$Stig = '', [bool]$Sca = $false,
        [string]$Expected = '', [string]$Actual = '',
        [ValidateSet('Compliant', 'NonCompliant', 'Changed', 'Failed', 'NotApplicable', 'Skipped', 'Info')][string]$Status,
        [string]$Message = ''
    )
    $r = [pscustomobject][ordered]@{
        Module = $Module; Id = $Id; Title = $Title; Category = $Category; Type = $Type; Level = $Level
        CIS = $Cis; STIG = $Stig; SCA = $Sca; Expected = $Expected; Actual = $Actual; Status = $Status; Message = $Message; Source = ''
    }
    $Script:Ctx.Results.Add($r)
    if ($Status -eq 'Failed') { $Script:Ctx.Errors++ }
    if ($Status -eq 'Changed') { $Script:Ctx.Changes++ }
    $lvl = 'info'
    if ($Status -eq 'Changed') { $lvl = 'success' } elseif ($Status -eq 'Failed') { $lvl = 'error' } elseif ($Status -eq 'NonCompliant') { $lvl = 'warn' }
    $txt = '{0}: {1}' -f $Status, $Title
    if ($Message) { $txt += " ($Message)" }
    Write-VwhLog -Message $txt -Level $lvl -Component $Module -Id $Id
}

function Add-VwhJournal {
    param([Parameter(Mandatory = $true)][hashtable]$Entry)
    $Entry['timestamp'] = (Get-Date).ToString('o')
    $Script:Ctx.Journal.Add((New-Object PSObject -Property $Entry))
    Save-VwhJournal
}

function Save-VwhJournal {
    if (-not $Script:Ctx.RunDir) { return }
    $path = Join-Path $Script:Ctx.RunDir 'journal.json'
    $json = ConvertTo-Json -InputObject @($Script:Ctx.Journal.ToArray()) -Depth 6
    # Write to a new file first and then replace: an interrupted run never leaves a truncated journal.
    $tmp = $path + '.new'
    [System.IO.File]::WriteAllText($tmp, $json, $Script:Utf8NoBom)
    try {
        if (Test-Path -LiteralPath $path) { [System.IO.File]::Replace($tmp, $path, [NullString]::Value) }
        else { [System.IO.File]::Move($tmp, $path) }
    } catch {
        # e.g. a scanner holds the file briefly: write directly instead
        [System.IO.File]::WriteAllText($path, $json, $Script:Utf8NoBom)
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

function New-VwhProtectedAcl {
    # Owner Administrators, full control for Administrators and SYSTEM only, no inheritance from the parent.
    $admins = New-Object System.Security.Principal.SecurityIdentifier($Script:SidAdministrators)
    $system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($admins)
    foreach ($sid in @($admins, $system)) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    return $acl
}
function New-VwhProtectedDirectory {
    # Creates the folder with the protected ACL in one step (no window in which other users could plant files or
    # junctions) and verifies the result: plain folder, empty, owner and write permissions trusted.
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-Path -LiteralPath $Path) { throw "Folder $Path already exists." }
    [void][System.IO.Directory]::CreateDirectory($Path, (New-VwhProtectedAcl))
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Folder $Path is a reparse point." }
    if (@(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop).Count -gt 0) { throw "Folder $Path is not empty after creation." }
    if (-not (Test-VwhDirectoryTrusted -Path $Path)) { throw "Folder $Path could not be protected (owner or permissions)." }
}
function Get-VwhTrustedSids {
    # Principals that may own or change the script, catalog and reports folders: Administrators, SYSTEM,
    # TrustedInstaller, the executing account and every member of Administrators (e.g. another administrator who
    # extracted the ZIP: owner and CREATOR OWNER entry are then that account). Computed once per run.
    if ($null -eq $Script:TrustedSidCache) {
        $list = @($Script:SidAdministrators, 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
            [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        try { $list += @(Get-VwhGroupMemberSids -GroupSid $Script:SidAdministrators) } catch { }
        $Script:TrustedSidCache = @($list | Where-Object { $_ } | Select-Object -Unique)
    }
    return $Script:TrustedSidCache
}

function Test-VwhPathChainSafe {
    # The folder and all parent folders must not be replaceable by other users: owner trusted and no Allow entry for
    # others with Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership or GenericAll (whoever holds
    # one of these could rename the folder and put a junction in its place). Plain write access (e.g. Users may create
    # folders below C:\) is allowed. Returns '' if safe, otherwise the reason. Inherit-only entries are ignored.
    param([Parameter(Mandatory = $true)][string]$Path)
    $trusted = Get-VwhTrustedSids
    $bad = [System.Security.AccessControl.FileSystemRights]'Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    $cur = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    while ($cur) {
        if (Test-Path -LiteralPath $cur) {
            $di = New-Object System.IO.DirectoryInfo(($cur + '\'))
            $acl = $null; $owner = ''
            try {
                $acl = Get-Acl -LiteralPath $di.FullName
                $owner = (New-Object System.Security.Principal.NTAccount($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
            } catch { return "$cur (permissions cannot be read)" }
            if ($trusted -notcontains $owner) { return "$cur (owner $($acl.Owner))" }
            foreach ($ace in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
                if ([string]$ace.AccessControlType -ne 'Allow') { continue }
                if (($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
                $sid = $ace.IdentityReference.Value
                if ($sid -eq 'S-1-3-0' -or $trusted -contains $sid) { continue }
                $r = [int64]$ace.FileSystemRights
                if ((($r -band [int64]$bad) -ne 0) -or (($r -band 0x10000000) -ne 0)) { return "$cur ($sid may delete, rename or change permissions)" }
            }
        }
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if (-not $parent -or $parent -eq $cur) { break }
        $cur = $parent.TrimEnd('\')
    }
    return ''
}

function Test-VwhDirectoryTrusted {
    # $true if the owner and all write permissions (folder or file) belong only to Administrators, SYSTEM, TrustedInstaller
    # or the executing (elevated) account. CREATOR OWNER is ignored: without a create right of its own it grants no access.
    # -AllowServiceSids: also accept service SIDs (NT SERVICE\..., S-1-5-80-*), e.g. for program folders of a service.
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$AllowServiceSids)
    $trusted = Get-VwhTrustedSids
    $acl = $null; $owner = ''
    try {
        $acl = Get-Acl -LiteralPath $Path
        $owner = (New-Object System.Security.Principal.NTAccount($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch { return $false }
    if ($trusted -notcontains $owner) { return $false }
    # Write-type rights as single bits. The combined names Modify and FullControl also contain the read bits and
    # must not be used as a mask (a plain read entry for Users would count as write access):
    # WriteData 0x2, AppendData 0x4, WriteExtendedAttributes 0x10, DeleteSubdirectoriesAndFiles 0x40, WriteAttributes 0x100,
    # Delete 0x10000, ChangePermissions 0x40000, TakeOwnership 0x80000, GENERIC_ALL 0x10000000, GENERIC_WRITE 0x40000000.
    $write = [int64]0x500D0156
    foreach ($ace in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if ([string]$ace.AccessControlType -ne 'Allow') { continue }
        if (([int64]$ace.FileSystemRights -band $write) -eq 0) { continue }
        $sid = $ace.IdentityReference.Value
        if ($sid -eq 'S-1-3-0') { continue }
        if ($AllowServiceSids -and $sid -like 'S-1-5-80-*') { continue }
        if ($trusted -notcontains $sid) { return $false }
    }
    return $true
}

function Invoke-VwhNative {
    # Runs a system program and returns its exit code and output (stdout and stderr) as text. In Windows PowerShell 5.1,
    # stderr lines redirected with 2>&1 become error records that stop the script under ErrorActionPreference Stop
    # (e.g. "reg load" of a profile that is in use); therefore the preference is lowered locally for the call.
    param([Parameter(Mandatory = $true)][string]$FilePath, [string[]]$ArgumentList = @())
    $ErrorActionPreference = 'Continue'
    $lines = @(& $FilePath @ArgumentList 2>&1 | ForEach-Object { [string]$_ })
    return [pscustomobject]@{ ExitCode = [int]$LASTEXITCODE; Output = ($lines -join [Environment]::NewLine) }
}

function New-VwhTempPath {
    # Temporary files in the protected run folder instead of %TEMP% (as SYSTEM this is C:\Windows\Temp, writable for users).
    param([Parameter(Mandatory = $true)][string]$Extension)
    $dir = $env:TEMP
    if ($Script:Ctx.RunDir) { $dir = Join-Path $Script:Ctx.RunDir 'tmp' }
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
    return (Join-Path $dir ('vwh-{0}.{1}' -f [guid]::NewGuid().ToString('N'), $Extension))
}

function Initialize-VwhRun {
    param([string]$Suffix)
    # Administrators and SYSTEM only: journal and backups must not be tampered with.
    # A new folder is protected by the script. An existing folder is never changed;
    # if others may write there, this is reported (DEV-010) and the run folder below it is protected.
    if (-not (Test-Path -LiteralPath $OutputRoot)) {
        $parentDir = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($OutputRoot))
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) { New-Item -Path $parentDir -ItemType Directory -Force | Out-Null }
        try { New-VwhProtectedDirectory -Path $OutputRoot }
        catch { throw "Output folder $OutputRoot cannot be created protected: $($_.Exception.Message)" }
    }
    # Journal, backups and temporary secedit files must not be redirectable by other users.
    $chain = Test-VwhPathChainSafe -Path $OutputRoot
    if ($chain) { throw "Output folder $OutputRoot is not safe: $chain. The script folder and its parent folders must be owned by Administrators (copy or extract the folder as an administrator) and other users must not be able to delete or re-permission them." }
    if (-not (Test-VwhDirectoryTrusted -Path $OutputRoot)) {
        $Script:DevFlags['UntrustedLocation'] = $true
        Write-Host ("Note: output folder $OutputRoot is writable for other users (DEV-010). The run folder will be protected.") -ForegroundColor Yellow
    }
    $runDir = Join-Path $OutputRoot ('{0}-{1}' -f $Script:Ctx.RunId, $Suffix)
    # Never reuse a run folder (same second or created in advance)
    if (Test-Path -LiteralPath $runDir) { $runDir = '{0}-{1}' -f $runDir, ([guid]::NewGuid().ToString('N').Substring(0, 6)) }
    $Script:Ctx.RunDir = $runDir
    New-VwhProtectedDirectory -Path $Script:Ctx.RunDir
    New-Item -Path (Join-Path $Script:Ctx.RunDir 'backup') -ItemType Directory -Force | Out-Null
    $Script:Ctx.LogFile = Join-Path $Script:Ctx.RunDir 'log.txt'
    $Script:Ctx.JsonlFile = Join-Path $Script:Ctx.RunDir 'log.jsonl'
}
#endregion

#region ---------------------------------------------------------------- Catalog
function Test-VwhCatalogIntegrity {
    $manifestPath = Join-Path $CatalogPath 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath)) { throw "Catalog manifest missing: $manifestPath" }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($p in $manifest.files.PSObject.Properties) {
        $file = Join-Path $CatalogPath $p.Name
        if (-not (Test-Path -LiteralPath $file)) { throw "Catalog file missing: $file" }
        # Read once: the hash is computed over the same bytes that are parsed later (no change between check and use).
        $bytes = [System.IO.File]::ReadAllBytes($file)
        $sha = New-Object System.Security.Cryptography.SHA256Cng
        $hash = ''
        try { $hash = ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '') } finally { $sha.Dispose() }
        if ($hash -ne ([string]$p.Value).ToUpperInvariant()) {
            throw "Integrity check failed for $($p.Name). Expected $($p.Value), found $hash. The catalog was modified; use an unchanged copy of the release package."
        }
        $Script:CatalogCache[[string]$p.Name] = $Script:Utf8NoBom.GetString($bytes).TrimStart([char]0xFEFF)
    }
    Write-VwhLog -Message ('Catalog integrity verified ({0} files, version {1}).' -f @($manifest.files.PSObject.Properties).Count, $manifest.catalogVersion) -Level success -Component 'Catalog'
    return $manifest
}

function Import-VwhCatalog {
    # Only catalog files verified by Test-VwhCatalogIntegrity (content from memory, not read again from disk).
    param([Parameter(Mandatory = $true)][string]$Name)
    if (-not $Script:CatalogCache.ContainsKey($Name)) { throw "Catalog file $Name was not verified against the manifest." }
    return ($Script:CatalogCache[$Name] | ConvertFrom-Json)
}

function Get-VwhProp {
    # Reads an optional property of a JSON object (safe under StrictMode).
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $Default }
    return $p.Value
}

function Test-VwhApplies {
    param($Item)
    $rank = $Script:LevelRank[[string]$Item.level]
    if ($null -eq $rank) { return $false }
    if ($rank -gt $Script:BaselineRank[$Baseline]) { return $false }
    $ex = @(Get-VwhProp $Item 'excludeRoles' @())
    if ($SystemType -and ($ex -contains $SystemType)) { return $false }
    # maxLevel: the entry applies up to this level only (e.g. a CIS value replaced by a stricter value with baseline STIG).
    $maxLvl = [string](Get-VwhProp $Item 'maxLevel' '')
    if ($maxLvl -and $Script:LevelRank.ContainsKey($maxLvl) -and $Script:BaselineRank[$Baseline] -gt $Script:LevelRank[$maxLvl]) { return $false }
    $exComp = @(Get-VwhProp $Item 'excludeComponents' @())
    if ($exComp.Count -gt 0 -and @($Components | Where-Object { $exComp -contains $_ }).Count -gt 0) { return $false }
    $scope = @(Get-VwhProp $Item 'scope' @())
    if ($scope.Count -gt 0) {
        $current = 'Workgroup'
        if ($Script:Ctx.System.PartOfDomain) { $current = 'Domain' }
        if ($scope -notcontains $current) { return $false }
    }
    return $true
}
#endregion

#region ---------------------------------------------------------------- System information
function Get-VwhSystemInfo {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $info = [ordered]@{
        ComputerName = $env:COMPUTERNAME
        OS           = $os.Caption
        Build        = [int]$os.BuildNumber
        PartOfDomain = [bool]$cs.PartOfDomain
        Domain       = $cs.Domain
        PSVersion    = $PSVersionTable.PSVersion.ToString()
        SecureBoot   = $null
        Tpm          = $null
        VbsRunning   = $null
        DefenderMode = $null
        PendingReboot = $false
    }
    try { $info.SecureBoot = [bool](Confirm-SecureBootUEFI) } catch { $info.SecureBoot = $false }
    try { $t = Get-Tpm; $info.Tpm = [bool]($t.TpmPresent -and $t.TpmReady) } catch { $info.Tpm = $false }
    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        $info.VbsRunning = ($dg.VirtualizationBasedSecurityStatus -eq 2)
    } catch { $info.VbsRunning = $false }
    try { $info.DefenderMode = (Get-MpComputerStatus -ErrorAction Stop).AMRunningMode } catch { $info.DefenderMode = 'unknown' }
    $pending = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach ($k in $pending) { if (Test-Path -LiteralPath $k) { $info.PendingReboot = $true } }
    $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue
    if ($sm) { $info.PendingReboot = $true }
    return (New-Object PSObject -Property $info)
}

function Find-VeeamComponents {
    param($DefenderCatalog)
    $found = New-Object System.Collections.Generic.List[string]
    $names = @(Get-Service -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.DisplayName } | Where-Object { $_.StartsWith('Veeam', [System.StringComparison]::OrdinalIgnoreCase) })
    foreach ($c in $DefenderCatalog.components.PSObject.Properties) {
        # detect: exact display names; detectPrefix: display names that start with the text (no wildcard patterns).
        $exact = @(Get-VwhProp $c.Value 'detect' @()); $prefixes = @(Get-VwhProp $c.Value 'detectPrefix' @())
        $hit = @($names | Where-Object { $n = $_; ($exact -contains $n) -or (@($prefixes | Where-Object { $n.StartsWith([string]$_, [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) })
        if ($hit.Count -gt 0) { $found.Add($c.Name) }
    }
    $consoleExe = Join-Path $env:ProgramFiles 'Veeam\Backup and Replication\Console\veeam.backup.shell.exe'
    if (Test-Path -LiteralPath $consoleExe) { $found.Add('Console') }
    # On the backup server, the mount server, proxy and repository roles are part of the server (it always installs the
    # mount service; the backup server is not used as a Hyper-V host); do not suggest them separately there.
    # The Data Mover alone does not identify a role (not used for the detection).
    if ($found.Contains('BackupServer')) { [void]$found.Remove('Proxy'); [void]$found.Remove('Repository'); [void]$found.Remove('MountServer') }
    # The Veeam ONE services on a Veeam Recovery Orchestrator server belong to the embedded Veeam ONE: not suggested separately.
    if ($found.Contains('VRO')) { [void]$found.Remove('VeeamONE') }
    return @($found | Select-Object -Unique)
}
#endregion

#region ---------------------------------------------------------------- Registry
function Get-VwhRegState {
    param([string]$Path, [string]$Name)
    $state = @{ KeyExists = $false; Exists = $false; Value = $null; Kind = $null }
    if (-not (Test-Path -LiteralPath $Path)) { return $state }
    $state.KeyExists = $true
    $key = Get-Item -LiteralPath $Path
    if ($key.GetValueNames() -contains $Name) {
        $state.Exists = $true
        $state.Value = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $state.Kind = [string]$key.GetValueKind($Name)
    }
    return $state
}

function ConvertTo-VwhRegValue {
    param([string]$Type, $Value)
    switch ($Type) {
        'DWord' {
            $v = [int64]$Value
            if ($v -gt [int32]::MaxValue) { return [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$v), 0) }
            return [int32]$v
        }
        'QWord'       { return [int64]$Value }
        'MultiString' { return , ([string[]]@($Value | Where-Object { $null -ne $_ })) }
        default       { return [string]$Value }
    }
}

function Test-VwhRegValueEqual {
    param([string]$Type, $Current, $Expected)
    if ($null -eq $Current) { return $false }
    # 0xFFFFFFFF is an Int32 (-1) in PowerShell 5.1; therefore mask explicitly as Int64.
    $mask = [int64]4294967295
    try {
        switch ($Type) {
            'DWord'       { return (([int64]$Current -band $mask) -eq ([int64]$Expected -band $mask)) }
            'QWord'       { return ([int64]$Current -eq [int64]$Expected) }
            'MultiString' { return ((@($Current | Where-Object { $null -ne $_ }) -join "`n") -eq (@($Expected | Where-Object { $null -ne $_ }) -join "`n")) }
            default       { return ([string]$Current -eq [string]$Expected) }
        }
    } catch {
        return $false
    }
}

function Resolve-VwhValue {
    # Replace the placeholder {param:Name} with the value of the script parameter of the same name.
    param($Value)
    # Only the two logon banner variables can be referenced by the catalog (no access to other script variables).
    if ($Value -is [string] -and $Value -match '^\{param:(\w+)\}$' -and @('LogonBannerTitle', 'LogonBannerText') -contains $Matches[1]) {
        return [string](Get-Variable -Name $Matches[1] -Scope Script -ValueOnly)
    }
    # Do not unroll arrays (REG_MULTI_SZ, also empty), otherwise an empty list arrives as $null.
    if ($Value -is [array]) { return , $Value }
    return $Value
}

function Test-VwhValueAccepted {
    # Equality, list of allowed values (allowed) or numeric range (min/max).
    param([string]$Type, $Current, $Item, $Expected)
    $min = Get-VwhProp $Item 'min' $null
    $max = Get-VwhProp $Item 'max' $null
    $allowed = @(Get-VwhProp $Item 'allowed' @())
    if ($null -eq $min -and $null -eq $max -and $allowed.Count -eq 0) { return (Test-VwhRegValueEqual -Type $Type -Current $Current -Expected $Expected) }
    if ($null -eq $Current) { return $false }
    if ($allowed.Count -gt 0) {
        foreach ($a in $allowed) { if (Test-VwhRegValueEqual -Type $Type -Current $Current -Expected $a) { return $true } }
        return $false
    }
    $v = 0L
    if (-not [int64]::TryParse(([string]$Current).Trim(), [ref]$v)) { return $false }
    if ($Type -eq 'DWord') { $v = $v -band [int64]4294967295 }
    if ($null -ne $min -and $v -lt [int64]$min) { return $false }
    if ($null -ne $max -and $v -gt [int64]$max) { return $false }
    return $true
}

function Format-VwhExpected {
    param($Item, $Value)
    $txt = Format-VwhValue $Value
    $min = Get-VwhProp $Item 'min' $null; $max = Get-VwhProp $Item 'max' $null; $allowed = @(Get-VwhProp $Item 'allowed' @())
    if ($allowed.Count -gt 0) { return ('{0} (allowed: {1})' -f $txt, ($allowed -join ', ')) }
    if ($null -ne $min -and $null -ne $max) { return ('{0} (range {1} to {2})' -f $txt, $min, $max) }
    if ($null -ne $min) { return ('{0} (at least {1})' -f $txt, $min) }
    if ($null -ne $max) { return ('{0} (at most {1})' -f $txt, $max) }
    return $txt
}

function Format-VwhValue {
    param($Value)
    if ($null -eq $Value) { return '<not present>' }
    if ($Value -is [array]) { if ($Value.Count -eq 0) { return '<empty>' } return ($Value -join '; ') }
    return [string]$Value
}

function Set-VwhRegValue {
    # Sets a value and records the previous state in the journal.
    param([string]$Path, [string]$Name, [string]$Type, $Value, [string]$Ensure = 'Present', [string]$Id = '', [switch]$NoJournal)
    $before = Get-VwhRegState -Path $Path -Name $Name
    if (-not $NoJournal) {
        Add-VwhJournal @{ type = 'Registry'; id = $Id; path = $Path; name = $Name; keyExisted = $before.KeyExists
            existed = $before.Exists; oldValue = $before.Value; oldKind = $before.Kind }
    }
    if ($Ensure -eq 'Absent') {
        if ($before.Exists) { Remove-ItemProperty -LiteralPath $Path -Name $Name -Force }
        return
    }
    if (-not $before.KeyExists) { New-Item -Path $Path -Force | Out-Null }
    $v = ConvertTo-VwhRegValue -Type $Type -Value $Value
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Type -Value $v -Force | Out-Null
}

function Invoke-VwhRegistryItem {
    param($Item, [string]$Module)
    $ensure = [string](Get-VwhProp $Item 'ensure' 'Present')
    $st = Get-VwhRegState -Path $Item.path -Name $Item.name
    $compliant = $false; $expected = ''
    if ($ensure -eq 'Absent') {
        $compliant = -not $st.Exists
        $expected = '<not present>'
    } else {
        $want = Resolve-VwhValue $Item.value
        $compliant = Test-VwhValueAccepted -Type $Item.valueType -Current $st.Value -Item $Item -Expected $want
        # A wrong value type (e.g. REG_SZ instead of REG_DWORD) is non-compliant and gets corrected.
        if ($compliant -and $st.Kind -and ($st.Kind -ne [string]$Item.valueType)) { $compliant = $false }
        $expected = Format-VwhExpected -Item $Item -Value $want
    }
    $common = @{ Module = $Module; Id = $Item.id; Title = $Item.title; Category = $Item.category; Type = 'Registry'
        Level = $Item.level; Cis = [string]$Item.sources.cis; Stig = [string]$Item.sources.stig; Sca = [bool]$Item.sources.sca
        Expected = $expected; Actual = (Format-VwhValue $st.Value) }
    if ($compliant) { Add-VwhResult @common -Status Compliant; return }
    if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant; return }
    try {
        Set-VwhRegValue -Path $Item.path -Name $Item.name -Type $Item.valueType -Value (Resolve-VwhValue $Item.value) -Ensure $ensure -Id $Item.id
        $after = Get-VwhRegState -Path $Item.path -Name $Item.name
        $common.Actual = Format-VwhValue $after.Value
        Add-VwhResult @common -Status Changed
    } catch {
        Add-VwhResult @common -Status Failed -Message $_.Exception.Message
    }
}
#endregion

#region ---------------------------------------------------------------- secedit (account and user rights policies)
function Export-VwhSecPolicy {
    $tmp = New-VwhTempPath -Extension 'inf'
    & "$Script:Sys32\secedit.exe" /export /cfg $tmp /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $tmp)) { throw "secedit /export failed (exit code $LASTEXITCODE)." }
    $result = @{}
    $section = ''
    foreach ($line in (Get-Content -LiteralPath $tmp -Encoding Unicode)) {
        $l = $line.Trim()
        if ($l -match '^\[(.+)\]$') { $section = $Matches[1]; $result[$section] = @{}; continue }
        if ($section -and $l -match '^([^=]+?)\s*=\s*(.*)$') { $result[$section][$Matches[1]] = $Matches[2] }
    }
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    return $result
}

function Invoke-VwhSecPolicyApply {
    param([string]$Section, [hashtable]$Values, [string]$Area)
    $inf = New-VwhTempPath -Extension 'inf'
    $db = [System.IO.Path]::ChangeExtension($inf, 'sdb')
    $lines = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', "[$Section]")
    foreach ($k in $Values.Keys) { $lines += ('{0} = {1}' -f $k, $Values[$k]) }
    Set-Content -LiteralPath $inf -Value $lines -Encoding Unicode
    & "$Script:Sys32\secedit.exe" /configure /db $db /cfg $inf /areas $Area /quiet | Out-Null
    $code = $LASTEXITCODE
    Remove-Item -LiteralPath $inf, $db -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath ($db -replace '\.sdb$', '.jfm') -Force -ErrorAction SilentlyContinue
    if ($code -ne 0) { throw "secedit /configure failed (exit code $code)." }
}

function Invoke-VwhSecEditBatch {
    param([object[]]$Items, [string]$Module)
    if (@($Items).Count -eq 0) { return }
    $pol = Export-VwhSecPolicy
    $toSet = @{}
    $pending = @()
    foreach ($i in $Items) {
        $sec = [string]$i.section
        if ($sec -ne 'System Access') { Add-VwhResult -Module $Module -Id $i.id -Title $i.title -Type 'SecEdit' -Status Failed -Message "Section [$sec] is not supported by the SecEdit type (only [System Access])."; continue }
        $cur = $null
        if ($pol.ContainsKey($sec) -and $pol[$sec].ContainsKey([string]$i.key)) { $cur = $pol[$sec][[string]$i.key] }
        $ok = ($null -ne $cur) -and (Test-VwhValueAccepted -Type 'SecEdit' -Current ([string]$cur).Trim() -Item $i -Expected ([string]$i.value))
        $common = @{ Module = $Module; Id = $i.id; Title = $i.title; Category = $i.category; Type = 'SecEdit'; Level = $i.level
            Cis = [string]$i.sources.cis; Stig = [string]$i.sources.stig; Expected = (Format-VwhExpected -Item $i -Value ([string]$i.value)); Actual = (Format-VwhValue $cur) }
        if ($ok) { Add-VwhResult @common -Status Compliant; continue }
        if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant; continue }
        $toSet[[string]$i.key] = [string]$i.value
        Add-VwhJournal @{ type = 'SecEdit'; id = $i.id; section = $sec; key = [string]$i.key; oldValue = $cur }
        $pending += , @($i, $common)
    }
    if ($toSet.Count -eq 0) { return }
    try {
        Invoke-VwhSecPolicyApply -Section 'System Access' -Values $toSet -Area 'SECURITYPOLICY'
        $after = Export-VwhSecPolicy
        foreach ($p in $pending) {
            $i = $p[0]; $common = $p[1]
            $now = $null
            if ($after.ContainsKey([string]$i.section) -and $after[[string]$i.section].ContainsKey([string]$i.key)) { $now = $after[[string]$i.section][[string]$i.key] }
            $common.Actual = Format-VwhValue $now
            if (($null -ne $now) -and (Test-VwhValueAccepted -Type 'SecEdit' -Current ([string]$now).Trim() -Item $i -Expected ([string]$i.value))) { Add-VwhResult @common -Status Changed }
            else { Add-VwhResult @common -Status Failed -Message 'Value not effective after secedit (check for a GPO conflict or an unknown key).' }
        }
    } catch {
        foreach ($p in $pending) { $common = $p[1]; Add-VwhResult @common -Status Failed -Message $_.Exception.Message }
    }
}

function Set-VwhUserRight {
    # Sets a user right. -Add/-Remove work on the current list, -Exact replaces it.
    param([string]$Right, [string[]]$Add = @(), [string[]]$Remove = @(), [string[]]$Exact, [string]$Module = 'Accounts')
    $pol = Export-VwhSecPolicy
    $cur = ''
    if ($pol.ContainsKey('Privilege Rights') -and $pol['Privilege Rights'].ContainsKey($Right)) { $cur = $pol['Privilege Rights'][$Right] }
    # secedit lists local user accounts by name and groups as *SID: the current entries are converted to *SID
    # (names that cannot be resolved stay as they are), so that a right set by SID is recognized in later runs.
    $curEntries = @(ConvertTo-VwhSidList -Raw ([string]$cur) | ForEach-Object { if (([string]$_).StartsWith('?')) { ([string]$_).Substring(1) } else { '*' + [string]$_ } })
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($e in $curEntries) { if (-not $list.Contains($e)) { $list.Add($e) } }
    if ($PSBoundParameters.ContainsKey('Exact')) {
        $list = New-Object System.Collections.Generic.List[string]
        foreach ($s in $Exact) { if (-not $list.Contains("*$s")) { $list.Add("*$s") } }
    } else {
        foreach ($s in $Add) { if (-not $list.Contains("*$s")) { $list.Add("*$s") } }
        foreach ($s in $Remove) { [void]$list.Remove("*$s") }
    }
    $new = ($list -join ',')
    # Order-independent comparison (case-insensitive like Windows).
    $curKey = (@($curEntries | ForEach-Object { ([string]$_).ToUpperInvariant() } | Sort-Object -Unique) -join ',')
    $newKey = (@($list | ForEach-Object { ([string]$_).ToUpperInvariant() } | Sort-Object -Unique) -join ',')
    if ($newKey -eq $curKey) {
        Add-VwhResult -Module $Module -Id "RIGHT-$Right" -Title "User right $Right" -Type 'UserRight' -Expected $new -Actual $cur -Status Compliant
        return
    }
    if ($Mode -eq 'Audit') {
        Add-VwhResult -Module $Module -Id "RIGHT-$Right" -Title "User right $Right" -Type 'UserRight' -Expected $new -Actual $cur -Status NonCompliant
        return
    }
    Add-VwhJournal @{ type = 'UserRight'; id = "RIGHT-$Right"; right = $Right; oldValue = $cur }
    try {
        Invoke-VwhSecPolicyApply -Section 'Privilege Rights' -Values @{ $Right = $new } -Area 'USER_RIGHTS'
        Add-VwhResult -Module $Module -Id "RIGHT-$Right" -Title "User right $Right" -Type 'UserRight' -Expected $new -Actual $new -Status Changed
    } catch {
        Add-VwhResult -Module $Module -Id "RIGHT-$Right" -Title "User right $Right" -Type 'UserRight' -Expected $new -Actual $cur -Status Failed -Message $_.Exception.Message
    }
}
#endregion

#region ---------------------------------------------------------------- User rights (catalog)
# Per-service SIDs (NT SERVICE), IIS application pools, Hyper-V VMs and Window Manager are granted by applications
# themselves (e.g. SQL Server). They are kept and listed in the report (DEV-009).
$Script:PreservedSidPattern = '^S-1-5-(80|82|83|90)-'

function Resolve-VwhPrincipal {
    param([string]$Token)
    if ($Token -match '^S-1-') { return $Token }
    if ($Token -match '^name:(.+)$') {
        $n = $Matches[1]
        try { return ((New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier])).Value } catch { return $null }
    }
    if ($Token -match '^ifexists:(S-1-.+)$') {
        $sid = $Matches[1]
        try { $null = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]); return $sid } catch { return $null }
    }
    if ($Token -match '^ifservice:([^:]+):(S-1-.+)$') {
        $svcName = $Matches[1]; $sid = $Matches[2]
        if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) { return $sid }
        return $null
    }
    return $null
}

function ConvertTo-VwhSidList {
    # secedit entry ("*S-1-5-32-544,Guest") to SIDs; names that cannot be resolved are kept as "?Name".
    param([string]$Raw)
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($e in ($Raw -split ',')) {
        $t = $e.Trim()
        if (-not $t) { continue }
        if ($t.StartsWith('*')) { $list.Add($t.Substring(1)); continue }
        try { $list.Add(((New-Object System.Security.Principal.NTAccount($t)).Translate([System.Security.Principal.SecurityIdentifier])).Value) }
        catch { $list.Add('?' + $t) }
    }
    # No comma operator: callers collect with @(...) (also the empty list).
    return $list.ToArray()
}

function ConvertTo-VwhRightValue {
    param([string[]]$Sids)
    return ((@($Sids) | ForEach-Object { if ($_.StartsWith('?')) { $_.Substring(1) } else { '*' + $_ } }) -join ',')
}

function Test-VwhUserRightItem {
    # Returns the target list, compliance and kept service SIDs for a user rights entry.
    param($Item, [string[]]$Current)
    $cur = @($Current | Where-Object { $_ })
    $want = @(@($Item.principals) | ForEach-Object { Resolve-VwhPrincipal -Token ([string]$_) } | Where-Object { $_ } | Select-Object -Unique)
    $kept = @(); $target = @(); $ok = $false
    if ([string](Get-VwhProp $Item 'mode' 'exact') -eq 'include') {
        $missing = @($want | Where-Object { $cur -notcontains $_ })
        $target = @(@($cur) + @($missing) | Where-Object { $_ } | Select-Object -Unique)
        $ok = ($missing.Count -eq 0)
    } else {
        $kept = @($cur | Where-Object { $_ -match $Script:PreservedSidPattern -and $want -notcontains $_ })
        $target = @(@($want) + @($kept) | Where-Object { $_ } | Select-Object -Unique)
        $extra = @($cur | Where-Object { $target -notcontains $_ })
        $missing = @($target | Where-Object { $cur -notcontains $_ })
        $ok = ($extra.Count -eq 0 -and $missing.Count -eq 0)
        if (-not $ok -and [bool](Get-VwhProp $Item 'subsetOk' $false) -and $extra.Count -eq 0 -and $cur.Count -gt 0) { $ok = $true }
    }
    return @{ Want = $want; Target = $target; Ok = $ok; Kept = $kept }
}

function Invoke-VwhUserRightBatch {
    param([object[]]$Items, [string]$Module)
    if (@($Items).Count -eq 0) { return }
    $pol = Export-VwhSecPolicy
    $rights = @{}
    if ($pol.ContainsKey('Privilege Rights')) { $rights = $pol['Privilege Rights'] }
    $toSet = @{}
    $pending = @()
    foreach ($i in $Items) {
        $right = [string]$i.right
        $raw = ''
        if ($rights.ContainsKey($right)) { $raw = [string]$rights[$right] }
        $cur = @(ConvertTo-VwhSidList -Raw $raw)
        $t = Test-VwhUserRightItem -Item $i -Current $cur
        $expTxt = '<nobody>'; if (@($t.Want).Count -gt 0) { $expTxt = (@($t.Want) -join ', ') }
        $actTxt = '<nobody>'; if ($cur.Count -gt 0) { $actTxt = ($cur -join ', ') }
        $msg = ''
        # Service and Window Manager SIDs in the target list (kept or set by the catalog): reported as DEV-009.
        $svcSids = @(@($t.Target) | Where-Object { $_ -match $Script:PreservedSidPattern })
        if ($svcSids.Count -gt 0) { $msg = 'Service SIDs kept (DEV-009): ' + ($svcSids -join ', '); $Script:DevFlags['ServiceSidsKept'] = $true }
        $common = @{ Module = $Module; Id = $i.id; Title = $i.title; Category = 'URA'; Type = 'UserRight'; Level = $i.level
            Cis = [string]$i.sources.cis; Stig = [string]$i.sources.stig; Expected = $expTxt; Actual = $actTxt }
        if ($t.Ok) { Add-VwhResult @common -Status Compliant -Message $msg; continue }
        if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant -Message $msg; continue }
        Add-VwhJournal @{ type = 'UserRight'; id = $i.id; right = $right; oldValue = $raw }
        $toSet[$right] = ConvertTo-VwhRightValue -Sids @($t.Target)
        $pending += , @($i, $common, $msg)
    }
    if ($toSet.Count -eq 0) { return }
    try {
        Invoke-VwhSecPolicyApply -Section 'Privilege Rights' -Values $toSet -Area 'USER_RIGHTS'
        $after = Export-VwhSecPolicy
        $ar = @{}
        if ($after.ContainsKey('Privilege Rights')) { $ar = $after['Privilege Rights'] }
        foreach ($p in $pending) {
            $i = $p[0]; $common = $p[1]
            $now = ''
            if ($ar.ContainsKey([string]$i.right)) { $now = [string]$ar[[string]$i.right] }
            $nowList = @(ConvertTo-VwhSidList -Raw $now)
            $common.Actual = '<nobody>'; if ($nowList.Count -gt 0) { $common.Actual = ($nowList -join ', ') }
            if ((Test-VwhUserRightItem -Item $i -Current $nowList).Ok) { Add-VwhResult @common -Status Changed -Message $p[2] }
            else { Add-VwhResult @common -Status Failed -Message 'User right not effective after secedit (GPO conflict?).' }
        }
    } catch {
        foreach ($p in $pending) { $common = $p[1]; Add-VwhResult @common -Status Failed -Message $_.Exception.Message }
    }
}
#endregion

#region ---------------------------------------------------------------- User profiles (HKU, CIS section 19)
function Mount-VwhUserHives {
    # Loaded profiles directly, unloaded ones via reg load, plus the Default profile (applies to new users).
    $hives = New-Object System.Collections.Generic.List[object]
    $plist = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($k in @(Get-ChildItem -LiteralPath $plist -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$' })) {
        $sid = $k.PSChildName
        if (Test-Path -LiteralPath "Registry::HKEY_USERS\$sid") {
            $hives.Add([pscustomobject]@{ Name = $sid; Root = "Registry::HKEY_USERS\$sid"; Mount = '' })
            continue
        }
        $img = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue('ProfileImagePath'))
        $dat = Join-Path $img 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $dat)) { continue }
        $mp = 'VWH_' + ($sid -replace '-', '_')
        $rl = Invoke-VwhNative -FilePath (Join-Path $Script:Sys32 'reg.exe') -ArgumentList @('load', "HKU\$mp", $dat)
        if ($rl.ExitCode -eq 0) { $hives.Add([pscustomobject]@{ Name = $sid; Root = "Registry::HKEY_USERS\$mp"; Mount = $mp }) }
        else { Write-VwhLog -Message "Profile $sid could not be loaded (in use?)." -Level warn -Component 'UserRegistry' }
    }
    $defDir = [Environment]::ExpandEnvironmentVariables([string](Get-VwhRegState -Path $plist -Name 'Default').Value)
    if (-not $defDir) { $defDir = Join-Path $env:SystemDrive 'Users\Default' }
    $defDat = Join-Path $defDir 'NTUSER.DAT'
    if (Test-Path -LiteralPath $defDat) {
        $rl = Invoke-VwhNative -FilePath (Join-Path $Script:Sys32 'reg.exe') -ArgumentList @('load', 'HKU\VWH_DEFAULT', $defDat)
        if ($rl.ExitCode -eq 0) { $hives.Add([pscustomobject]@{ Name = 'DEFAULT'; Root = 'Registry::HKEY_USERS\VWH_DEFAULT'; Mount = 'VWH_DEFAULT' }) }
        else { Write-VwhLog -Message 'Default profile could not be loaded.' -Level warn -Component 'UserRegistry' }
    }
    return $hives.ToArray()
}

function Dismount-VwhUserHives {
    param([object[]]$Hives)
    # Release open registry handles of the PowerShell session, otherwise reg unload fails.
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    foreach ($h in @($Hives | Where-Object { $_.Mount })) {
        $done = $false
        for ($n = 0; $n -lt 3 -and -not $done; $n++) {
            $ru = Invoke-VwhNative -FilePath (Join-Path $Script:Sys32 'reg.exe') -ArgumentList @('unload', "HKU\$($h.Mount)")
            if ($ru.ExitCode -eq 0) { $done = $true } else { Start-Sleep -Seconds 1; [GC]::Collect() }
        }
        if (-not $done) { Write-VwhLog -Message "Profile $($h.Name) could not be unloaded (HKU\$($h.Mount)); it is released at the next restart." -Level warn -Component 'UserRegistry' }
    }
}

function Invoke-VwhUserRegistryBatch {
    param([object[]]$Items, [string]$Module)
    if (@($Items).Count -eq 0) { return }
    $hives = @(Mount-VwhUserHives)
    try {
        foreach ($i in $Items) {
            $common = @{ Module = $Module; Id = $i.id; Title = $i.title; Category = 'USR'; Type = 'UserRegistry'; Level = $i.level
                Cis = [string]$i.sources.cis; Stig = [string]$i.sources.stig; Expected = (Format-VwhValue $i.value) }
            if ($hives.Count -eq 0) { Add-VwhResult @common -Status NotApplicable -Message 'No user profiles found'; continue }
            $bad = @()
            foreach ($h in $hives) {
                $path = '{0}\{1}' -f $h.Root, $i.path
                $st = Get-VwhRegState -Path $path -Name $i.name
                $ok = (Test-VwhRegValueEqual -Type $i.valueType -Current $st.Value -Expected $i.value) -and (-not $st.Kind -or $st.Kind -eq [string]$i.valueType)
                if (-not $ok) { $bad += , @($h, $path, $st) }
            }
            $common.Actual = '{0} of {1} profiles differ' -f $bad.Count, $hives.Count
            if ($bad.Count -eq 0) { Add-VwhResult @common -Status Compliant; continue }
            if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant -Message ((@($bad | ForEach-Object { $_[0].Name })) -join ', '); continue }
            try {
                foreach ($b in $bad) {
                    $h = $b[0]; $st = $b[2]
                    Add-VwhJournal @{ type = 'UserRegistry'; id = $i.id; hive = $h.Name; relPath = [string]$i.path; name = [string]$i.name
                        keyExisted = $st.KeyExists; existed = $st.Exists; oldValue = $st.Value; oldKind = $st.Kind }
                    Set-VwhRegValue -Path $b[1] -Name $i.name -Type $i.valueType -Value $i.value -Id $i.id -NoJournal
                }
                $common.Actual = '{0} profile(s) changed' -f $bad.Count
                Add-VwhResult @common -Status Changed -Message 'Effective at the next sign-in'
            } catch {
                Add-VwhResult @common -Status Failed -Message $_.Exception.Message
            }
        }
    } finally {
        Dismount-VwhUserHives -Hives $hives
    }
}
#endregion

#region ---------------------------------------------------------------- auditpol
function Get-VwhAuditState {
    $tmp = New-VwhTempPath -Extension 'csv'
    & "$Script:Sys32\auditpol.exe" /backup "/file:$tmp" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol /backup failed (exit code $LASTEXITCODE)." }
    $state = @{}
    $rows = Get-Content -LiteralPath $tmp | Select-Object -Skip 1 |
        ConvertFrom-Csv -Header 'Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion', 'Value'
    foreach ($r in $rows) { if ($r.Guid -match '^\{[0-9A-Fa-f-]{36}\}$') { $state[$r.Guid.ToUpperInvariant()] = [int]$r.Value } }
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    return $state
}

function Invoke-VwhAuditBatch {
    param([object[]]$Items, [string]$Module)
    if (@($Items).Count -eq 0) { return }
    $known = @{}
    foreach ($line in (& "$Script:Sys32\auditpol.exe" /list /subcategory:* /v)) {
        if ($line -match '(\{[0-9A-Fa-f-]{36}\})') { $known[$Matches[1].ToUpperInvariant()] = $true }
    }
    if ($Mode -eq 'Apply') {
        $bk = Join-Path (Join-Path $Script:Ctx.RunDir 'backup') 'auditpol-before.csv'
        & "$Script:Sys32\auditpol.exe" /backup "/file:$bk" | Out-Null
        Add-VwhJournal @{ type = 'AuditPolBackup'; id = 'AUDITPOL'; file = $bk }
    }
    $state = Get-VwhAuditState
    $map = @{ 'Success' = 1; 'Failure' = 2; 'SuccessAndFailure' = 3; 'NoAuditing' = 0 }
    $txt = @{ 0 = 'No Auditing'; 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }
    foreach ($i in $Items) {
        $g = ([string]$i.guid).ToUpperInvariant()
        $want = $map[[string]$i.setting]
        $cur = 0
        if ($state.ContainsKey($g)) { $cur = $state[$g] }
        $common = @{ Module = $Module; Id = $i.id; Title = "Audit $($i.subcategory)"; Category = 'AUD'; Type = 'AuditPol'
            Level = $i.level; Cis = [string]$i.sources.cis; Stig = [string]$i.sources.stig; Expected = $txt[$want]; Actual = $txt[$cur] }
        if (-not $known.ContainsKey($g)) { Add-VwhResult @common -Status Failed -Message "Unknown subcategory GUID $g"; continue }
        if (($cur -band $want) -eq $want -and ($want -ne 0 -or $cur -eq 0)) { Add-VwhResult @common -Status Compliant; continue }
        if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant; continue }
        # Keep bits that are already active (CIS: "include ..."); add only the missing ones.
        $target = $cur -bor $want
        $s = 'disable'; if ($target -band 1) { $s = 'enable' }
        $f = 'disable'; if ($target -band 2) { $f = 'enable' }
        & "$Script:Sys32\auditpol.exe" /set "/subcategory:$g" "/success:$s" "/failure:$f" | Out-Null
        # Update the interim state: a later entry for the same subcategory (e.g. STIG after CIS) builds on it.
        if ($LASTEXITCODE -eq 0) { $state[$g] = $target; $common.Actual = $txt[$target]; Add-VwhResult @common -Status Changed }
        else { Add-VwhResult @common -Status Failed -Message "auditpol exit code $LASTEXITCODE" }
    }
}
#endregion

#region ---------------------------------------------------------------- Services
function Invoke-VwhServiceItem {
    param($Item, [string]$Module)
    $common = @{ Module = $Module; Id = $Item.id; Title = $Item.title; Category = 'SVC'; Type = 'Service'; Level = $Item.level
        Cis = [string]$Item.sources.cis; Stig = [string]$Item.sources.stig; Sca = [bool]$Item.sources.sca; Expected = [string]$Item.startup }
    $svc = Get-Service -Name $Item.service -ErrorAction SilentlyContinue
    if (-not $svc) { Add-VwhResult @common -Status NotApplicable -Message 'Service not present'; return }
    $cim = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $Item.service)
    $wantMode = @{ 'Automatic' = 'Auto'; 'Manual' = 'Manual'; 'Disabled' = 'Disabled' }[[string]$Item.startup]
    $stopOk = (-not [bool]$Item.stop) -or ($svc.Status -eq 'Stopped')
    $common.Actual = '{0}/{1}' -f $cim.StartMode, $svc.Status
    if ($cim.StartMode -eq $wantMode -and $stopOk) { Add-VwhResult @common -Status Compliant; return }
    if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant; return }
    Add-VwhJournal @{ type = 'Service'; id = $Item.id; service = $Item.service; oldStartMode = $cim.StartMode; wasRunning = ($svc.Status -eq 'Running') }
    try {
        if ([bool]$Item.stop -and $svc.Status -ne 'Stopped') { Stop-Service -Name $Item.service -Force -ErrorAction SilentlyContinue }
        try {
            Set-Service -Name $Item.service -StartupType $Item.startup -ErrorAction Stop
        } catch {
            # Fallback for protected services (access denied): set the start type directly in the registry.
            $start = @{ 'Automatic' = 2; 'Manual' = 3; 'Disabled' = 4 }[[string]$Item.startup]
            Set-VwhRegValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($Item.service)" -Name 'Start' -Type 'DWord' -Value $start -Id $Item.id
        }
        $svc = Get-Service -Name $Item.service
        $cim = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $Item.service)
        $common.Actual = '{0}/{1}' -f $cim.StartMode, $svc.Status
        Add-VwhResult @common -Status Changed
    } catch {
        Add-VwhResult @common -Status Failed -Message $_.Exception.Message
    }
}
#endregion

#region ---------------------------------------------------------------- Roles and features
function Invoke-VwhFeatureItem {
    param($Item, [string]$Module)
    $common = @{ Module = $Module; Id = $Item.id; Title = $Item.title; Category = 'FEA'; Type = 'Feature'; Level = $Item.level
        Cis = [string]$Item.sources.cis; Stig = [string]$Item.sources.stig; Expected = 'not installed' }
    if (-not (Get-Command -Name Get-WindowsFeature -ErrorAction SilentlyContinue)) { Add-VwhResult @common -Status NotApplicable -Message 'ServerManager module not present'; return }
    $f = Get-WindowsFeature -Name $Item.feature -ErrorAction SilentlyContinue
    if (-not $f) { Add-VwhResult @common -Status NotApplicable -Message 'Feature not present on this system'; return }
    $common.Actual = [string]$f.InstallState
    if (-not $f.Installed) { Add-VwhResult @common -Status Compliant; return }
    if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant; return }
    try {
        Add-VwhJournal @{ type = 'Feature'; id = $Item.id; feature = [string]$Item.feature }
        $r = Uninstall-WindowsFeature -Name $Item.feature -ErrorAction Stop
        $msg = ''
        if ([string]$r.RestartNeeded -ne 'No') { $msg = 'Restart required' }
        if ($r.Success) { $common.Actual = 'Removed'; Add-VwhResult @common -Status Changed -Message $msg }
        else { Add-VwhResult @common -Status Failed -Message 'Uninstall-WindowsFeature reported no success' }
    } catch {
        Add-VwhResult @common -Status Failed -Message $_.Exception.Message
    }
}
#endregion

#region ---------------------------------------------------------------- Special cases (Custom)
function Test-VwhDefaultAccountName {
    # Default names of the built-in Administrator and Guest accounts (English, German, French, Spanish, Italian).
    param([string]$Name)
    $defaults = @('Administrator', 'Administrateur', 'Administrador', 'Amministratore', 'Guest', 'Gast', 'Invitado', 'Ospite')
    return (($defaults -contains $Name) -or ($Name -like 'Invit*'))
}

function Invoke-VwhCustomItem {
    param($Item, [string]$Module)
    $common = @{ Module = $Module; Id = $Item.id; Title = $Item.title; Category = $Item.category; Type = 'Custom'; Level = $Item.level
        Cis = [string]$Item.sources.cis; Stig = [string]$Item.sources.stig; Sca = [bool]$Item.sources.sca }
    try {
        switch ([string]$Item.function) {
            'SmbServerEncryption' {
                $cfg = Get-SmbServerConfiguration -ErrorAction Stop
                $common.Expected = 'EncryptData = True'; $common.Actual = "EncryptData = $($cfg.EncryptData)"
                if ($cfg.EncryptData) { Add-VwhResult @common -Status Compliant; return }
                if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant; return }
                Add-VwhJournal @{ type = 'SmbEncryptData'; id = $Item.id; oldValue = [bool]$cfg.EncryptData }
                Set-SmbServerConfiguration -EncryptData $true -Force -Confirm:$false -ErrorAction Stop | Out-Null
                $common.Actual = 'EncryptData = True'
                Add-VwhResult @common -Status Changed
            }
            'NetBiosDisable' {
                $base = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
                $common.Expected = 'NetbiosOptions = 2 on all interfaces'
                if (-not (Test-Path -LiteralPath $base)) { Add-VwhResult @common -Status NotApplicable -Message 'NetBT not present'; return }
                $keys = @(Get-ChildItem -LiteralPath $base | Where-Object { $_.PSChildName -like 'Tcpip_*' })
                $bad = @($keys | Where-Object { (Get-VwhRegState -Path $_.PSPath -Name 'NetbiosOptions').Value -ne 2 })
                $common.Actual = '{0} of {1} interfaces not disabled' -f $bad.Count, $keys.Count
                if ($bad.Count -eq 0) { Add-VwhResult @common -Status Compliant; return }
                if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant; return }
                foreach ($k in $bad) { Set-VwhRegValue -Path $k.PSPath -Name 'NetbiosOptions' -Type 'DWord' -Value 2 -Id $Item.id }
                $common.Actual = "$($bad.Count) interface(s) changed"
                Add-VwhResult @common -Status Changed -Message 'Effective after restart'
            }
            'AutomountDisable' {
                $st = Get-VwhRegState -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\mountmgr' -Name 'NoAutoMount'
                $common.Expected = 'Automount disabled'; $common.Actual = "NoAutoMount = $(Format-VwhValue $st.Value)"
                if ($st.Value -eq 1) { Add-VwhResult @common -Status Compliant; return }
                if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant; return }
                Add-VwhJournal @{ type = 'Automount'; id = $Item.id; oldValue = $st.Value }
                & "$Script:Sys32\mountvol.exe" /N | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "mountvol /N exit code $LASTEXITCODE" }
                Add-VwhResult @common -Status Changed
            }
            'RenameBuiltinAccount' {
                $rid = [string]$Item.args.rid
                $u = Get-LocalUser | Where-Object { $_.SID.Value -like "*-$rid" } | Select-Object -First 1
                if (-not $u) { Add-VwhResult @common -Status NotApplicable -Message 'Account not present'; return }
                $common.Expected = 'renamed'; $common.Actual = $u.Name
                if (-not (Test-VwhDefaultAccountName -Name $u.Name)) { Add-VwhResult @common -Status Compliant; return }
                if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant; return }
                # The new name is asked at the start (variable named in the catalog: RenameAdministratorTo / RenameGuestTo).
                $paramName = [string]$Item.args.param
                $newName = ''
                if (@('RenameAdministratorTo', 'RenameGuestTo') -contains $paramName) { $newName = [string](Get-Variable -Name $paramName -Scope Script -ValueOnly -ErrorAction SilentlyContinue) }
                if (-not $newName) { Add-VwhResult @common -Status Skipped -Message 'No new name given at the start.'; return }
                # Renaming is deferred to the end of the run. Lab test 2026-12-02: after renaming a built-in account,
                # later name/SID lookups in the same session (CIM: Win32_UserAccount, Get-Volume) failed with
                # 0x80070534 "No mapping between account names and security IDs was done".
                $Script:PendingRenames.Add([pscustomobject]@{ Common = $common; Sid = $u.SID.Value; OldName = $u.Name; NewName = $newName; Id = [string]$Item.id })
                Write-VwhLog -Message ("Rename of '{0}' to '{1}' is scheduled for the end of the run." -f $u.Name, $newName) -Component $Module -Id $Item.id
            }
            'PasswordRequired' {
                # Get-LocalUser reads the SAM directly; Win32_UserAccount (WMI) failed in the lab after an account rename.
                $bad = @(Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired })
                $common.Expected = 'Password required for all enabled local accounts'
                $common.Actual = '{0} account(s) without password requirement' -f $bad.Count
                if ($bad.Count -eq 0) { Add-VwhResult @common -Status Compliant; return }
                if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant -Message ((@($bad | ForEach-Object { $_.Name })) -join ', '); return }
                foreach ($b in $bad) {
                    Add-VwhJournal @{ type = 'PasswordRequired'; id = $Item.id; name = [string]$b.Name }
                    & "$Script:Sys32\net.exe" user $b.Name /passwordreq:yes | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "net user $($b.Name) /passwordreq:yes exit code $LASTEXITCODE" }
                }
                Add-VwhResult @common -Status Changed -Message ((@($bad | ForEach-Object { $_.Name })) -join ', ')
            }
            'PasswordExpiryCheck' {
                $bad = @(Get-LocalUser | Where-Object { $_.Enabled -and $null -eq $_.PasswordExpires })
                $common.Expected = 'Passwords expire'
                $common.Actual = '{0} account(s) without expiry' -f $bad.Count
                if ($bad.Count -eq 0) { Add-VwhResult @common -Status Compliant; return }
                Add-VwhResult @common -Status NonCompliant -Message ('Check only (DEV-007 if this is a deliberate decision): ' + ((@($bad | ForEach-Object { $_.Name })) -join ', '))
            }
            'BuiltinAdminPasswordAge' {
                $u = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1
                $common.Expected = 'at most 180 days'
                if (-not $u -or -not $u.Enabled) { Add-VwhResult @common -Status NotApplicable -Message 'Built-in Administrator disabled'; return }
                if (-not $u.PasswordLastSet) { $common.Actual = 'unknown'; Add-VwhResult @common -Status NonCompliant -Message 'Check only'; return }
                $age = [int]((Get-Date) - $u.PasswordLastSet).TotalDays
                $common.Actual = "$age days"
                if ($age -le 180) { Add-VwhResult @common -Status Compliant } else { Add-VwhResult @common -Status NonCompliant -Message 'Check only: change the password' }
            }
            'OrphanedSids' {
                $pol = Export-VwhSecPolicy
                $orphans = @{}
                if ($pol.ContainsKey('Privilege Rights')) {
                    foreach ($r in $pol['Privilege Rights'].Keys) {
                        foreach ($e in ([string]$pol['Privilege Rights'][$r] -split ',')) {
                            $t = $e.Trim()
                            if (-not $t.StartsWith('*S-1-')) { continue }
                            try { $null = (New-Object System.Security.Principal.SecurityIdentifier($t.Substring(1))).Translate([System.Security.Principal.NTAccount]) }
                            catch { if (-not $orphans.ContainsKey($r)) { $orphans[$r] = @() }; $orphans[$r] += $t.Substring(1) }
                        }
                    }
                }
                $list = @($orphans.Keys | ForEach-Object { '{0}: {1}' -f $_, ($orphans[$_] -join ', ') })
                $common.Expected = 'no orphaned SIDs'; $common.Actual = '{0} right(s) with orphaned SIDs' -f $list.Count
                if ($list.Count -eq 0) { Add-VwhResult @common -Status Compliant; return }
                if ($Mode -eq 'Audit' -or $Script:Ctx.System.PartOfDomain) {
                    Add-VwhResult @common -Status NonCompliant -Message ((@($list) -join '; ') + $(if ($Script:Ctx.System.PartOfDomain) { ' (domain: check only)' } else { '' }))
                    return
                }
                # Workgroup: remove orphaned local accounts (S-1-5-21-...) only.
                $toSet = @{}
                foreach ($r in $orphans.Keys) {
                    $rm = @($orphans[$r] | Where-Object { $_ -like 'S-1-5-21-*' })
                    if ($rm.Count -eq 0) { continue }
                    $old = [string]$pol['Privilege Rights'][$r]
                    $keep = @(($old -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -and ($rm -notcontains $_.TrimStart('*')) })
                    Add-VwhJournal @{ type = 'UserRight'; id = $Item.id; right = $r; oldValue = $old }
                    $toSet[$r] = ($keep -join ',')
                }
                if ($toSet.Count -eq 0) { Add-VwhResult @common -Status NonCompliant -Message ('Non-local SIDs only, review manually: ' + (@($list) -join '; ')); return }
                Invoke-VwhSecPolicyApply -Section 'Privilege Rights' -Values $toSet -Area 'USER_RIGHTS'
                Add-VwhResult @common -Status Changed -Message (@($list) -join '; ')
            }
            'OpenSshServer' {
                $common.Expected = 'OpenSSH server not installed (or sshd in use and hardened)'
                $cap = $null
                try { $cap = Get-WindowsCapability -Online -ErrorAction Stop | Where-Object { $_.Name -like 'OpenSSH.Server*' } | Select-Object -First 1 } catch { }
                if (-not $cap) {
                    # Windows Server 2025 ships the OpenSSH server as part of the OS (service sshd, disabled by default);
                    # if the capability query is not possible, the service is assessed instead.
                    $sshd = Get-Service -Name sshd -ErrorAction SilentlyContinue
                    if (-not $sshd) { $common.Actual = 'sshd not present'; Add-VwhResult @common -Status Compliant; return }
                    $cimSshd = Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
                    $common.Actual = 'sshd {0}/{1}' -f $(if ($cimSshd) { $cimSshd.StartMode } else { '?' }), $sshd.Status
                    if ($sshd.Status -eq 'Running') { Add-VwhResult @common -Status NonCompliant -Message 'sshd is running: review SSH hardening (WN25-SH-000020 to WN25-SH-000110) manually'; return }
                    if ($cimSshd -and $cimSshd.StartMode -eq 'Disabled') { Add-VwhResult @common -Status Compliant -Message 'sshd present but disabled'; return }
                    if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant -Message 'sshd present and not disabled'; return }
                    Add-VwhJournal @{ type = 'Service'; id = $Item.id; service = 'sshd'; oldStartMode = $(if ($cimSshd) { [string]$cimSshd.StartMode } else { 'Manual' }); wasRunning = $false }
                    Set-Service -Name sshd -StartupType Disabled -ErrorAction Stop
                    $common.Actual = 'sshd Disabled'
                    Add-VwhResult @common -Status Changed -Message 'Service sshd disabled (capability query not possible)'
                    return
                }
                $common.Actual = [string]$cap.State
                if ([string]$cap.State -ne 'Installed') { Add-VwhResult @common -Status Compliant; return }
                $sshd = Get-Service -Name sshd -ErrorAction SilentlyContinue
                if ($sshd -and $sshd.Status -eq 'Running') { Add-VwhResult @common -Status NonCompliant -Message 'sshd is running: review SSH hardening (WN25-SH-000020 to WN25-SH-000110) manually'; return }
                if ($Mode -eq 'Audit') { Add-VwhResult @common -Status NonCompliant -Message 'Installed but not in use'; return }
                Add-VwhJournal @{ type = 'Capability'; id = $Item.id; name = [string]$cap.Name }
                Remove-WindowsCapability -Online -Name $cap.Name -ErrorAction Stop | Out-Null
                $common.Actual = 'Removed'
                Add-VwhResult @common -Status Changed -Message 'Restart recommended'
            }
            'CheckTpm' {
                $common.Expected = 'TPM present and ready'
                $ok = $false
                try { $t = Get-Tpm -ErrorAction Stop; $common.Actual = 'Present={0}, Ready={1}' -f $t.TpmPresent, $t.TpmReady; $ok = ($t.TpmPresent -and $t.TpmReady) }
                catch { $common.Actual = 'cannot be queried'; $ok = $false }
                if ($ok) { Add-VwhResult @common -Status Compliant } else { Add-VwhResult @common -Status NonCompliant -Message 'Check only (hardware/hypervisor: vTPM)' }
            }
            'CheckUefi' {
                # Confirm-SecureBootUEFI returns True/False on UEFI systems and throws PlatformNotSupportedException on BIOS systems.
                # PEFirmwareType is documented for Windows PE and is used as a fallback only.
                $fw = 'unknown'
                try { $null = Confirm-SecureBootUEFI -ErrorAction Stop; $fw = 'UEFI' }
                catch [System.PlatformNotSupportedException] { $fw = 'BIOS' }
                catch { }
                if ($fw -eq 'unknown') {
                    $pe = (Get-VwhRegState -Path 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name 'PEFirmwareType').Value
                    if ($pe -eq 2) { $fw = 'UEFI' } elseif ($pe -eq 1) { $fw = 'BIOS' }
                }
                $common.Expected = 'UEFI'; $common.Actual = $fw
                if ($fw -eq 'UEFI') { Add-VwhResult @common -Status Compliant } else { Add-VwhResult @common -Status NonCompliant -Message 'Check only' }
            }
            'CheckSecureBoot' {
                $common.Expected = 'Secure Boot enabled'
                $sb = $null
                try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop } catch { }
                $common.Actual = $(if ($sb -eq $true) { 'enabled' } elseif ($sb -eq $false) { 'disabled' } else { 'not supported' })
                if ($sb -eq $true) { Add-VwhResult @common -Status Compliant } else { Add-VwhResult @common -Status NonCompliant -Message 'Check only (firmware setting)' }
            }
            'CheckFileSystems' {
                # System.IO.DriveInfo needs no CIM provider (Get-Volume failed in the lab with 0x80070534).
                $vols = @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } |
                    ForEach-Object { [pscustomobject]@{ DriveLetter = $_.Name.Substring(0, 1); FileSystem = [string]$_.DriveFormat } })
                $bad = @($vols | Where-Object { @('NTFS', 'ReFS', 'CSVFS') -notcontains [string]$_.FileSystem })
                $common.Expected = 'NTFS, ReFS or CSVFS'
                $common.Actual = (@($vols | ForEach-Object { '{0}: {1}' -f $_.DriveLetter, $_.FileSystem }) -join ', ')
                if ($bad.Count -eq 0) { Add-VwhResult @common -Status Compliant } else { Add-VwhResult @common -Status NonCompliant -Message 'Check only' }
            }
            default { Add-VwhResult @common -Status Failed -Message "Unknown function $($Item.function)" }
        }
    } catch {
        Add-VwhResult @common -Status Failed -Message $_.Exception.Message
    }
}
#endregion

#region ---------------------------------------------------------------- Module: OSHardening
function Invoke-VwhPendingRenames {
    # Renames the built-in accounts after all other modules have finished (see RenameBuiltinAccount).
    # Same structure as Invoke-VwhDeferredAccountChecks: copy with ToArray(), one function with error handling per entry.
    $me = [string][System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $pending = $Script:PendingRenames.ToArray()
    $Script:PendingRenames.Clear()
    foreach ($rename in $pending) { Invoke-VwhPendingRename -Rename $rename -CurrentSid $me }
}

function Invoke-VwhPendingRename {
    param($Rename, [string]$CurrentSid)
    $common = $Rename.Common
    try {
        if (Get-LocalUser -Name $Rename.NewName -ErrorAction SilentlyContinue) { throw "An account named '$($Rename.NewName)' already exists." }
        Add-VwhJournal @{ type = 'RenameAccount'; id = $Rename.Id; sid = $Rename.Sid; oldName = $Rename.OldName }
        Rename-LocalUser -SID $Rename.Sid -NewName $Rename.NewName -ErrorAction Stop
        $common.Actual = $Rename.NewName
        $msg = ''
        if ($Rename.Sid -eq $CurrentSid -and $Rename.Sid -like '*-500') { $msg = 'This is the signed-in account. It is disabled now: after the restart, sign in with the new administrator.' }
        elseif ($Rename.Sid -eq $CurrentSid) { $msg = 'This is the signed-in account: sign out and sign in again before running further tools.' }
        Add-VwhResult @common -Status Changed -Message $msg
    } catch { Add-VwhResult @common -Status Failed -Message (Get-VwhErrorText $_) }
}

function Invoke-VwhDeferredAccountChecks {
    # Runs the account checks of the OS catalog (password required, expiry, age of the built-in Administrator password)
    # after the Accounts module, also if a module failed before.
    # The list is copied with ToArray() and every check has its own error handling in a separate function: in the lab,
    # Windows PowerShell 5.1 aborted a loop over @($Script:<list>) with a try/catch inside ("Argument types do not match").
    $pending = $Script:DeferredAccountChecks.ToArray()
    $Script:DeferredAccountChecks.Clear()
    foreach ($check in $pending) { Invoke-VwhDeferredAccountCheck -Item $check }
}

function Invoke-VwhDeferredAccountCheck {
    param($Item)
    try { Invoke-VwhCustomItem -Item $Item -Module 'OSHardening' }
    catch { Add-VwhResult -Module 'OSHardening' -Id ([string]$Item.id) -Title ([string]$Item.title) -Status Failed -Message (Get-VwhErrorText $_) }
}

function Invoke-VwhOSHardening {
    $cat = Import-VwhCatalog -Name 'os-hardening.json'
    $items = @($cat.settings | Where-Object { Test-VwhApplies $_ })
    Write-VwhLog -Message ('{0} of {1} settings apply to baseline {2} / {3}.' -f $items.Count, @($cat.settings).Count, $Baseline, $SystemType) -Component 'OSHardening'
    $i = 0
    foreach ($item in $items) {
        $i++
        Write-Progress -Activity 'OS hardening' -Status $item.title -PercentComplete ([int](100 * $i / [math]::Max(1, $items.Count)))
        switch ([string]$item.type) {
            'Registry' { Invoke-VwhRegistryItem -Item $item -Module 'OSHardening' }
            'Service'  { Invoke-VwhServiceItem -Item $item -Module 'OSHardening' }
            'Custom'   {
                if ($Script:AccountCheckFunctions -contains [string]$item.function) { $Script:DeferredAccountChecks.Add($item) }
                else { Invoke-VwhCustomItem -Item $item -Module 'OSHardening' }
            }
            'Feature'  { Invoke-VwhFeatureItem -Item $item -Module 'OSHardening' }
            default    { }
        }
    }
    Write-Progress -Activity 'OS hardening' -Completed
    try { Invoke-VwhSecEditBatch -Items @($items | Where-Object { $_.type -eq 'SecEdit' }) -Module 'OSHardening' }
    catch { Add-VwhResult -Module 'OSHardening' -Id 'SECEDIT' -Title 'Account and password policies' -Status Failed -Message $_.Exception.Message }
    try { Invoke-VwhAuditBatch -Items @($items | Where-Object { $_.type -eq 'AuditPol' }) -Module 'OSHardening' }
    catch { Add-VwhResult -Module 'OSHardening' -Id 'AUDITPOL' -Title 'Advanced audit policies' -Status Failed -Message $_.Exception.Message }
    try { Invoke-VwhUserRightBatch -Items @($items | Where-Object { $_.type -eq 'UserRight' }) -Module 'OSHardening' }
    catch { Add-VwhResult -Module 'OSHardening' -Id 'USERRIGHTS' -Title 'User rights assignment' -Status Failed -Message $_.Exception.Message }
    try { Invoke-VwhUserRegistryBatch -Items @($items | Where-Object { $_.type -eq 'UserRegistry' }) -Module 'OSHardening' }
    catch { Add-VwhResult -Module 'OSHardening' -Id 'USERREG' -Title 'User profile settings' -Status Failed -Message $_.Exception.Message }
}
#endregion

#region ---------------------------------------------------------------- Module: Defender
function Expand-VwhPath {
    param([string]$Path)
    return [Environment]::ExpandEnvironmentVariables($Path)
}

function Get-VwhNormalizedPath {
    param([string]$Path)
    return $Path.TrimEnd('\').ToLowerInvariant()
}

function Test-VwhExclusionPathAllowed {
    # Additional paths only as concrete folders/files: no wildcards, no drive root, no broad system folders.
    param([string]$Path)
    $x = (Expand-VwhPath $Path).Trim()
    if (-not $x -or $x.Contains('*') -or $x.Contains('?')) { return $false }
    if (-not [System.IO.Path]::IsPathRooted($x) -or $x.StartsWith('\\')) { return $false }
    $full = ''
    try { $full = [System.IO.Path]::GetFullPath($x).TrimEnd('\') } catch { return $false }
    if ($full -match '^[A-Za-z]:$') { return $false }
    # 8.3 short names (C:\PROGRA~1) would bypass the comparison with the broad folders below.
    if ($full -match '~\d') { return $false }
    $win = ([string]$env:SystemRoot).TrimEnd('\')
    if ($win -and ($full -ieq $win -or $full.StartsWith($win + '\', [System.StringComparison]::OrdinalIgnoreCase))) { return $false }
    $broad = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, (Join-Path $env:SystemDrive 'Users'), $env:USERPROFILE, $env:TEMP, $env:CommonProgramFiles)
    foreach ($b in $broad) { if ($b -and ($full -ieq $b.TrimEnd('\'))) { return $false } }
    return $true
}

function Get-VwhServiceProfilePath {
    # Profile folders of the service accounts of all services whose display name starts with the prefix (e.g. 'Veeam ONE').
    param([string]$DisplayNamePrefix)
    $res = New-Object System.Collections.Generic.List[string]
    if (-not $DisplayNamePrefix) { return @() }
    foreach ($svc in @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue | Where-Object { ([string]$_.DisplayName).StartsWith($DisplayNamePrefix, [System.StringComparison]::OrdinalIgnoreCase) })) {
        $acct = [string]$svc.StartName
        if (-not $acct) { continue }
        $sid = $null
        if ($acct -match '^(LocalSystem|NT AUTHORITY\\SYSTEM)$') { $sid = 'S-1-5-18' }
        elseif ($acct -match '^NT AUTHORITY\\LocalService$') { $sid = 'S-1-5-19' }
        elseif ($acct -match '^NT AUTHORITY\\NetworkService$') { $sid = 'S-1-5-20' }
        else {
            $n = $acct
            if ($n.StartsWith('.\')) { $n = '{0}\{1}' -f $env:COMPUTERNAME, $n.Substring(2) }
            try { $sid = ([System.Security.Principal.NTAccount]$n).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = $null }
        }
        if (-not $sid) { continue }
        $prof = @(Get-CimInstance -ClassName Win32_UserProfile -Filter ("SID='{0}'" -f $sid) -ErrorAction SilentlyContinue) | Select-Object -First 1
        if ($prof -and $prof.LocalPath -and -not $res.Contains([string]$prof.LocalPath)) { $res.Add([string]$prof.LocalPath) }
    }
    return $res
}

function Get-VwhMpCmdRunPath {
    # MpCmdRun.exe of the Defender installation (64-bit Program Files, not writable for users).
    $pf = [string]$env:ProgramW6432
    if (-not $pf) { $pf = [string]$env:ProgramFiles }
    $exe = Join-Path $pf 'Windows Defender\MpCmdRun.exe'
    if (Test-Path -LiteralPath $exe -PathType Leaf) { return $exe }
    return ''
}

function Test-VwhDefenderExclusion {
    # Effective exclusion state of an existing file or folder (MpCmdRun -CheckExclusion: exit code 0 = excluded,
    # 1 = not excluded, 2 = path not found). Returns 'Excluded', 'NotExcluded' or 'Unknown'.
    param([string]$Path)
    $exe = Get-VwhMpCmdRunPath
    if (-not $exe -or -not $Path) { return 'Unknown' }
    # Without a trailing backslash: "C:\Folder\" would end with an escaped quote on the command line.
    $p = $Path.TrimEnd('\')
    $code = -1
    # Output on stderr must not stop the call (ErrorActionPreference Stop of the script; local to this function).
    $ErrorActionPreference = 'Continue'
    try {
        $null = & $exe -CheckExclusion -path $p 2>&1
        $code = [int]$LASTEXITCODE
    } catch { $code = -1 }
    if ($code -eq 0) { return 'Excluded' }
    if ($code -eq 1) { return 'NotExcluded' }
    return 'Unknown'
}

function Test-VwhDefenderTestFile {
    # Effective exclusion state of an empty test file "vwh-<guid>.<extension>" in the protected run folder
    # (deleted afterwards).
    param([string]$Extension)
    $file = ''
    $state = 'Unknown'
    try {
        $file = New-VwhTempPath -Extension $Extension
        [System.IO.File]::WriteAllBytes($file, [byte[]]@())
        $state = Test-VwhDefenderExclusion -Path $file
    } catch { $state = 'Unknown' }
    if ($file -and (Test-Path -LiteralPath $file)) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
    return $state
}

function Test-VwhDefenderExtensionExclusion {
    # Effective state of an extension exclusion, checked with a test file. A control file with a neutral extension
    # must not be excluded; otherwise the folder itself is excluded and the result says nothing (then 'Unknown').
    param([string]$Extension)
    if ($null -eq $Script:DefenderControlState) { $Script:DefenderControlState = Test-VwhDefenderTestFile -Extension 'vwhcheck' }
    if ($Script:DefenderControlState -ne 'NotExcluded') { return 'Unknown' }
    return (Test-VwhDefenderTestFile -Extension $Extension)
}

function Invoke-VwhDefender {
    $cat = Import-VwhCatalog -Name 'defender-exclusions.json'
    $common = @{ Module = 'Defender'; Category = 'DEF' }
    # Note: do not call this $mode - PowerShell variable names are case-insensitive (it would shadow $Mode).
    $avRunningMode = $Script:Ctx.System.DefenderMode
    if ($avRunningMode -ne 'Normal') {
        Add-VwhResult @common -Id 'DEF-STATE' -Title 'Microsoft Defender active' -Expected 'Normal' -Actual ([string]$avRunningMode) -Status Skipped -Message 'Defender is not the active antivirus. Maintain the exclusions in the product in use.'
        return
    }
    # -ErrorAction Stop on the Defender, SMB, storage and firewall cmdlets: they are module functions (CDXML) and do not
    # see the ErrorActionPreference of this script; without it a failed call would be reported as a success.
    $pref = Get-MpPreference -ErrorAction Stop
    # Local exclusions are ignored if a GPO prevents local merging: missing entries are not added (deploy them via GPO).
    $merge = Get-VwhRegState -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name 'DisableLocalAdminMerge'
    $mergeOff = ($merge.Value -eq 1)
    # Exclusions hidden from administrators (Microsoft security baseline, Defender STIG WNDF-AV-000054):
    # Get-MpPreference does not return the lists, so the effective state is checked with MpCmdRun.
    $hideState = Get-VwhRegState -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name 'HideExclusionsFromLocalAdmins'
    $hidden = ($hideState.Value -eq 1) -or ([string](Get-VwhProp $pref 'HideExclusionsFromLocalAdmins' '') -eq 'True')
    foreach ($e in @(@($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension))) {
        if ($e -and ([string]$e).StartsWith('N/A')) { $hidden = $true }
    }
    # List of Get-MpPreference usable for the comparison?
    $listOk = (-not $hidden) -and (-not $mergeOff)
    if ($mergeOff) {
        Add-VwhResult @common -Id 'DEF-MERGE' -Title 'Local Defender exclusions are used' -Expected 'DisableLocalAdminMerge not 1' -Actual 'DisableLocalAdminMerge = 1' -Status Info -Message 'A policy ignores local exclusions: the script does not add any. Deploy the exclusions via GPO; the state is checked with MpCmdRun (option CheckExclusion).'
    }
    if ($hidden) {
        Add-VwhResult @common -Id 'DEF-HIDDEN' -Title 'Defender exclusion list readable' -Expected 'readable' -Actual 'hidden by policy (HideExclusionsFromLocalAdmins)' -Status Info -Message 'Folder and extension exclusions are checked with MpCmdRun (option CheckExclusion); process exclusions cannot be checked.'
    }

    # Real-time protection
    $rtp = [bool]$pref.DisableRealtimeMonitoring
    if (-not $rtp) { Add-VwhResult @common -Id 'DEF-RTP' -Title 'Real-time protection enabled' -Expected 'On' -Actual 'On' -Status Compliant }
    elseif ($Mode -eq 'Audit') { Add-VwhResult @common -Id 'DEF-RTP' -Title 'Real-time protection enabled' -Expected 'On' -Actual 'Off' -Status NonCompliant }
    else {
        try {
            Add-VwhJournal @{ type = 'DefenderRtp'; id = 'DEF-RTP'; oldDisabled = $true }
            Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
            Add-VwhResult @common -Id 'DEF-RTP' -Title 'Real-time protection enabled' -Expected 'On' -Actual 'On' -Status Changed
        } catch { Add-VwhResult @common -Id 'DEF-RTP' -Title 'Real-time protection enabled' -Status Failed -Message $_.Exception.Message }
    }

    $comps = @($Components | Where-Object { $_ })
    if ($SystemType -eq 'PAW' -and $comps.Count -eq 0) { Write-VwhLog -Message 'PAW without Veeam components: no exclusions needed.' -Component 'Defender'; return }
    if ($comps.Count -eq 0) { Add-VwhResult @common -Id 'DEF-COMP' -Title 'Veeam components' -Status Skipped -Message 'No components selected.'; return }

    $paths = New-Object System.Collections.Generic.List[object]
    $procFiles = New-Object System.Collections.Generic.List[object]
    $exts = New-Object System.Collections.Generic.List[string]
    $skippedExts = New-Object System.Collections.Generic.List[string]
    # Local user profiles (without system profiles) for "per user" exclusions (KB1999: %localappdata%\Veeam\Backup\)
    $userRoots = @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.LocalPath } | ForEach-Object { [string]$_.LocalPath })
    foreach ($c in $comps) {
        $def = Get-VwhProp $cat.components $c
        if ($null -eq $def) { continue }
        foreach ($setName in @($def.sets)) {
            $set = Get-VwhProp $cat.sets $setName
            if ($null -eq $set) { Write-VwhLog -Message "Set $setName missing in the catalog" -Level warn -Component 'Defender'; continue }
            $src = "$c/$setName ($($set.kb))"
            foreach ($p in @(Get-VwhProp $set 'paths' @())) { $paths.Add([pscustomobject]@{ Path = $p; Source = $src; Option = '' }) }
            # Optional paths (KB1999 "optional") only with consent; otherwise their state is reported as information.
            foreach ($op in @(Get-VwhProp $set 'optionalPaths' @())) {
                $paths.Add([pscustomobject]@{ Path = [string](Get-VwhProp $op 'path' ''); Source = "$src, optional"; Option = [string](Get-VwhProp $op 'option' '') })
            }
            foreach ($sub in @(Get-VwhProp $set 'perUserPaths' @())) {
                foreach ($root in $userRoots) { $paths.Add([pscustomobject]@{ Path = (Join-Path $root $sub); Source = "$src, per user profile"; Option = '' }) }
            }
            foreach ($sp in @(Get-VwhProp $set 'servicePaths' @())) {
                foreach ($root in @(Get-VwhServiceProfilePath -DisplayNamePrefix ([string]$sp.serviceDisplayNamePrefix))) {
                    if ($root) { $paths.Add([pscustomobject]@{ Path = (Join-Path $root ([string]$sp.subPath)); Source = "$src, service account profile"; Option = '' }) }
                }
            }
            # processDirs in the catalog are documentation only: whole folders are never added as process exclusions.
            foreach ($p in @(Get-VwhProp $set 'processes' @())) { $procFiles.Add([pscustomobject]@{ Path = $p; Source = $src }) }
            foreach ($pn in @(Get-VwhProp $set 'processNames' @())) {
                foreach ($sd in @($pn.searchDirs)) {
                    $sdx = Expand-VwhPath $sd
                    if (-not (Test-Path -LiteralPath $sdx)) { continue }
                    foreach ($hit in @(Get-ChildItem -LiteralPath $sdx -Filter ([string]$pn.name) -Recurse -File -ErrorAction SilentlyContinue)) {
                        $procFiles.Add([pscustomobject]@{ Path = $hit.FullName; Source = "$src, Name $($pn.name)" })
                    }
                }
            }
            foreach ($rp in @(Get-VwhProp $set 'registryPaths' @())) {
                $v = (Get-VwhRegState -Path $rp.key -Name $rp.value).Value
                if ($v -and (Test-VwhExclusionPathAllowed -Path ([string]$v))) { $paths.Add([pscustomobject]@{ Path = [string]$v; Source = "$c/$setName (Registry $($rp.value))"; Option = '' }) }
                elseif ($v) { Write-VwhLog -Message "Path from registry $($rp.value) = '$v' rejected (too broad for an exclusion)." -Level warn -Component 'Defender' }
            }
        }
        # Extension sets with the condition "localRepository" (backup server, Cloud Connect server) only with a local repository.
        $useExt = $true
        if ([string](Get-VwhProp $def 'extensionSetsCondition' '') -eq 'localRepository' -and -not $Script:DefenderLocalRepository) { $useExt = $false }
        foreach ($es in @($def.extensionSets)) {
            foreach ($e in @((Get-VwhProp $cat.extensionSets $es).extensions)) {
                if ($useExt) { $exts.Add($e) } else { $skippedExts.Add($e) }
            }
        }
    }
    # Own paths (e.g. repository folders, WAN or CDP cache on other volumes) are added afterwards in the Defender GUI.

    $curPaths = @{}; $curProcs = @{}; $curExts = @{}
    if (-not $hidden) {
        foreach ($e in @($pref.ExclusionPath)) { if ($e) { $curPaths[(Get-VwhNormalizedPath $e)] = $true } }
        foreach ($e in @($pref.ExclusionProcess)) { if ($e) { $curProcs[(Get-VwhNormalizedPath $e)] = $true } }
        foreach ($e in @($pref.ExclusionExtension)) { if ($e) { $curExts[$e.TrimStart('.').ToLowerInvariant()] = $true } }
    }

    # Folder and file exclusions (result "Changed" only after a successful Add-MpPreference)
    $pendingResults = New-Object System.Collections.Generic.List[hashtable]
    $addPaths = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($entry in $paths) {
        if ([string]::IsNullOrWhiteSpace([string]$entry.Path)) { continue }
        $x = Expand-VwhPath $entry.Path
        $n = Get-VwhNormalizedPath $x
        if ($seen.ContainsKey($n)) { continue }; $seen[$n] = $true
        # No wildcards in exclusions: entries with * or ? are rejected (the catalog contains none).
        if ($x.Contains('*') -or $x.Contains('?')) { Write-VwhLog -Message "Exclusion '$x' rejected: wildcards are not used." -Level warn -Component 'Defender'; continue }
        $id = 'DEF-PATH'
        $exists = Test-Path -LiteralPath $x
        # Current state: from the list of Get-MpPreference, or checked with MpCmdRun if the list is not usable.
        $state = 'NotExcluded'
        if ($listOk) { if ($curPaths.ContainsKey($n)) { $state = 'Excluded' } }
        elseif ($exists) { $state = Test-VwhDefenderExclusion -Path $x }
        else { $state = 'Unknown' }
        $how = ''; if (-not $listOk) { $how = ' (checked with MpCmdRun)' }

        if ($entry.Option -eq 'flr' -and -not $Script:DefenderExcludeFlr) {
            if ($state -eq 'Excluded') {
                Add-VwhResult @common -Id 'DEF-PATH-OPT' -Title "Exclusion $x (optional)" -Type 'DefenderPath' -Expected 'not excluded' -Actual 'excluded' -Status Info -Message ('Excluded{0}. Defender skips this folder in on-demand scans, so Veeam malware scanning (Scan Backup, SureBackup) does not scan mounted backups. The script does not remove exclusions; remove it manually if Defender scans them ({1}).' -f $how, $entry.Source)
            } elseif ($exists) {
                Add-VwhResult @common -Id 'DEF-PATH-OPT' -Title "Exclusion $x (optional)" -Type 'DefenderPath' -Expected 'not excluded' -Actual 'not excluded' -Status Info -Message "Not excluded (KB1999: optional; not selected) ($($entry.Source))"
            }
            continue
        }
        if ($state -eq 'Excluded') { Add-VwhResult @common -Id $id -Title "Exclusion $x" -Type 'DefenderPath' -Status Compliant -Message ($entry.Source + $how); continue }
        if (-not $exists) {
            Add-VwhResult @common -Id $id -Title "Exclusion $x" -Type 'DefenderPath' -Status NotApplicable -Message "Path not present, not created ($($entry.Source))"; continue
        }
        $msg = $entry.Source
        if ($Mode -eq 'Audit') {
            if ($state -eq 'Unknown') { Add-VwhResult @common -Id $id -Title "Exclusion $x" -Type 'DefenderPath' -Status Info -Message "State cannot be checked (exclusion list not readable, MpCmdRun without result) ($msg)" }
            else { Add-VwhResult @common -Id $id -Title "Exclusion $x" -Type 'DefenderPath' -Status NonCompliant -Message $msg }
            continue
        }
        if ($mergeOff) { Add-VwhResult @common -Id $id -Title "Exclusion $x" -Type 'DefenderPath' -Status Skipped -Message "Not added: local exclusions are ignored (DisableLocalAdminMerge = 1). Deploy it via GPO ($msg)."; continue }
        $okStatus = 'Changed'
        if ($state -eq 'Unknown') { $okStatus = 'Info'; $msg = "Added with Add-MpPreference (existing entries are kept); the state cannot be checked ($msg)" }
        $addPaths.Add($x)
        $pendingResults.Add(@{ Id = $id; Title = "Exclusion $x"; Type = 'DefenderPath'; Message = $msg; Kind = 'Path'; OkStatus = $okStatus })
    }

    # Process exclusions with full path only: the programs named in the KBs
    $addProcs = New-Object System.Collections.Generic.List[string]
    $exeSeen = @{}
    $eligible = 0
    foreach ($pf in $procFiles) {
        $px = Expand-VwhPath ([string]$pf.Path)
        if ($px.Contains('*') -or $px.Contains('?')) { Write-VwhLog -Message "Process '$px' rejected: wildcards are not used." -Level warn -Component 'Defender'; continue }
        if (-not (Test-Path -LiteralPath $px -PathType Leaf)) { continue }
        $n = Get-VwhNormalizedPath $px
        if ($exeSeen.ContainsKey($n)) { continue }; $exeSeen[$n] = $true
        # A process exclusion for a program that other users can replace would exempt their code from scanning.
        if (-not (Test-VwhDirectoryTrusted -Path $px -AllowServiceSids) -or -not (Test-VwhDirectoryTrusted -Path ([System.IO.Path]::GetDirectoryName($px)) -AllowServiceSids)) {
            Add-VwhResult @common -Id 'DEF-PROC' -Title "Process $px" -Type 'DefenderProcess' -Status NonCompliant -Message 'Not excluded: the program or its folder is writable for non-administrators. Fix the permissions first.'
            continue
        }
        $eligible++
        # With a hidden list all programs are set again (Add-MpPreference keeps existing entries).
        if ($listOk -and $curProcs.ContainsKey($n)) { continue }
        $addProcs.Add($px)
    }
    if ($exeSeen.Count -eq 0) {
        Add-VwhResult @common -Id 'DEF-PROC' -Title 'Process exclusions (full path)' -Type 'DefenderProcess' -Status NotApplicable -Message 'No KB processes present on this system.'
    } elseif ($eligible -eq 0) {
        # All programs found are writable for non-administrators (reported above per program).
    } elseif ($addProcs.Count -eq 0) {
        Add-VwhResult @common -Id 'DEF-PROC' -Title 'Process exclusions (full path)' -Type 'DefenderProcess' -Expected "$eligible programs" -Actual 'all present' -Status Compliant
    } elseif (-not $listOk -and $Mode -eq 'Audit') {
        Add-VwhResult @common -Id 'DEF-PROC' -Title 'Process exclusions (full path)' -Type 'DefenderProcess' -Expected "$eligible programs" -Actual 'cannot be checked' -Status Info -Message 'The exclusion list is not readable (hidden by policy or local exclusions ignored).'
    } elseif ($Mode -eq 'Audit') {
        Add-VwhResult @common -Id 'DEF-PROC' -Title 'Process exclusions (full path)' -Type 'DefenderProcess' -Expected "$eligible programs" -Actual ("{0} missing" -f $addProcs.Count) -Status NonCompliant
    } elseif ($mergeOff) {
        Add-VwhResult @common -Id 'DEF-PROC' -Title 'Process exclusions (full path)' -Type 'DefenderProcess' -Expected "$eligible programs" -Status Skipped -Message 'Not added: local exclusions are ignored (DisableLocalAdminMerge = 1). Deploy them via GPO.'
        $addProcs.Clear()
    } elseif ($hidden) {
        $pendingResults.Add(@{ Id = 'DEF-PROC'; Title = ('Process exclusions (full path): {0} set' -f $addProcs.Count); Type = 'DefenderProcess'; Message = 'Set with Add-MpPreference (existing entries are kept); the list is hidden by policy and cannot be checked.'; Kind = 'Process'; OkStatus = 'Info' })
    } else {
        $pendingResults.Add(@{ Id = 'DEF-PROC'; Title = ('Process exclusions (full path): {0} added' -f $addProcs.Count); Type = 'DefenderProcess'; Message = ''; Kind = 'Process'; OkStatus = 'Changed' })
    }

    # File extensions
    $addExts = New-Object System.Collections.Generic.List[string]
    $finalExts = New-Object System.Collections.Generic.List[string]
    foreach ($e in ($exts | Select-Object -Unique)) {
        $k = $e.TrimStart('.').ToLowerInvariant()
        if ($k.Contains('*') -or $k.Contains('?')) { Write-VwhLog -Message "Extension '$k' rejected: wildcards are not used." -Level warn -Component 'Defender'; continue }
        $state = 'NotExcluded'
        if ($listOk) { if ($curExts.ContainsKey($k)) { $state = 'Excluded' } }
        else { $state = Test-VwhDefenderExtensionExclusion -Extension $k }
        $how = ''; if (-not $listOk) { $how = 'checked with MpCmdRun' }
        if ($state -eq 'Excluded') { Add-VwhResult @common -Id 'DEF-EXT' -Title "Extension .$k" -Type 'DefenderExtension' -Status Compliant -Message $how; $finalExts.Add($k); continue }
        if ($Mode -eq 'Audit') {
            if ($state -eq 'Unknown') { Add-VwhResult @common -Id 'DEF-EXT' -Title "Extension .$k" -Type 'DefenderExtension' -Status Info -Message 'State cannot be checked (exclusion list not readable, MpCmdRun without result)' }
            else { Add-VwhResult @common -Id 'DEF-EXT' -Title "Extension .$k" -Type 'DefenderExtension' -Status NonCompliant -Message $how }
            continue
        }
        if ($mergeOff) { Add-VwhResult @common -Id 'DEF-EXT' -Title "Extension .$k" -Type 'DefenderExtension' -Status Skipped -Message 'Not added: local exclusions are ignored (DisableLocalAdminMerge = 1). Deploy it via GPO.'; continue }
        $okStatus = 'Changed'; $msg = ''
        if ($state -eq 'Unknown') { $okStatus = 'Info'; $msg = 'Added with Add-MpPreference (existing entries are kept); the state cannot be checked' }
        $addExts.Add($k); $finalExts.Add($k)
        $pendingResults.Add(@{ Id = 'DEF-EXT'; Title = "Extension .$k"; Type = 'DefenderExtension'; Message = $msg; Kind = 'Extension'; OkStatus = $okStatus })
    }
    # Repository extensions of the backup server / Cloud Connect server without a local repository: state only.
    $skippedUnique = @($skippedExts | ForEach-Object { ([string]$_).TrimStart('.').ToLowerInvariant() } | Where-Object { -not $exts.Contains($_) } | Select-Object -Unique)
    if ($skippedUnique.Count -gt 0) {
        $present = @()
        if ($listOk) { $present = @($skippedUnique | Where-Object { $curExts.ContainsKey($_) }) }
        if ($present.Count -gt 0) {
            Add-VwhResult @common -Id 'DEF-EXT-OPT' -Title 'Repository file extensions (no local repository selected)' -Type 'DefenderExtension' -Expected 'not excluded' -Actual ('{0} of {1} excluded' -f $present.Count, $skippedUnique.Count) -Status Info -Message 'Extension exclusions apply to the whole system. The script does not remove exclusions; remove them manually if no backup files are stored on this server.'
        } else {
            $act = 'not excluded'; if (-not $listOk) { $act = 'not checked (list not readable)' }
            Add-VwhResult @common -Id 'DEF-EXT-OPT' -Title 'Repository file extensions (no local repository selected)' -Type 'DefenderExtension' -Expected 'not excluded' -Actual $act -Status Info -Message 'Only needed if backup files are stored on this server (question at the start of an apply run).'
        }
    }

    if ($Mode -eq 'Apply') {
        # Do not call the key 'Values': $hashtable.Values is a built-in property.
        $batches = @(
            @{ Kind = 'Path'; List = $addPaths },
            @{ Kind = 'Process'; List = $addProcs },
            @{ Kind = 'Extension'; List = $addExts }
        )
        foreach ($b in $batches) {
            if ($b.List.Count -eq 0) { continue }
            $err = ''
            try {
                Add-VwhJournal @{ type = 'DefenderAdd'; id = "DEF-$($b.Kind)"; kind = $b.Kind; values = @($b.List) }
                switch ($b.Kind) {
                    'Path'      { Add-MpPreference -ExclusionPath @($b.List) -ErrorAction Stop }
                    'Process'   { Add-MpPreference -ExclusionProcess @($b.List) -ErrorAction Stop }
                    'Extension' { Add-MpPreference -ExclusionExtension @($b.List) -ErrorAction Stop }
                }
            } catch { $err = $_.Exception.Message }
            foreach ($r in @($pendingResults | Where-Object { $_.Kind -eq $b.Kind })) {
                $st = [string]$r.OkStatus; $m = $r.Message
                if ($err) { $st = 'Failed'; $m = $err }
                Add-VwhResult @common -Id $r.Id -Title $r.Title -Type $r.Type -Status $st -Message $m
            }
        }
    }

    # Extensions with several dots (e.g. vbk.tmp): Microsoft does not document how Defender matches them.
    # The effect is checked with a test file (only if the list is readable; otherwise each entry was already checked).
    if ($listOk) {
        # Give Defender a moment to apply extensions added in this run.
        if ($Mode -eq 'Apply' -and $addExts.Count -gt 0) { Start-Sleep -Seconds 3 }
        foreach ($k in @($finalExts | Where-Object { ([string]$_).Contains('.') } | Select-Object -Unique)) {
            $eff = Test-VwhDefenderExtensionExclusion -Extension $k
            if ($eff -eq 'Excluded') {
                Add-VwhResult @common -Id 'DEF-EXT-CHECK' -Title "Extension .$k effective" -Type 'DefenderExtension' -Expected 'excluded' -Actual 'excluded' -Status Compliant -Message 'Checked with MpCmdRun and a test file.'
            } elseif ($eff -eq 'NotExcluded') {
                Add-VwhResult @common -Id 'DEF-EXT-CHECK' -Title "Extension .$k effective" -Type 'DefenderExtension' -Expected 'excluded' -Actual 'not excluded' -Status Info -Message ('The entry is set, but Defender does not exclude a file named x.{0} (only the last extension is evaluated). Files of this type are scanned.' -f $k)
            } else {
                Add-VwhResult @common -Id 'DEF-EXT-CHECK' -Title "Extension .$k effective" -Type 'DefenderExtension' -Expected 'excluded' -Actual 'unknown' -Status Info -Message 'MpCmdRun (option CheckExclusion) gave no result.'
            }
        }
    }
}
#endregion

#region ---------------------------------------------------------------- Module: Firewall
function ConvertTo-VwhPortList {
    # '445, 6160,2500-3300' -> sorted, unique list for comparison
    param($Ports)
    return (@(@($Ports) | ForEach-Object { ([string]$_) -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique) -join ',')
}

function ConvertTo-VwhAddressKey {
    # Comparable form of a firewall address: Windows may return a subnet entered as 10.0.10.0/24 as
    # 10.0.10.0/255.255.255.0. Subnets become network address/prefix length (host bits cleared), /32 and /128
    # become the address, ranges and addresses are normalized, keywords are compared case-insensitively.
    param([string]$Address)
    $a = ([string]$Address).Trim()
    $ip = $null
    if ($a -match '^([^/]+)/([^/]+)$') {
        $net = $Matches[1]; $len = $Matches[2]
        if (-not [System.Net.IPAddress]::TryParse($net, [ref]$ip)) { return $a.ToLowerInvariant() }
        $prefix = -1
        $n = 0
        if ([int]::TryParse($len, [ref]$n)) { $prefix = $n }
        else {
            $mask = $null
            if ([System.Net.IPAddress]::TryParse($len, [ref]$mask) -and [string]$mask.AddressFamily -eq 'InterNetwork') {
                $prefix = 0
                foreach ($mb in $mask.GetAddressBytes()) {
                    for ($bit = 7; $bit -ge 0; $bit--) { if ((([int]$mb) -shr $bit) -band 1) { $prefix++ } }
                }
            }
        }
        if ($prefix -lt 0) { return $a.ToLowerInvariant() }
        $bytes = $ip.GetAddressBytes()
        if ($prefix -ge (8 * $bytes.Length)) { return $ip.ToString().ToLowerInvariant() }
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            $keep = $prefix - (8 * $i)
            if ($keep -ge 8) { continue }
            if ($keep -le 0) { $bytes[$i] = [byte]0; continue }
            $maskByte = (255 -shl (8 - $keep)) -band 255
            $bytes[$i] = [byte](([int]$bytes[$i]) -band $maskByte)
        }
        $netIp = New-Object System.Net.IPAddress -ArgumentList (, [byte[]]$bytes)
        return ('{0}/{1}' -f $netIp.ToString(), $prefix).ToLowerInvariant()
    }
    if ($a -match '^([^-]+)-([^-]+)$') {
        $s1 = $null; $s2 = $null
        if ([System.Net.IPAddress]::TryParse($Matches[1], [ref]$s1) -and [System.Net.IPAddress]::TryParse($Matches[2], [ref]$s2)) {
            return ('{0}-{1}' -f $s1.ToString(), $s2.ToString()).ToLowerInvariant()
        }
        return $a.ToLowerInvariant()
    }
    if ([System.Net.IPAddress]::TryParse($a, [ref]$ip)) { return $ip.ToString().ToLowerInvariant() }
    return $a.ToLowerInvariant()
}

function ConvertTo-VwhAddressList {
    # Sorted, unique list of comparable addresses (see ConvertTo-VwhAddressKey).
    param($Addresses)
    return (@(@($Addresses) | Where-Object { $_ } | ForEach-Object { ConvertTo-VwhAddressKey -Address ([string]$_) } | Sort-Object -Unique) -join ',')
}

function Test-VwhRemoteAddressTooWide {
    # $true for keywords and networks that are too large for a restriction: IPv4 shorter than /8 (or a range of
    # that size), IPv6 shorter than /16, keywords such as Any, Internet or Intranet.
    param([string]$Address)
    $a = ([string]$Address).Trim()
    if (@('Any', '*', 'Internet', 'Intranet', 'IntranetRemoteAccess', 'PlayToDevice') -contains $a) { return $true }
    $toUInt = { param([System.Net.IPAddress]$ip) $b = $ip.GetAddressBytes(); [Array]::Reverse($b); [BitConverter]::ToUInt32($b, 0) }
    $ip = $null
    if ($a -match '^(.+)/(.+)$') {
        $net = $Matches[1]; $len = $Matches[2]
        if (-not [System.Net.IPAddress]::TryParse($net, [ref]$ip)) { return $false }
        $n = 0
        if ([int]::TryParse($len, [ref]$n)) {
            if ($ip.AddressFamily -eq 'InterNetworkV6') { return ($n -lt 16) }
            return ($n -lt 8)
        }
        $mask = $null
        if ([System.Net.IPAddress]::TryParse($len, [ref]$mask)) { return ($mask.GetAddressBytes()[0] -ne 255) }
        return $false
    }
    if ($a -match '^(.+)-(.+)$') {
        $s1 = $null; $s2 = $null
        if ([System.Net.IPAddress]::TryParse($Matches[1], [ref]$s1) -and [System.Net.IPAddress]::TryParse($Matches[2], [ref]$s2)) {
            if ($s1.AddressFamily -ne 'InterNetwork' -or $s2.AddressFamily -ne 'InterNetwork') { return $true }
            return (([double](& $toUInt $s2) - [double](& $toUInt $s1)) -gt 16777215)
        }
    }
    return $false
}

function Get-VwhOwnVroRules {
    # Own firewall rules of the catalog entries with the condition "vro" (by display name).
    param([switch]$Enabled)
    $cat = $null
    try { $cat = Import-VwhCatalog -Name 'firewall.json' } catch { return @() }
    $group = [string](Get-VwhProp $cat 'ruleGroup' 'Veeam Win Hardening')
    $names = @()
    foreach ($c in $cat.components.PSObject.Properties) {
        foreach ($r in @($c.Value)) {
            if ([string](Get-VwhProp $r 'condition' '') -eq 'vro') { $names += ('{0} - {1} - {2} ({3})' -f $cat.ruleNamePrefix, $c.Name, $r.name, $r.protocol) }
        }
    }
    if ($names.Count -eq 0) { return @() }
    $rules = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Where-Object { $names -contains [string]$_.DisplayName })
    if ($Enabled) { $rules = @($rules | Where-Object { [string]$_.Enabled -eq 'True' }) }
    return $rules
}

function Test-VwhPortListHasSmbRpc {
    # $true if a local port list of a firewall rule includes TCP 445, TCP 135, or the RPC keywords.
    # "Any" counts only if the rule is not limited to a program other than System (-AnyPortCounts).
    param([string[]]$LocalPort, [bool]$AnyPortCounts = $true)
    foreach ($p in @($LocalPort)) {
        $t = ([string]$p).Trim()
        if ($t -eq 'Any') { if ($AnyPortCounts) { return $true }; continue }
        if (@('445', '135', 'RPC', 'RPCEPMap', 'RPC-EPMap') -contains $t) { return $true }
        if ($t -match '^(\d+)-(\d+)$') {
            $a = [int]$Matches[1]; $b = [int]$Matches[2]
            if (($a -le 445 -and $b -ge 445) -or ($a -le 135 -and $b -ge 135)) { return $true }
        }
    }
    return $false
}

function Invoke-VwhFirewall {
    $cat = Import-VwhCatalog -Name 'firewall.json'
    $common = @{ Module = 'Firewall'; Category = 'FW' }
    # Veeam rules: display name starts with the prefix from the catalog (no wildcard pattern).
    $prefix = [string]$cat.veeamRulePrefix
    $veeamRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { ([string]$_.DisplayName).StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) })
    $enabled = @($veeamRules | Where-Object { [string]$_.Enabled -eq 'True' })
    # Missing Veeam rules are a finding only for roles that accept inbound connections (catalog has rules);
    # e.g. the Console alone needs no inbound rule.
    $inboundRoles = @(@($Components) | Where-Object { $_ -and @(Get-VwhProp $cat.components $_ @()).Count -gt 0 })
    $st = 'Info'
    if ($SystemType -eq 'Veeam' -and $inboundRoles.Count -gt 0 -and $veeamRules.Count -eq 0) { $st = 'NonCompliant' }
    Add-VwhResult @common -Id 'FW-VEEAM' -Title 'Firewall rules created by Veeam' -Expected 'present' -Actual ('{0} rules, {1} enabled' -f $veeamRules.Count, $enabled.Count) -Status $st -Message 'Veeam creates the required rules during installation.'
    # Report Veeam rules without remote address restriction (information only, Veeam manages these rules itself)
    $open = 0
    foreach ($vr in $enabled) {
        if ([string]$vr.Direction -ne 'Inbound') { continue }
        $af = $vr | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
        if ($af -and (@($af.RemoteAddress) -contains 'Any')) { $open++ }
    }
    if ($enabled.Count -gt 0) {
        $scopeMsg = 'Veeam rules allow any remote address by default. Restrict them with remote addresses at the start (own VWH rules) or manually; Veeam upgrades may recreate their rules.'
        Add-VwhResult @common -Id 'FW-VEEAM-SCOPE' -Title 'Veeam inbound rules without remote address restriction' -Actual ([string]$open) -Status Info -Message $scopeMsg
    }
    # Other inbound rules (Windows, Veeam, other software) that allow SMB or RPC from any remote address (information only;
    # the script does not change rules it did not create).
    $ownGroup = [string](Get-VwhProp $cat 'ruleGroup' 'Veeam Win Hardening')
    $broad = New-Object System.Collections.Generic.List[string]
    try {
        $ports = @{}; foreach ($pf in @(Get-NetFirewallPortFilter -All -ErrorAction Stop)) { $ports[[string]$pf.InstanceID] = $pf }
        $addrs = @{}; foreach ($af in @(Get-NetFirewallAddressFilter -All -ErrorAction Stop)) { $addrs[[string]$af.InstanceID] = $af }
        $apps = @{}; foreach ($ap in @(Get-NetFirewallApplicationFilter -All -ErrorAction Stop)) { $apps[[string]$ap.InstanceID] = $ap }
        $svcs = @{}; foreach ($sf in @(Get-NetFirewallServiceFilter -All -ErrorAction Stop)) { $svcs[[string]$sf.InstanceID] = $sf }
        foreach ($fr in @(Get-NetFirewallRule -Direction Inbound -Action Allow -ErrorAction Stop | Where-Object { [string]$_.Enabled -eq 'True' -and [string]$_.Group -ne $ownGroup })) {
            $pf = $ports[[string]$fr.InstanceID]; $af = $addrs[[string]$fr.InstanceID]
            if (-not $pf -or -not $af) { continue }
            if ([string]$pf.Protocol -ne 'TCP' -or @($af.RemoteAddress) -notcontains 'Any') { continue }
            $ap = $apps[[string]$fr.InstanceID]
            $sf = $svcs[[string]$fr.InstanceID]
            # "Any" port counts only if the rule is neither bound to a program (other than System) nor to a service.
            $anyApp = ((-not $ap) -or (@('Any', 'System') -contains [string]$ap.Program)) -and ((-not $sf) -or [string]$sf.Service -eq 'Any')
            if (Test-VwhPortListHasSmbRpc -LocalPort @($pf.LocalPort) -AnyPortCounts $anyApp) { $broad.Add([string]$fr.DisplayName) }
        }
        $msg = 'Rules not created by the script; restrict them manually if possible (the script does not change them).'
        if ($broad.Count -gt 0) { $msg = ($broad | Sort-Object -Unique) -join '; ' }
        Add-VwhResult @common -Id 'FW-SMB-RPC-SCOPE' -Title 'Inbound SMB/RPC rules without remote address restriction' -Expected '0' -Actual ([string]@($broad | Sort-Object -Unique).Count) -Status Info -Message $msg
    } catch { Add-VwhResult @common -Id 'FW-SMB-RPC-SCOPE' -Title 'Inbound SMB/RPC rules without remote address restriction' -Status Info -Message "Not checked: $($_.Exception.Message)" }

    $remote = @($FirewallRemoteAddress | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() })
    # Remote addresses that allow any address defeat the restriction.
    $tooWide = @($remote | Where-Object { Test-VwhRemoteAddressTooWide -Address $_ })
    if ($tooWide.Count -gt 0) {
        Add-VwhResult @common -Id 'FW-CUSTOM' -Title 'Own restricted rules' -Status Failed -Message ('Remote addresses too broad: {0}. Specify concrete addresses or subnets.' -f ($tooWide -join ', '))
        $remote = @()
    }
    # Without the question (audit, or no remote addresses given): the VRO rules are expected if they exist and are enabled,
    # so a later run does not disable them.
    if ($Mode -eq 'Audit' -or $remote.Count -eq 0) { $Script:VroConnected = (@(Get-VwhOwnVroRules -Enabled).Count -gt 0) }
    $want = @{}
    foreach ($c in @($Components)) {
        foreach ($r in @(Get-VwhProp $cat.components $c @())) {
            # Rules with the condition "vro" only if the server is connected to Veeam Recovery Orchestrator.
            if ([string](Get-VwhProp $r 'condition' '') -eq 'vro' -and -not $Script:VroConnected) { continue }
            $name = '{0} - {1} - {2} ({3})' -f $cat.ruleNamePrefix, $c, $r.name, $r.protocol
            $want[$name] = [pscustomobject]@{ Rule = $r; Component = $c }
        }
    }
    # Read existing own rules (group)
    $group = [string](Get-VwhProp $cat 'ruleGroup' 'Veeam Win Hardening')
    $own = @{}
    foreach ($er in @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue)) { $own[[string]$er.DisplayName] = $er }

    # Stale own rules (no longer in the catalog or component not selected)
    foreach ($k in @($own.Keys)) {
        if ($want.ContainsKey($k)) { continue }
        $er = $own[$k]
        if ([string]$er.Enabled -ne 'True') { Add-VwhResult @common -Id 'FW-STALE' -Title $k -Type 'FirewallRule' -Status Compliant -Message 'Stale own rule is disabled.'; continue }
        if ($Mode -eq 'Audit') { Add-VwhResult @common -Id 'FW-STALE' -Title $k -Type 'FirewallRule' -Status NonCompliant -Message 'Own rule is not (or no longer) in the catalog, or the component is not selected. It will be disabled on apply.'; continue }
        try {
            Add-VwhJournal @{ type = 'FirewallRuleDisable'; id = 'FW-STALE'; displayName = $k }
            # The rule object is passed (a display name would be matched as a wildcard pattern).
            $er | Disable-NetFirewallRule -ErrorAction Stop
            Add-VwhResult @common -Id 'FW-STALE' -Title $k -Type 'FirewallRule' -Status Changed -Message 'Stale own rule disabled (not deleted).'
        } catch { Add-VwhResult @common -Id 'FW-STALE' -Title $k -Type 'FirewallRule' -Status Failed -Message $_.Exception.Message }
    }

    if ($want.Count -eq 0) { return }
    if ($remote.Count -eq 0 -and $own.Count -eq 0) {
        Add-VwhResult @common -Id 'FW-CUSTOM' -Title 'Own restricted rules' -Status Skipped -Message 'No remote addresses given at the start. Own rules are only created with a remote address restriction.'
        return
    }
    $wantRemote = ''; $wantRemoteKey = ''
    if ($remote.Count -gt 0) { $wantRemote = (@($remote | Sort-Object -Unique) -join ','); $wantRemoteKey = ConvertTo-VwhAddressList $remote }

    foreach ($name in @($want.Keys | Sort-Object)) {
        $r = $want[$name].Rule
        $ports = @(([string]$r.localPorts) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $wantPorts = ConvertTo-VwhPortList $ports
        $expected = '{0} {1} from {2}' -f $r.protocol, $wantPorts, $(if ($wantRemote) { $wantRemote } else { '<existing restriction>' })
        $msg = [string](Get-VwhProp $r 'note' '')
        if ($own.ContainsKey($name)) {
            $er = $own[$name]
            $pf = $er | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
            $af = $er | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
            $curPorts = ''; $curProto = ''; $curRemote = ''; $curRemoteKey = ''
            if ($pf) { $curPorts = ConvertTo-VwhPortList $pf.LocalPort; $curProto = [string]$pf.Protocol }
            if ($af) { $curRemote = (@(@($af.RemoteAddress) | Sort-Object -Unique) -join ','); $curRemoteKey = ConvertTo-VwhAddressList $af.RemoteAddress }
            $actual = '{0} {1} from {2}' -f $curProto, $curPorts, $curRemote
            $portsOk = ($curPorts -eq $wantPorts -and $curProto -eq [string]$r.protocol)
            # Compared in normalized form (Windows may store subnets with a mask instead of a prefix length).
            $remoteOk = (-not $wantRemote) -or ($curRemoteKey -eq $wantRemoteKey)
            $enabledOk = ([string]$er.Enabled -eq 'True')
            if ($portsOk -and $remoteOk -and $enabledOk) { Add-VwhResult @common -Id 'FW-RULE' -Title $name -Type 'FirewallRule' -Expected $expected -Actual $actual -Status Compliant -Message $msg; continue }
            if ($Mode -eq 'Audit') {
                if (-not $enabledOk) { $actual += ' (disabled)' }
                Add-VwhResult @common -Id 'FW-RULE' -Title $name -Type 'FirewallRule' -Expected $expected -Actual $actual -Status NonCompliant -Message 'Ports, protocol or remote addresses differ from the catalog.'
                continue
            }
            try {
                Add-VwhJournal @{ type = 'FirewallRuleUpdate'; id = 'FW-RULE'; displayName = $name; oldProtocol = $curProto; oldPorts = $curPorts; oldRemote = $curRemote; oldEnabled = $enabledOk }
                $setArgs = @{ Protocol = [string]$r.protocol; LocalPort = $ports; Enabled = 'True'; ErrorAction = 'Stop' }
                if ($wantRemote) { $setArgs.RemoteAddress = $remote }
                $er | Set-NetFirewallRule @setArgs
                Add-VwhResult @common -Id 'FW-RULE' -Title $name -Type 'FirewallRule' -Expected $expected -Actual $actual -Status Changed -Message 'Rule aligned with the catalog.'
            } catch { Add-VwhResult @common -Id 'FW-RULE' -Title $name -Type 'FirewallRule' -Status Failed -Message $_.Exception.Message }
            continue
        }
        if (-not $wantRemote) { Add-VwhResult @common -Id 'FW-RULE' -Title $name -Type 'FirewallRule' -Expected $expected -Status Skipped -Message 'Missing; only created with remote addresses (asked at the start).'; continue }
        if ($Mode -eq 'Audit') { Add-VwhResult @common -Id 'FW-RULE' -Title $name -Type 'FirewallRule' -Expected $expected -Actual '<not present>' -Status NonCompliant -Message $msg; continue }
        try {
            New-NetFirewallRule -DisplayName $name -Group $group -Direction Inbound -Action Allow -Protocol $r.protocol `
                -LocalPort $ports -RemoteAddress $remote -Profile Any -Description ([string]$r.source) -ErrorAction Stop | Out-Null
            Add-VwhJournal @{ type = 'FirewallRule'; id = 'FW-RULE'; displayName = $name }
            Add-VwhResult @common -Id 'FW-RULE' -Title $name -Type 'FirewallRule' -Expected $expected -Status Changed -Message $msg
        } catch { Add-VwhResult @common -Id 'FW-RULE' -Title $name -Type 'FirewallRule' -Status Failed -Message $_.Exception.Message }
    }
}
#endregion

#region ---------------------------------------------------------------- Module: BaseSetup
function Invoke-VwhBaseSetup {
    $common = @{ Module = 'BaseSetup'; Category = 'BASE' }
    # Volume label of C:
    try {
        $drive = New-Object System.IO.DriveInfo('C')
        $vol = [pscustomobject]@{ FileSystemLabel = [string]$drive.VolumeLabel }
        if ($vol.FileSystemLabel -eq $VolumeLabel) { Add-VwhResult @common -Id 'BASE-LABEL' -Title 'Volume label C:' -Expected $VolumeLabel -Actual $vol.FileSystemLabel -Status Compliant }
        elseif ($Mode -eq 'Audit') { Add-VwhResult @common -Id 'BASE-LABEL' -Title 'Volume label C:' -Expected $VolumeLabel -Actual $vol.FileSystemLabel -Status NonCompliant }
        else {
            Add-VwhJournal @{ type = 'VolumeLabel'; id = 'BASE-LABEL'; oldValue = $vol.FileSystemLabel }
            $drive.VolumeLabel = $VolumeLabel
            Add-VwhResult @common -Id 'BASE-LABEL' -Title 'Volume label C:' -Expected $VolumeLabel -Actual $VolumeLabel -Status Changed
        }
    } catch { Add-VwhResult @common -Id 'BASE-LABEL' -Title 'Volume label C:' -Status Failed -Message $_.Exception.Message }

    # NTP (W32Time has no NTS; multiple servers are separated by spaces, ",0x8" = client mode)
    $servers = @($NtpServers | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() })
    # Host names or IPv4/IPv6 addresses only: the values become arguments of w32tm.exe (no quotes, spaces or switches).
    $badNtp = @($servers | Where-Object { $_ -notmatch '^[A-Za-z0-9]([A-Za-z0-9.:-]{0,252})$' })
    if ($badNtp.Count -gt 0) {
        Add-VwhResult @common -Id 'BASE-NTP' -Title 'NTP servers' -Status Failed -Message ('Invalid NTP value(s): {0}' -f ($badNtp -join ', '))
        $servers = @()
    } elseif ($servers.Count -eq 0) {
        # No servers given (audit runs never ask): show the current time configuration as information.
        $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
        $curPeers = [string](Get-VwhRegState -Path $p -Name 'NtpServer').Value
        $curType = [string](Get-VwhRegState -Path $p -Name 'Type').Value
        $svc = Get-Service -Name w32time -ErrorAction SilentlyContinue
        $svcTxt = 'not found'; if ($svc) { $svcTxt = '{0}, {1}' -f $svc.StartType, $svc.Status }
        $msg = 'No NTP servers given; current configuration shown.'
        if ($Mode -eq 'Apply') { $msg = 'No NTP servers given; nothing changed.' }
        Add-VwhResult @common -Id 'BASE-NTP' -Title 'NTP servers' -Actual ('{0} ({1}); W32Time {2}' -f $curPeers, $curType, $svcTxt) -Status Info -Message $msg
    } else {
        $peerList = ($servers | ForEach-Object { '{0},0x8' -f $_.Trim() }) -join ' '
        $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
        $curPeers = (Get-VwhRegState -Path $p -Name 'NtpServer').Value
        $curType = (Get-VwhRegState -Path $p -Name 'Type').Value
        # The configuration only counts if the time service also starts automatically and runs.
        $svc = Get-Service -Name w32time -ErrorAction SilentlyContinue
        $svcOk = ($svc -and [string]$svc.StartType -eq 'Automatic' -and [string]$svc.Status -eq 'Running')
        if ($curPeers -eq $peerList -and $curType -eq 'NTP' -and $svcOk) {
            Add-VwhResult @common -Id 'BASE-NTP' -Title 'NTP servers' -Expected $peerList -Actual $curPeers -Status Compliant
        } elseif ($Mode -eq 'Audit') {
            Add-VwhResult @common -Id 'BASE-NTP' -Title 'NTP servers' -Expected "$peerList (W32Time automatic, running)" -Actual $(if ($svc) { "$curPeers ($curType); W32Time $($svc.StartType), $($svc.Status)" } else { "$curPeers ($curType); W32Time not found" }) -Status NonCompliant
        } else {
            try {
                Add-VwhJournal @{ type = 'Ntp'; id = 'BASE-NTP'; oldPeers = $curPeers; oldType = $curType; oldStartType = $(if ($svc) { [string]$svc.StartType } else { '' }) }
                Set-Service -Name w32time -StartupType Automatic
                if ((Get-Service -Name w32time).Status -ne 'Running') { Start-Service -Name w32time }
                & "$Script:Sys32\w32tm.exe" /config /manualpeerlist:"$peerList" /syncfromflags:manual /update | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "w32tm /config exit code $LASTEXITCODE" }
                & "$Script:Sys32\w32tm.exe" /resync /nowait | Out-Null
                Add-VwhResult @common -Id 'BASE-NTP' -Title 'NTP servers' -Expected $peerList -Actual $peerList -Status Changed
            } catch { Add-VwhResult @common -Id 'BASE-NTP' -Title 'NTP servers' -Status Failed -Message $_.Exception.Message }
        }
    }

    # Power plan High performance
    $hp = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
    $active = ''
    $m = [regex]::Match((& "$Script:Sys32\powercfg.exe" /getactivescheme | Out-String), '([0-9a-fA-F-]{36})')
    if ($m.Success) { $active = $m.Groups[1].Value.ToLowerInvariant() }
    if ($active -eq $hp) { Add-VwhResult @common -Id 'BASE-POWER' -Title 'Power plan High performance' -Expected $hp -Actual $active -Status Compliant }
    elseif ($Mode -eq 'Audit') { Add-VwhResult @common -Id 'BASE-POWER' -Title 'Power plan High performance' -Expected $hp -Actual $active -Status NonCompliant }
    else {
        Add-VwhJournal @{ type = 'PowerPlan'; id = 'BASE-POWER'; oldValue = $active }
        & "$Script:Sys32\powercfg.exe" /setactive $hp | Out-Null
        if ($LASTEXITCODE -eq 0) { Add-VwhResult @common -Id 'BASE-POWER' -Title 'Power plan High performance' -Expected $hp -Actual $hp -Status Changed }
        else { Add-VwhResult @common -Id 'BASE-POWER' -Title 'Power plan High performance' -Status Failed -Message "powercfg exit code $LASTEXITCODE" }
    }
}
#endregion

#region ---------------------------------------------------------------- Module: Accounts
function Read-VwhYesNo {
    param([string]$Prompt, [bool]$Default = $false)
    $d = 'y/n, default: n'; if ($Default) { $d = 'y/n, default: y' }
    while ($true) {
        $a = Read-Host "$Prompt ($d)"
        if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
        if ($a -match '^(?i)(y|yes|j|ja)$') { return $true }
        if ($a -match '^(?i)(n|no|nein)$') { return $false }
        Write-Host 'Please answer y or n.' -ForegroundColor Yellow
    }
}

function Get-VwhPasswordPolicyText {
    # Readable summary of the effective local password policy (secedit export).
    try {
        $sa = (Export-VwhSecPolicy)['System Access']
        $len = [string]$sa['MinimumPasswordLength']; $cx = [string]$sa['PasswordComplexity']
        return ('at least {0} characters{1}' -f $len, $(if ($cx -eq '1') { ', upper case, lower case, digits or symbols (3 of 4), must not contain the account name' } else { '' }))
    } catch { return 'see the local password policy' }
}

function Test-VwhPasswordRules {
    # Checks a password against the policy that the hardening sets (length from the catalog, complexity on):
    # at least 3 of 4 character classes, must not contain the account name (Windows rule, names of 3+ characters).
    # Returns '' if the password is valid, otherwise the reason.
    param([System.Security.SecureString]$Password, [string[]]$AccountNames)
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
    try {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b)
        if ($plain.Length -lt $Script:MinPasswordLength) { return ('at least {0} characters required' -f $Script:MinPasswordLength) }
        $classes = 0
        foreach ($rx in @('[A-Z]', '[a-z]', '[0-9]', '[^A-Za-z0-9]')) { if ($plain -cmatch $rx) { $classes++ } }
        if ($classes -lt 3) { return 'use at least 3 of: upper case, lower case, digits, symbols' }
        foreach ($n in @($AccountNames | Where-Object { $_ -and $_.Length -ge 3 })) {
            if ($plain.IndexOf($n, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return "must not contain the account name '$n'" }
        }
        return ''
    } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

function Read-VwhPassword {
    # Asks twice until both entries match and the policy is met. Returns a SecureString.
    param([string]$Label, [string[]]$AccountNames)
    Write-Host ('  Password rules: at least {0} characters, 3 of 4 (upper, lower, digit, symbol), not the account name.' -f $Script:MinPasswordLength) -ForegroundColor DarkGray
    while ($true) {
        $pw1 = Read-Host "  Password for $Label" -AsSecureString
        $pw2 = Read-Host '  Repeat password' -AsSecureString
        $b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw1); $b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw2)
        $same = $false
        try { $same = ([Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1) -ceq [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2)) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1); [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2) }
        if (-not $same) { Write-Host '  The passwords do not match. Please try again.' -ForegroundColor Yellow; continue }
        $err = Test-VwhPasswordRules -Password $pw1 -AccountNames $AccountNames
        if ($err) { Write-Host "  Password not accepted: $err. Please try again." -ForegroundColor Yellow; continue }
        return $pw1
    }
}

function Test-VwhAccountName {
    # Local account names: max. 20 characters, none of " / \ [ ] : ; | = , + * ? < > @, not only dots or spaces,
    # not an existing user or group and not used twice in this run. Returns '' if valid, otherwise the reason.
    param([string]$Name, [string[]]$Taken)
    if ($Name.Length -gt 20) { return 'max. 20 characters' }
    if ($Name -match '["/\\\[\]:;|=,+*?<>@]') { return 'invalid character' }
    if ($Name -match '^[. ]+$' -or $Name.EndsWith('.')) { return 'invalid name' }
    if ($Name -ieq $env:COMPUTERNAME) { return 'same as the computer name' }
    if (@($Taken | Where-Object { $_ -ieq $Name }).Count -gt 0) { return 'already used in this run' }
    if (Get-LocalUser -Name $Name -ErrorAction SilentlyContinue) { return 'a local account with this name exists' }
    if (Get-LocalGroup -Name $Name -ErrorAction SilentlyContinue) { return 'a local group with this name exists' }
    return ''
}

function Read-VwhNewAccount {
    # Asks for name and password of a new account. Empty name = no account (only if -Optional).
    param([string]$Purpose, [string[]]$Taken, [switch]$Optional)
    while ($true) {
        $hint = ''; if ($Optional) { $hint = ', Enter = none' }
        $name = ([string](Read-Host "  User name for the new $Purpose$hint")).Trim()
        if (-not $name) {
            if ($Optional) { return $null }
            Write-Host '  A name is required.' -ForegroundColor Yellow; continue
        }
        $err = Test-VwhAccountName -Name $name -Taken $Taken
        if ($err) { Write-Host "  Name not accepted: $err." -ForegroundColor Yellow; continue }
        $pw = Read-VwhPassword -Label "'$name'" -AccountNames @($name)
        $isAdmin = $false
        if ($Purpose -eq 'service account') {
            $isAdmin = Read-VwhYesNo -Prompt '  Member of Administrators? Required for accounts that run Veeam Backup & Replication services' -Default $false
        }
        return [pscustomobject]@{ Name = $name; Password = $pw; Purpose = $Purpose; IsAdmin = $isAdmin }
    }
}

function Get-VwhGroupMemberSids {
    # Member SIDs of a local group. Get-LocalGroupMember fails on groups with orphaned SIDs (deleted accounts);
    # the fallback reads the members through ADSI (WinNT provider).
    param([string]$GroupSid)
    try { return @(Get-LocalGroupMember -SID $GroupSid -ErrorAction Stop | ForEach-Object { $_.SID.Value }) }
    catch {
        $gname = (New-Object System.Security.Principal.SecurityIdentifier($GroupSid)).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        $grp = [ADSI]("WinNT://$env:COMPUTERNAME/$gname,group")
        return @($grp.psbase.Invoke('Members') | ForEach-Object {
            $bytes = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
            (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value
        })
    }
}

function Get-VwhOtherEnabledAdmins {
    # Enabled local accounts in Administrators except the built-in Administrator (SID ...-500).
    $list = @(Get-VwhGroupMemberSids -GroupSid $Script:SidAdministrators | ForEach-Object {
        $lu = Get-LocalUser -SID $_ -ErrorAction SilentlyContinue
        if ($lu -and $lu.Enabled -and $lu.SID.Value -notlike '*-500') { $lu }
    })
    return $list
}

function Add-VwhGroupMember {
    # Adds a local user to a local group (by group SID) and verifies the membership afterwards.
    # Lab test 2026-12-03: "-Member <SecurityIdentifier>" cannot be bound to LocalPrincipal; the user object is passed
    # instead. If the cmdlet fails, the membership is added through ADSI (WinNT provider). Returns $true if member.
    param([string]$GroupSid, $User)
    $sid = $User.SID.Value
    if (@(Get-VwhGroupMemberSids -GroupSid $GroupSid) -contains $sid) { return $true }
    try { Add-LocalGroupMember -SID $GroupSid -Member $User -ErrorAction Stop }
    catch { Write-VwhLog -Message ("Add-LocalGroupMember {0} -> {1}: {2}" -f $User.Name, $GroupSid, $_.Exception.Message) -Level warn -Component 'Accounts' }
    if (@(Get-VwhGroupMemberSids -GroupSid $GroupSid) -contains $sid) { return $true }
    try {
        $gname = (New-Object System.Security.Principal.SecurityIdentifier($GroupSid)).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        [void]([ADSI]("WinNT://$env:COMPUTERNAME/$gname,group")).Add("WinNT://$env:COMPUTERNAME/$($User.Name),user")
    } catch { Write-VwhLog -Message ("ADSI group add {0} -> {1}: {2}" -f $User.Name, $GroupSid, $_.Exception.Message) -Level warn -Component 'Accounts' }
    return (@(Get-VwhGroupMemberSids -GroupSid $GroupSid) -contains $sid)
}

function Get-VwhServicesRunAs {
    # Services that run under the given local account (StartName ".\name", "COMPUTER\name" or "name").
    param([string]$Name)
    $pattern = '^(\.|{0})\\{1}$|^{1}$' -f [regex]::Escape($env:COMPUTERNAME), [regex]::Escape($Name)
    return @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue | Where-Object { [string]$_.StartName -match $pattern } | ForEach-Object { [string]$_.Name })
}

function Invoke-VwhAccounts {
    $common = @{ Module = 'Accounts'; Category = 'ACC' }
    $builtin = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1
    if ($Mode -eq 'Audit') {
        if (-not $builtin) { Add-VwhResult @common -Id 'ACC-BUILTIN' -Title 'Built-in Administrator disabled' -Status NotApplicable -Message 'Account not found.'; return }
        $st = 'Compliant'; if ($builtin.Enabled) { $st = 'NonCompliant' }
        Add-VwhResult @common -Id 'ACC-BUILTIN' -Title 'Built-in Administrator disabled' -Expected 'Disabled' -Actual $(if ($builtin.Enabled) { 'Enabled' } else { 'Disabled' }) -Status $st
        return
    }

    # New accounts (asked at the start). OSHardening ran before, so the password policy is already in effect.
    $admins = New-Object System.Collections.Generic.List[object]
    $svcAccounts = New-Object System.Collections.Generic.List[object]
    foreach ($a in $Script:NewAccounts) {
        $isSvc = ($a.Purpose -eq 'service account')
        $desc = $Script:DescAdmin
        if ($isSvc) { $desc = $Script:DescService }
        $id = 'ACC-ADMIN'; if ($isSvc) { $id = 'ACC-SVC' }
        try {
            New-LocalUser -Name $a.Name -Password $a.Password -Description $desc -ErrorAction Stop | Out-Null
        } catch {
            $msg = $_.Exception.Message
            # Type name instead of a type literal: the LocalAccounts type is only resolvable once the module is loaded.
            if ($_.Exception.GetType().Name -eq 'InvalidPasswordException') { $msg = 'Password does not meet the policy ({0}).' -f (Get-VwhPasswordPolicyText) }
            Add-VwhResult @common -Id $id -Title "Account $($a.Name)" -Status Failed -Message $msg
            continue
        }
        $u = Get-LocalUser -Name $a.Name
        if ($Script:PasswordNeverExpires) { Set-LocalUser -SID $u.SID -PasswordNeverExpires $true; $Script:DevFlags['PasswordNeverExpires'] = $true }
        if ($isSvc) {
            $svcAccounts.Add($u)
            $Script:DevFlags['ServiceAccount'] = $true
            $msg = 'DEV-002: set it as the logon account of the service (services.msc, SQL Server Configuration Manager).'
            if ($a.IsAdmin) {
                if (Add-VwhGroupMember -GroupSid $Script:SidAdministrators -User $u) { $msg = 'Member of Administrators (required for Veeam Backup & Replication services). ' + $msg }
                else { Add-VwhResult @common -Id $id -Title "Service account $($u.Name): member of Administrators" -Status Failed -Message 'Could not add the account to Administrators.' }
            }
            Add-VwhResult @common -Id $id -Title "Service account $($u.Name) created" -Status Changed -Message $msg
        } else {
            $inAdm = Add-VwhGroupMember -GroupSid $Script:SidAdministrators -User $u
            $inRdu = Add-VwhGroupMember -GroupSid $Script:SidRemoteDesktopUsers -User $u
            if ($inAdm) { $admins.Add($u) }
            if ($inAdm -and $inRdu) { Add-VwhResult @common -Id $id -Title "Administrator $($u.Name) created" -Status Changed -Message 'Member of Administrators and Remote Desktop Users.' }
            else { Add-VwhResult @common -Id $id -Title "Administrator $($u.Name) created" -Status Failed -Message ('Account created, but not a member of: {0}. Add it manually (lusrmgr.msc).' -f (@($(if (-not $inAdm) { 'Administrators' }), $(if (-not $inRdu) { 'Remote Desktop Users' })) | Where-Object { $_ }) -join ', ') }
        }
    }
    $Script:NewAccounts.Clear()

    # Built-in Administrator (SID ...-500): new password, disabled, logon rights denied (like v1.3, plus deny rights).
    $builtinDisabled = $false
    if (-not $builtin) {
        Add-VwhResult @common -Id 'ACC-BUILTIN' -Title 'Built-in Administrator disabled' -Status NotApplicable -Message 'Account not found.'
    } elseif (-not $Script:DisableBuiltinAdmin) {
        $svc = @(Get-VwhServicesRunAs -Name $builtin.Name)
        Add-VwhResult @common -Id 'ACC-BUILTIN' -Title 'Built-in Administrator disabled' -Expected 'Disabled' -Actual $(if ($builtin.Enabled) { 'Enabled' } else { 'Disabled' }) -Status $(if ($builtin.Enabled) { 'NonCompliant' } else { 'Compliant' }) -Message ('Kept (answer at the start). Services running as this account: {0}' -f $(if ($svc.Count) { $svc -join ', ' } else { 'none' }))
    } else {
        # Lockout protection: another enabled administrator must exist; service accounts created in this run do not count.
        $svcSids = @($svcAccounts | ForEach-Object { $_.SID.Value })
        $other = @(Get-VwhOtherEnabledAdmins | Where-Object { $svcSids -notcontains $_.SID.Value })
        if ($builtin.Enabled -and $other.Count -eq 0) {
            Add-VwhResult @common -Id 'ACC-BUILTIN' -Title 'Built-in Administrator disabled' -Expected 'Disabled' -Actual 'Enabled' -Status Failed -Message 'NOT disabled: no other enabled administrator account exists (see the account results above). Fix the new administrator and run the script again.'
        } else {
            if ($Script:BuiltinAdminPassword) {
                try {
                    Set-LocalUser -SID $builtin.SID -Password $Script:BuiltinAdminPassword -ErrorAction Stop
                    Add-VwhResult @common -Id 'ACC-BUILTIN-PW' -Title 'Built-in Administrator: new password set' -Status Changed
                } catch {
                    $msg = $_.Exception.Message
                    if ($_.Exception.GetType().Name -eq 'InvalidPasswordException') { $msg = 'Password does not meet the policy ({0}, also not one of the last 24 passwords).' -f (Get-VwhPasswordPolicyText) }
                    Add-VwhResult @common -Id 'ACC-BUILTIN-PW' -Title 'Built-in Administrator: new password' -Status Failed -Message "$msg The account is disabled anyway."
                }
                $Script:BuiltinAdminPassword = $null
            }
            if ($builtin.Enabled) {
                Add-VwhJournal @{ type = 'AccountDisabled'; id = 'ACC-BUILTIN'; sid = $builtin.SID.Value; name = [string]$builtin.Name }
                try { Disable-LocalUser -SID $builtin.SID -ErrorAction Stop }
                catch { Write-VwhLog -Message ("Disable-LocalUser: {0}" -f $_.Exception.Message) -Level warn -Component 'Accounts' }
                # Verify; fallback: net user <name> /active:no
                if ((Get-LocalUser -SID $builtin.SID).Enabled) { $null = Invoke-VwhNative -FilePath (Join-Path $Script:Sys32 'net.exe') -ArgumentList @('user', [string]$builtin.Name, '/active:no') }
            }
            if ((Get-LocalUser -SID $builtin.SID).Enabled) {
                Add-VwhResult @common -Id 'ACC-BUILTIN' -Title 'Built-in Administrator disabled' -Expected 'Disabled' -Actual 'Enabled' -Status Failed -Message 'Disable-LocalUser and net user /active:no failed. Disable the account manually (lusrmgr.msc).'
            } else {
                $builtinDisabled = $true
                $st = 'Compliant'; if ($builtin.Enabled) { $st = 'Changed' }
                Add-VwhResult @common -Id 'ACC-BUILTIN' -Title 'Built-in Administrator disabled' -Expected 'Disabled' -Actual 'Disabled' -Status $st -Message ('Other administrators: {0}' -f (@($other | ForEach-Object { $_.Name }) -join ', '))
                if ($builtin.Enabled -and [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq $builtin.SID.Value) {
                    Write-VwhLog -Message ('You are signed in as the built-in Administrator, which is now disabled. After the restart, sign in with: {0}' -f (@($other | ForEach-Object { $_.Name }) -join ', ')) -Level warn -Component 'Accounts'
                }
                # Not in Remote Desktop Users (would keep an RDP path if the account is enabled again).
                if (@(Get-VwhGroupMemberSids -GroupSid $Script:SidRemoteDesktopUsers) -contains $builtin.SID.Value) {
                    try { Remove-LocalGroupMember -SID $Script:SidRemoteDesktopUsers -Member $builtin -ErrorAction Stop } catch { Write-VwhLog -Message $_.Exception.Message -Level warn -Component 'Accounts' }
                }
            }
        }
    }

    # User rights
    # New administrators: no "log on as a service" (v1.3). Built-in Administrator once disabled: additionally no
    # network, batch or service logon (defense in depth if it is enabled again); RDP is limited to Remote Desktop Users below.
    $denySvc = @($admins | ForEach-Object { $_.SID.Value })
    if ($builtinDisabled) {
        $denySvc += $builtin.SID.Value
        # Not "deny log on locally": the local console remains the emergency path (e.g. safe mode).
        foreach ($r in @('SeDenyNetworkLogonRight', 'SeDenyBatchLogonRight')) { Set-VwhUserRight -Right $r -Add @($builtin.SID.Value) }
    }
    if ($denySvc.Count -gt 0) { Set-VwhUserRight -Right 'SeDenyServiceLogonRight' -Add $denySvc }
    if ($svcAccounts.Count -gt 0) { Set-VwhUserRight -Right 'SeServiceLogonRight' -Add @($svcAccounts | ForEach-Object { $_.SID.Value }) }
    # RDP for Remote Desktop Users only (CIS 2.2.6 also allows Administrators; v1.3 removes them deliberately).
    $rduSids = @(Get-VwhGroupMemberSids -GroupSid $Script:SidRemoteDesktopUsers)
    # Only enabled local accounts count (workgroup: local accounts only).
    $enabledRdu = @($rduSids | ForEach-Object {
        $lu = Get-LocalUser -SID $_ -ErrorAction SilentlyContinue
        if ($lu -and $lu.Enabled) { $lu }
    })
    if ($enabledRdu.Count -eq 0) {
        Add-VwhResult @common -Id 'RIGHT-SeRemoteInteractiveLogonRight' -Title 'RDP logon right for Remote Desktop Users only' -Status Skipped -Message 'No enabled local account in Remote Desktop Users - not changed to prevent a lockout.'
    } else {
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if (@($enabledRdu | Where-Object { $_.SID.Value -eq $me }).Count -eq 0) {
            Write-VwhLog -Message ('The executing account is not in Remote Desktop Users and loses RDP access after the restart. RDP works for: {0}' -f (@($enabledRdu | ForEach-Object { $_.Name }) -join ', ')) -Level warn -Component 'Accounts'
        }
        Set-VwhUserRight -Right 'SeRemoteInteractiveLogonRight' -Exact @($Script:SidRemoteDesktopUsers)
        $Script:DevFlags['RdpRestricted'] = $true
    }
}
#endregion

#region ---------------------------------------------------------------- Module: WinRE
function Test-VwhWinReEnabled {
    # Language-independent: InstallState in ReAgent.xml (1 = enabled). Fallback: localized reagentc /info text (English/German).
    param([string]$ReagentInfo = '')
    $xmlPath = Join-Path $Script:Sys32 'Recovery\ReAgent.xml'
    try {
        if (Test-Path -LiteralPath $xmlPath -PathType Leaf) {
            [xml]$x = Get-Content -LiteralPath $xmlPath -Raw -ErrorAction Stop
            $node = $x.SelectSingleNode('//InstallState')
            if ($node -and $node.Attributes -and $node.Attributes['state']) { return ([string]$node.Attributes['state'].Value -eq '1') }
        }
    } catch { Write-VwhLog -Message "ReAgent.xml not readable, using reagentc /info: $($_.Exception.Message)" -Level warn -Component 'WinRE' }
    return ($ReagentInfo -match '(?im)Windows RE.*:\s*(Enabled|Aktiviert)\s*$')
}

function Invoke-VwhWinRE {
    $common = @{ Module = 'WinRE'; Category = 'WINRE' }
    $cPart = Get-Partition | Where-Object { $_.DriveLetter -eq 'C' } | Select-Object -First 1
    if (-not $cPart) { Add-VwhResult @common -Id 'WINRE' -Title 'WinRE / recovery partition' -Status Failed -Message 'Partition C: not found.'; return }
    $disk = [int]$cPart.DiskNumber
    $rec = @(Get-Partition -DiskNumber $disk | Where-Object { $_.Type -eq 'Recovery' })
    $info = ([string](Invoke-VwhNative -FilePath (Join-Path $Script:Sys32 'reagentc.exe') -ArgumentList @('/info')).Output).Trim()
    # WinRE state from ReAgent.xml (language-independent); the recovery partition is checked as well.
    $winreEnabled = Test-VwhWinReEnabled -ReagentInfo $info
    $actual = 'WinRE {0}, {1} recovery partition(s)' -f $(if ($winreEnabled) { 'enabled' } else { 'disabled/unclear' }), $rec.Count
    if ($rec.Count -eq 0 -and -not $winreEnabled) { Add-VwhResult @common -Id 'WINRE' -Title 'WinRE / recovery partition' -Expected 'removed' -Actual $actual -Status Compliant; return }
    if ($Mode -eq 'Audit') { Add-VwhResult @common -Id 'WINRE' -Title 'WinRE / recovery partition' -Expected 'removed' -Actual $actual -Status NonCompliant; return }

    # Consent is asked at the start (irreversible).
    if (-not $Script:WinReConsent) { Add-VwhResult @common -Id 'WINRE' -Title 'WinRE / recovery partition' -Actual $actual -Status Skipped -Message 'Kept (answer at the start).'; return }
    Write-VwhLog -Message $info -Component 'WinRE'
    Add-VwhJournal @{ type = 'WinRE'; id = 'WINRE'; note = 'Irreversible'; reagentcBefore = $info }
    try {
        if ($winreEnabled) {
            & "$Script:Sys32\reagentc.exe" /disable | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "reagentc /disable failed (exit code $LASTEXITCODE); the recovery partition was not touched." }
        }
        if ($rec.Count -gt 1) { Add-VwhResult @common -Id 'WINRE' -Title 'Delete recovery partition' -Status Skipped -Message 'Several recovery partitions found - not deleted for safety reasons.'; return }
        if ($rec.Count -eq 1) {
            $p = $rec[0]
            if ($p.PartitionNumber -eq $cPart.PartitionNumber) { throw 'Safety check: the candidate is partition C:.' }
            $script = "select disk $disk`r`nselect partition $($p.PartitionNumber)`r`ndelete partition override`r`n"
            $sp = New-VwhTempPath -Extension 'txt'
            Set-Content -LiteralPath $sp -Value $script -Encoding ASCII
            $proc = Start-Process -FilePath (Join-Path $Script:Sys32 'diskpart.exe') -ArgumentList "/s `"$sp`"" -Wait -PassThru -WindowStyle Hidden
            Remove-Item -LiteralPath $sp -Force -ErrorAction SilentlyContinue
            if ($proc.ExitCode -ne 0) { throw "diskpart exit code $($proc.ExitCode)" }
            $max = (Get-PartitionSupportedSize -DiskNumber $disk -PartitionNumber $cPart.PartitionNumber -ErrorAction Stop).SizeMax
            if ($max -gt $cPart.Size) { Resize-Partition -DiskNumber $disk -PartitionNumber $cPart.PartitionNumber -Size $max -ErrorAction Stop }
        }
        Add-VwhResult @common -Id 'WINRE' -Title 'WinRE disabled, recovery partition removed, C: extended' -Status Changed
    } catch { Add-VwhResult @common -Id 'WINRE' -Title 'WinRE / recovery partition' -Status Failed -Message $_.Exception.Message }
}
#endregion

#region ---------------------------------------------------------------- Backup and report
function Backup-VwhState {
    $bk = Join-Path $Script:Ctx.RunDir 'backup'
    try { & "$Script:Sys32\secedit.exe" /export /cfg (Join-Path $bk 'secpol-before.inf') /quiet | Out-Null } catch { }
    try { Get-MpPreference -ErrorAction Stop | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $bk 'defender-before.json') -Encoding UTF8 } catch { }
    try { & "$Script:Sys32\netsh.exe" advfirewall export (Join-Path $bk 'firewall-before.wfw') | Out-Null } catch { }
    Write-VwhLog -Message "Initial state backed up: $bk" -Component 'Backup'
}

function Update-VwhDeviationFlags {
    # Deviations follow the state of the system, not only the changes of this run (audit runs and later runs).
    try {
        $svcDesc = @($Script:DescService, $Script:DescServiceLegacy)
        $own = @(Get-LocalUser -ErrorAction Stop | Where-Object { (@($Script:DescAdmin, $Script:DescAdminLegacy) + $svcDesc) -contains [string]$_.Description })
        if (@($own | Where-Object { $svcDesc -contains [string]$_.Description }).Count -gt 0) { $Script:DevFlags['ServiceAccount'] = $true }
        if (@($own | Where-Object { $_.Enabled -and $null -eq $_.PasswordExpires }).Count -gt 0) { $Script:DevFlags['PasswordNeverExpires'] = $true }
    } catch { Write-VwhLog -Message "Accounts for the deviation list not readable: $($_.Exception.Message)" -Level warn -Component 'Report' }
    try {
        $pol = Export-VwhSecPolicy
        if ($pol.ContainsKey('Privilege Rights') -and $pol['Privilege Rights'].ContainsKey('SeRemoteInteractiveLogonRight')) {
            $rdp = @(ConvertTo-VwhSidList -Raw ([string]$pol['Privilege Rights']['SeRemoteInteractiveLogonRight']))
            if ($rdp.Count -eq 1 -and $rdp[0] -eq $Script:SidRemoteDesktopUsers) { $Script:DevFlags['RdpRestricted'] = $true }
        }
    } catch { Write-VwhLog -Message "User rights for the deviation list not readable: $($_.Exception.Message)" -Level warn -Component 'Report' }
}

function Get-VwhActiveDeviations {
    $d = $null
    try { $d = Import-VwhCatalog -Name 'deviations.json' }
    catch { Write-VwhLog -Message "Deviations not listed: $($_.Exception.Message)" -Level warn -Component 'Report'; return @() }
    $list = @()
    foreach ($x in @($d.deviations)) {
        $c = [string]$x.condition
        $active = $false
        switch -Regex ($c) {
            '^always$'      { $active = $true }
            '^role:(.+)$'   { $active = ($SystemType -eq $Matches[1]) }
            '^baseline:(.+)$' { $active = ($Baseline -eq $Matches[1]) }
            '^module:Accounts:(.+)$' { $active = [bool]$Script:DevFlags[$Matches[1]] }
            '^flag:(.+)$'   { $active = [bool]$Script:DevFlags[$Matches[1]] }
            default         { $active = $false }
        }
        if ($active) { $list += $x }
    }
    return $list
}

function Export-VwhReport {
    $res = @($Script:Ctx.Results.ToArray())
    # Source note of the OS catalog (e.g. CIS Member Server Benchmark, script v1.3) for settings without a CIS/STIG number.
    try {
        $srcMap = @{}
        foreach ($i in @((Import-VwhCatalog -Name 'os-hardening.json').settings)) {
            $o = [string](Get-VwhProp $i.sources 'other' '')
            if ($o) { $srcMap[[string]$i.id] = $o }
        }
        foreach ($r in $res) { if (-not $r.Source -and $srcMap.ContainsKey([string]$r.Id)) { $r.Source = $srcMap[[string]$r.Id] } }
    } catch { Write-VwhLog -Message "Source notes not added: $($_.Exception.Message)" -Level warn -Component 'Report' }
    $csv = Join-Path $Script:Ctx.RunDir 'report.csv'
    # Mark cells starting with =, +, -, @ as text (formula injection when opened in Excel)
    $res | ForEach-Object {
        $o = $_ | Select-Object *
        foreach ($pr in $o.PSObject.Properties) { if ($pr.Value -is [string] -and $pr.Value -match '^[=+\-@\t\r]') { $pr.Value = "'" + $pr.Value } }
        $o
    } | Export-Csv -LiteralPath $csv -NoTypeInformation -Delimiter ';' -Encoding UTF8
    $groups = $res | Group-Object Status | Sort-Object Name
    $summary = ($groups | ForEach-Object { '{0}: {1}' -f $_.Name, $_.Count }) -join ' | '
    Update-VwhDeviationFlags
    $dev = @(Get-VwhActiveDeviations)
    $sys = $Script:Ctx.System
    $enc = { param($s) $e = [System.Net.WebUtility]::HtmlEncode([string]$s); if ($null -eq $e) { '' } else { [string]$e } }
    $rows = New-Object System.Text.StringBuilder
    foreach ($r in $res) {
        # Formatted with -f and appended as one string: StringBuilder.AppendFormat with many arguments fails in the
        # PowerShell method binder ("Argument types do not match").
        $cells = [object[]]@((& $enc $r.Status), (& $enc $r.Module), (& $enc $r.Id), (& $enc $r.Title), (& $enc $r.Level), (& $enc $r.CIS),
            (& $enc $r.STIG), (& $enc $r.Expected), (& $enc $r.Actual), (& $enc $r.Message), (& $enc $r.Source))
        $line = '<tr class="{0}"><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td>{8}</td><td>{0}</td><td>{9}</td><td>{10}</td></tr>' -f $cells
        [void]$rows.Append([string]$line)
    }
    $devRows = ($dev | ForEach-Object { '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>' -f (& $enc $_.id), (& $enc $_.title), (& $enc $_.deviatesFrom), (& $enc $_.justification) }) -join ''
    $domainText = 'Workgroup'
    if ($sys.PartOfDomain) { $domainText = & $enc $sys.Domain }
    $modeText = 'apply'
    if ($Mode -eq 'Audit') { $modeText = 'audit only (-AuditOnly)' }
    $rowsText = $rows.ToString()
    $html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Veeam Win Hardening v$Script:ToolVersion - $(& $enc $sys.ComputerName)</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}table{border-collapse:collapse;width:100%;font-size:12px}
th,td{border:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f3f3f3}
tr.Compliant td:nth-child(9){color:#1a7f37}tr.Changed td:nth-child(9){color:#0b5cad}tr.NonCompliant td:nth-child(9){color:#b35900}
tr.Failed td:nth-child(9){color:#c00;font-weight:bold}.meta td{border:none;padding:2px 12px 2px 0}</style></head><body>
<h1>Veeam Win Hardening v$Script:ToolVersion</h1>
<table class="meta"><tr><td>System</td><td>$(& $enc $sys.ComputerName) - $(& $enc $sys.OS) (Build $($sys.Build))</td></tr>
<tr><td>Domain</td><td>$domainText</td></tr>
<tr><td>System type / components</td><td>$(& $enc $SystemType) / $(& $enc (@($Components) -join ', '))</td></tr>
<tr><td>Profile / mode</td><td>DISA STIG + CIS Level 2 + Veeam SCA (all modules) / $modeText</td></tr>
<tr><td>Run</td><td>$(& $enc $Script:Ctx.RunId)</td></tr><tr><td>Result</td><td>$(& $enc $summary)</td></tr></table>
<h2>Deviations of the hardening profile</h2><table><tr><th>ID</th><th>Deviation</th><th>Deviates from</th><th>Justification</th></tr>$devRows</table>
<h2>Settings</h2><table><tr><th>Module</th><th>ID</th><th>Title</th><th>Level</th><th>CIS</th><th>STIG</th><th>Expected</th><th>Actual</th><th>Status</th><th>Note</th><th>Source note</th></tr>$rowsText</table>
</body></html>
"@
    [System.IO.File]::WriteAllText((Join-Path $Script:Ctx.RunDir 'report.html'), $html, $Script:Utf8NoBom)
    $meta = [ordered]@{ tool = $Script:ToolVersion; run = $Script:Ctx.RunId; system = $sys; systemType = $SystemType; components = @($Components)
        modules = @($Modules); baseline = $Baseline; mode = $Mode; summary = $summary; deviations = @($dev | ForEach-Object { $_.id }) }
    [System.IO.File]::WriteAllText((Join-Path $Script:Ctx.RunDir 'summary.json'), ((New-Object PSObject -Property $meta) | ConvertTo-Json -Depth 4), $Script:Utf8NoBom)
    Write-VwhLog -Message "Result: $summary" -Level success -Component 'Report'
    Write-VwhLog -Message "Report: $(Join-Path $Script:Ctx.RunDir 'report.html')" -Component 'Report'
}
#endregion

#region ---------------------------------------------------------------- Menu (all questions at the start)
function Test-VwhRoleSelection {
    # Returns an error text or '' if the selection is valid. PAW can only be combined with Console.
    param([string[]]$Selection)
    $sel = @($Selection | Where-Object { $_ })
    if ($sel.Count -eq 0) { return 'Select at least one role.' }
    if ($sel -contains 'PAW') {
        $other = @($sel | Where-Object { $_ -ne 'PAW' -and $_ -ne 'Console' })
        if ($other.Count -gt 0) { return 'PAW can only be combined with the Veeam Backup & Replication Console.' }
    }
    return ''
}

function Read-VwhRoles {
    # Numbered list like the v1.1 AV script; several roles separated by commas. Enter = detected roles.
    param([string[]]$Options, [hashtable]$Labels, [string[]]$Detected)
    $defNums = @()
    for ($i = 0; $i -lt $Options.Count; $i++) { if (@($Detected) -contains $Options[$i]) { $defNums += ($i + 1) } }
    while ($true) {
        Write-Host ''
        Write-Host 'Step 1 - Roles of this server' -ForegroundColor Cyan
        for ($i = 0; $i -lt $Options.Count; $i++) {
            $mark = ''; if (@($Detected) -contains $Options[$i]) { $mark = '  (detected)' }
            Write-Host ('  {0,2} - {1}{2}' -f ($i + 1), $Labels[$Options[$i]], $mark)
        }
        $hint = 'e.g. 1 or 2,8'; if ($defNums.Count -gt 0) { $hint = 'Enter = detected: ' + ($defNums -join ',') }
        $a = Read-Host "Select the roles, separated by commas ($hint)"
        $sel = @()
        if ([string]::IsNullOrWhiteSpace($a)) {
            $sel = @($Detected)
        } else {
            $bad = @()
            foreach ($t in @($a -split '[,; ]+' | Where-Object { $_ })) {
                $n = 0
                if ([int]::TryParse($t, [ref]$n) -and $n -ge 1 -and $n -le $Options.Count) { if ($sel -notcontains $Options[$n - 1]) { $sel += $Options[$n - 1] } }
                else { $bad += $t }
            }
            if ($bad.Count -gt 0) { Write-Host ('Invalid input: {0}. Use the numbers 1-{1}.' -f ($bad -join ', '), $Options.Count) -ForegroundColor Yellow; continue }
        }
        $err = Test-VwhRoleSelection -Selection $sel
        if ($err) { Write-Host $err -ForegroundColor Yellow; continue }
        return $sel
    }
}

function Read-VwhList {
    # Reads a comma separated list; Enter = empty list. $Validate returns '' or an error text for one entry.
    param([string]$Prompt, [scriptblock]$Validate)
    while ($true) {
        $a = Read-Host $Prompt
        $items = @($a -split '[,; ]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $errors = @($items | ForEach-Object { $e = & $Validate $_; if ($e) { "$_ ($e)" } })
        if ($errors.Count -eq 0) { return $items }
        Write-Host ('Not accepted: {0}. Please try again.' -f ($errors -join ', ')) -ForegroundColor Yellow
    }
}

function Test-VwhRemoteAddressValid {
    # IPv4/IPv6 address, subnet (prefix or mask), range or the firewall keywords LocalSubnet, DNS, DHCP, WINS, DefaultGateway.
    param([string]$Address)
    if (@('LocalSubnet', 'DNS', 'DHCP', 'WINS', 'DefaultGateway') -contains $Address) { return $true }
    # IPv4 only in full dotted notation (TryParse would also accept "10" or "10.1"), IPv6 with ':'.
    $isIp = {
        param([string]$t)
        $ip = $null
        if (-not [System.Net.IPAddress]::TryParse($t, [ref]$ip)) { return $false }
        if ($ip.AddressFamily -eq 'InterNetworkV6') { return ($t -match ':') }
        return ($t -match '^\d{1,3}(\.\d{1,3}){3}$')
    }
    if ($Address -match '^([^/]+)/(\d{1,3})$') {
        $net = $Matches[1]; $len = [int]$Matches[2]
        if (-not (& $isIp $net)) { return $false }
        if ($net -match ':') { return ($len -le 128) }
        return ($len -le 32)
    }
    if ($Address -match '^([^/]+)/([^/]+)$') { $a1 = $Matches[1]; $a2 = $Matches[2]; return ((& $isIp $a1) -and (& $isIp $a2)) }
    if ($Address -match '^([^-]+)-([^-]+)$') { $a1 = $Matches[1]; $a2 = $Matches[2]; return ((& $isIp $a1) -and (& $isIp $a2)) }
    return (& $isIp $Address)
}

function Read-VwhNewName {
    # New name for a built-in account (CIS 2.3.1.3 / 2.3.1.4). Enter = keep.
    param($Account, [string[]]$Taken)
    while ($true) {
        $n = ([string](Read-Host "New name for the built-in account '$($Account.Name)' (Enter = keep)")).Trim()
        if (-not $n -or $n -ieq [string]$Account.Name) { return '' }
        $err = Test-VwhAccountName -Name $n -Taken $Taken
        if (-not $err) { return $n }
        Write-Host "Name not accepted: $err." -ForegroundColor Yellow
    }
}

function Test-VwhDefenderOptionUsed {
    # $true if one of the roles uses a Defender option of the catalog: optional paths ("flr") or the extension sets
    # with the condition "localRepository".
    param($DefenderCatalog, [string[]]$Roles, [string]$Option)
    foreach ($r in @($Roles)) {
        $def = Get-VwhProp $DefenderCatalog.components $r
        if ($null -eq $def) { continue }
        if ($Option -eq 'localRepository') {
            if ([string](Get-VwhProp $def 'extensionSetsCondition' '') -eq 'localRepository') { return $true }
            continue
        }
        foreach ($sn in @(Get-VwhProp $def 'sets' @())) {
            $set = Get-VwhProp $DefenderCatalog.sets ([string]$sn)
            foreach ($op in @(Get-VwhProp $set 'optionalPaths' @())) { if ([string](Get-VwhProp $op 'option' '') -eq $Option) { return $true } }
        }
    }
    return $false
}

function Test-VwhRepositoryExtensionsAlways {
    # $true if one of the roles gets the repository extensions without a condition (e.g. the Repository role).
    param($DefenderCatalog, [string[]]$Roles)
    foreach ($r in @($Roles)) {
        $def = Get-VwhProp $DefenderCatalog.components $r
        if ($null -eq $def) { continue }
        if (@(Get-VwhProp $def 'extensionSets' @()).Count -gt 0 -and -not [string](Get-VwhProp $def 'extensionSetsCondition' '')) { return $true }
    }
    return $false
}

function Show-VwhMenu {
    param($DefenderCatalog, $OsCatalog)
    $sys = $Script:Ctx.System
    $detected = @(Find-VeeamComponents -DefenderCatalog $DefenderCatalog)
    Clear-Host
    Write-Host '======================================================================' -ForegroundColor White
    Write-Host ('  Welcome to Veeam Win Hardening v{0}' -f $Script:ToolVersion) -ForegroundColor White
    Write-Host '======================================================================' -ForegroundColor White
    Write-Host ('System : {0} (build {1}), {2}' -f $sys.OS, $sys.Build, $(if ($sys.PartOfDomain) { "domain $($sys.Domain)" } else { 'workgroup' }))
    Write-Host ('Status : Secure Boot {0} | TPM {1} | VBS {2} | Defender {3} | restart pending {4}' -f $sys.SecureBoot, $sys.Tpm, $sys.VbsRunning, $sys.DefenderMode, $sys.PendingReboot)
    Write-Host 'Profile: DISA STIG + CIS Level 2 (strictest automatable level), not customizable.'
    if ($Mode -eq 'Audit') { Write-Host 'Mode   : AUDIT ONLY - nothing is changed.' -ForegroundColor Green }
    else { Write-Host 'Mode   : APPLY - all questions come first, then the script runs without further prompts.' -ForegroundColor Yellow }

    # Step 1: roles
    $labels = @{ 'PAW' = 'Privileged Access Workstation / jump host (combine with the Console only)' }
    $options = @('PAW')
    foreach ($c in $DefenderCatalog.components.PSObject.Properties) { $options += $c.Name; $labels[$c.Name] = [string]$c.Value.title }
    $sel = @(Read-VwhRoles -Options $options -Labels $labels -Detected $detected)
    $Script:Components = [string[]]$sel
    $isPaw = ($sel -contains 'PAW')

    # Set in the apply part only; initialized for the summary.
    $adm = $null; $rec = @(); $reOn = $false; $acc = $null
    $askFlr = $false; $askRepo = $false
    if ($Mode -eq 'Apply') {
        # Step 2: settings
        Write-Host ''
        Write-Host 'Step 2 - Settings' -ForegroundColor Cyan
        $Script:NtpServers = [string[]]@(Read-VwhList -Prompt 'NTP servers, separated by commas (Enter = leave unchanged)' -Validate {
            param($v) if ($v -notmatch '^[A-Za-z0-9]([A-Za-z0-9.:-]{0,252})$') { 'not a host name or IP address' } })
        if (-not $isPaw) {
            Write-Host 'The Veeam firewall rules allow any remote address. Optionally, own rules restricted to your management networks are created.' -ForegroundColor DarkGray
            $Script:FirewallRemoteAddress = [string[]]@(Read-VwhList -Prompt 'Allowed remote addresses, e.g. 10.0.10.0/24 (Enter = no own rules)' -Validate {
                param($v)
                if (-not (Test-VwhRemoteAddressValid -Address $v)) { 'not an IP address, subnet or range' }
                elseif (Test-VwhRemoteAddressTooWide -Address $v) { 'too broad' }
            })
            # VRO deploys its agent to the backup server over SMB and RPC; these own rules are only created when needed.
            if (@($sel) -contains 'BackupServer' -and @($Script:FirewallRemoteAddress).Count -gt 0) {
                $vroDefault = (@(Get-VwhOwnVroRules -Enabled).Count -gt 0)
                Write-Host 'Veeam Recovery Orchestrator deploys its agent to this server over SMB and RPC (TCP 135, 445, 49152-65535).' -ForegroundColor DarkGray
                $Script:VroConnected = Read-VwhYesNo -Prompt 'Is this server connected to Veeam Recovery Orchestrator?' -Default $vroDefault
            }
        }
        # Defender options (only if Defender is the active antivirus; default no).
        if ([string]$sys.DefenderMode -eq 'Normal') {
            $askFlr = Test-VwhDefenderOptionUsed -DefenderCatalog $DefenderCatalog -Roles $sel -Option 'flr'
            if ($askFlr) {
                Write-Host 'KB1999 lists C:\VeeamFLR\ as optional. If it is excluded, Microsoft Defender also skips it in on-demand scans:' -ForegroundColor DarkGray
                Write-Host 'Veeam malware scanning (Scan Backup, SureBackup) with Defender would not scan the mounted backups.' -ForegroundColor DarkGray
                $Script:DefenderExcludeFlr = Read-VwhYesNo -Prompt 'Exclude C:\VeeamFLR\ from Microsoft Defender?' -Default $false
            }
            $askRepo = (Test-VwhDefenderOptionUsed -DefenderCatalog $DefenderCatalog -Roles $sel -Option 'localRepository') -and -not (Test-VwhRepositoryExtensionsAlways -DefenderCatalog $DefenderCatalog -Roles $sel)
            if ($askRepo) {
                Write-Host 'Repository file extensions (.vbk, .vib, .vmdk, ...) are excluded on the whole system. They are only needed if backup files are stored on this server.' -ForegroundColor DarkGray
                $Script:DefenderLocalRepository = Read-VwhYesNo -Prompt 'Does this server hold a local Windows backup repository?' -Default $false
            }
        }
        $taken = @()
        $adm = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1
        $gst = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
        # Existing installations: services that still run as the built-in Administrator stop working when it is
        # disabled, renamed or gets a new password.
        if ($adm -and $adm.Enabled) {
            $svcAsAdm = @(Get-VwhServicesRunAs -Name $adm.Name)
            if ($svcAsAdm.Count -gt 0) {
                Write-Host ("WARNING: these services run as the built-in Administrator '{0}': {1}" -f $adm.Name, ($svcAsAdm -join ', ')) -ForegroundColor Yellow
                Write-Host 'They fail once the account is disabled or renamed. Change their logon account first (LocalSystem or a service account).' -ForegroundColor Yellow
                $Script:DisableBuiltinAdmin = Read-VwhYesNo -Prompt 'Disable and rename the built-in Administrator anyway?' -Default $false
            }
        }
        # Only asked while the accounts still have their default names (CIS 2.3.1.3 / 2.3.1.4).
        if ($adm -and $Script:DisableBuiltinAdmin -and (Test-VwhDefaultAccountName -Name $adm.Name)) { $Script:RenameAdministratorTo = Read-VwhNewName -Account $adm -Taken $taken; if ($Script:RenameAdministratorTo) { $taken += $Script:RenameAdministratorTo } }
        if ($gst -and (Test-VwhDefaultAccountName -Name $gst.Name)) { $Script:RenameGuestTo = Read-VwhNewName -Account $gst -Taken $taken; if ($Script:RenameGuestTo) { $taken += $Script:RenameGuestTo } }
        # Same check as the WinRE module: recovery partition on the disk of C:
        $rec = @()
        $cPart = Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -eq 'C' } | Select-Object -First 1
        if ($cPart) { $rec = @(Get-Partition -DiskNumber $cPart.DiskNumber -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'Recovery' }) }
        $reInfo = ''
        try { $reInfo = [string](Invoke-VwhNative -FilePath (Join-Path $Script:Sys32 'reagentc.exe') -ArgumentList @('/info')).Output } catch { }
        $reOn = Test-VwhWinReEnabled -ReagentInfo $reInfo
        if ($rec.Count -gt 0 -or $reOn) {
            Write-Host 'WinRE: disabling it and deleting the recovery partition is recommended by the hardening, but NOT reversible.' -ForegroundColor DarkGray
            $Script:WinReConsent = Read-VwhYesNo -Prompt 'Disable WinRE and delete the recovery partition?' -Default $false
        }

        # Step 3: accounts
        Write-Host ''
        Write-Host 'Step 3 - Accounts' -ForegroundColor Cyan
        $mpl = @($OsCatalog.settings | Where-Object { [string](Get-VwhProp $_ 'key' '') -eq 'MinimumPasswordLength' } | ForEach-Object { [int]$_.value })
        if ($mpl.Count -gt 0) { $Script:MinPasswordLength = [int]($mpl | Measure-Object -Maximum).Maximum }
        $other = @(Get-VwhOtherEnabledAdmins)
        $needAdmin = ($other.Count -eq 0 -and $adm -and $adm.Enabled)
        if ($needAdmin) {
            Write-Host 'The built-in Administrator is disabled at the end and no other administrator exists. A new local administrator is required.' -ForegroundColor Yellow
        } else {
            Write-Host ('Other enabled administrators: {0}' -f $(if ($other.Count) { (@($other | ForEach-Object { $_.Name }) -join ', ') } else { 'none' }))
        }
        $create = $needAdmin
        if (-not $create) { $create = Read-VwhYesNo -Prompt 'Create a new local administrator?' -Default $false }
        while ($create) {
            $acc = Read-VwhNewAccount -Purpose 'local administrator' -Taken $taken -Optional:(-not $needAdmin)
            if ($acc) { $Script:NewAccounts.Add($acc); $taken += $acc.Name; $needAdmin = $false }
            if ($needAdmin) { continue }
            $create = Read-VwhYesNo -Prompt 'Create another local administrator?' -Default $false
        }
        if (-not $isPaw) {
            Write-Host 'Service accounts run services instead of LocalSystem, e.g. Veeam services, MSSQL or other installed software (DEV-002).' -ForegroundColor DarkGray
            if (Read-VwhYesNo -Prompt 'Create local service accounts?' -Default $false) {
                do {
                    $acc = Read-VwhNewAccount -Purpose 'service account' -Taken $taken -Optional
                    if ($acc) { $Script:NewAccounts.Add($acc); $taken += $acc.Name }
                } while ($acc -and (Read-VwhYesNo -Prompt 'Create another service account?' -Default $false))
            }
        }
        if ($Script:NewAccounts.Count -gt 0) {
            # STIG WN25-00-000210: passwords expire. For service accounts, expiry without maintenance causes an outage.
            $Script:PasswordNeverExpires = Read-VwhYesNo -Prompt 'Set "password never expires" for the new accounts (DEV-007)?' -Default $false
        }
        if ($adm -and $adm.Enabled) {
            if ($Script:DisableBuiltinAdmin) {
                Write-Host ("The built-in Administrator '{0}' gets a new password and is then disabled." -f $adm.Name)
                $names = @([string]$adm.Name); if ($Script:RenameAdministratorTo) { $names += $Script:RenameAdministratorTo }
                $Script:BuiltinAdminPassword = Read-VwhPassword -Label "the built-in Administrator '$($adm.Name)'" -AccountNames $names
            }
        }
    }

    # Summary
    Write-Host ''
    Write-Host '=== Summary ===' -ForegroundColor Cyan
    Write-Host ('Roles             : {0}' -f (@($sel | ForEach-Object { $labels[$_] }) -join '; '))
    Write-Host ('Mode              : {0}' -f $(if ($Mode -eq 'Audit') { 'audit only' } else { 'apply' }))
    if ($Mode -eq 'Apply') {
        Write-Host ('NTP servers       : {0}' -f $(if (@($Script:NtpServers).Count) { $Script:NtpServers -join ', ' } else { 'unchanged' }))
        if (-not $isPaw) { Write-Host ('Firewall          : {0}' -f $(if (@($Script:FirewallRemoteAddress).Count) { 'own rules for ' + ($Script:FirewallRemoteAddress -join ', ') } else { 'Veeam rules only' })) }
        if (@($sel) -contains 'BackupServer' -and @($Script:FirewallRemoteAddress).Count -gt 0) { Write-Host ('VRO agent ports   : {0}' -f $(if ($Script:VroConnected) { 'own rules for TCP 135, 445, 49152-65535' } else { 'no' })) }
        if ($askFlr) { Write-Host ('Defender FLR      : {0}' -f $(if ($Script:DefenderExcludeFlr) { 'exclude C:\VeeamFLR\' } else { 'do not exclude C:\VeeamFLR\' })) }
        if ($askRepo) { Write-Host ('Defender repo ext.: {0}' -f $(if ($Script:DefenderLocalRepository) { 'exclude the repository file extensions' } else { 'no (no local repository)' })) }
        Write-Host ('Rename accounts   : Administrator -> {0}, Guest -> {1}' -f $(if ($Script:RenameAdministratorTo) { $Script:RenameAdministratorTo } else { 'keep' }), $(if ($Script:RenameGuestTo) { $Script:RenameGuestTo } else { 'keep' }))
        Write-Host ('WinRE             : {0}' -f $(if ($rec.Count -eq 0 -and -not $reOn) { 'already removed' } elseif ($Script:WinReConsent) { 'disable and delete the recovery partition' } else { 'keep' }))
        Write-Host ('New accounts      : {0}' -f $(if ($Script:NewAccounts.Count) { (@($Script:NewAccounts | ForEach-Object { '{0} ({1}{2})' -f $_.Name, $_.Purpose, $(if ($_.IsAdmin) { ', Administrators' } else { '' }) }) -join ', ') } else { 'none' }))
        Write-Host ('Built-in Admin    : {0}' -f $(if (-not ($adm -and $adm.Enabled)) { 'already disabled' } elseif ($Script:DisableBuiltinAdmin) { 'new password, disabled' } else { 'kept enabled (services use it)' }))
        Write-Host ''
        if (-not (Read-VwhYesNo -Prompt 'Start the hardening now?' -Default $true)) { Write-Host 'Cancelled. Nothing was changed.'; exit 0 }
    }
}
#endregion

#region ---------------------------------------------------------------- Self-test
function Invoke-VwhSelfTest {
    # Pre-flight check without changes to the system: runtime, modules, programs, catalog, locations.
    $check = {
        param([string]$Name, [bool]$Ok, [string]$Detail = '', [switch]$WarnOnly)
        if ($Ok) { Write-Host ('  [ OK ] {0} {1}' -f $Name, $Detail) -ForegroundColor Green }
        elseif ($WarnOnly) { Write-Host ('  [WARN] {0} {1}' -f $Name, $Detail) -ForegroundColor Yellow; $script:stWarn++ }
        else { Write-Host ('  [FAIL] {0} {1}' -f $Name, $Detail) -ForegroundColor Red; $script:stFail++ }
    }
    $script:stFail = 0; $script:stWarn = 0
    Write-Host ('Veeam Win Hardening v{0} - self-test (no changes)' -f $Script:ToolVersion) -ForegroundColor Cyan

    Write-Host 'Runtime' -ForegroundColor Cyan
    & $check 'Windows PowerShell 5.1 (Desktop)' ($PSVersionTable.PSEdition -eq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5) $PSVersionTable.PSVersion.ToString()
    & $check '64-bit process' ([Environment]::Is64BitProcess) '(LocalAccounts exists in 64-bit only)'
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    & $check 'Running as administrator' $isAdmin
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    & $check 'Windows Server 2025 (Build 26100+)' ([int]$os.BuildNumber -ge 26100 -and [int]$os.ProductType -ne 1) ('{0} build {1}' -f $os.Caption, $os.BuildNumber)
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    & $check 'Workgroup' (-not $cs.PartOfDomain) $(if ($cs.PartOfDomain) { "domain $($cs.Domain): GPOs may override values" } else { '' }) -WarnOnly
    $tokens = $null; $perr = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$perr)
    & $check 'Parser (script)' (@($perr).Count -eq 0) $(if (@($perr).Count) { (@($perr | ForEach-Object { 'line {0}: {1}' -f $_.Extent.StartLineNumber, $_.Message }) -join '; ') } else { '' })

    Write-Host 'Cmdlets and programs' -ForegroundColor Cyan
    $cmds = @('Get-LocalUser', 'New-LocalUser', 'Set-LocalUser', 'Rename-LocalUser', 'Disable-LocalUser', 'Get-LocalGroup',
        'Get-LocalGroupMember', 'Add-LocalGroupMember', 'Remove-LocalGroupMember', 'Get-NetFirewallRule', 'New-NetFirewallRule',
        'Set-NetFirewallRule', 'Disable-NetFirewallRule', 'Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter',
        'Get-NetFirewallApplicationFilter', 'Get-NetFirewallServiceFilter',
        'Get-MpPreference', 'Set-MpPreference', 'Add-MpPreference', 'Get-MpComputerStatus', 'Get-WindowsFeature',
        'Uninstall-WindowsFeature', 'Get-WindowsCapability', 'Remove-WindowsCapability', 'Get-SmbServerConfiguration',
        'Set-SmbServerConfiguration', 'Get-Tpm', 'Confirm-SecureBootUEFI', 'Get-Partition', 'Get-PartitionSupportedSize',
        'Resize-Partition', 'Get-CimInstance')
    $missing = @($cmds | Where-Object { -not (Get-Command -Name $_ -ErrorAction SilentlyContinue) })
    & $check ('{0} cmdlets available' -f $cmds.Count) ($missing.Count -eq 0) $(if ($missing.Count) { 'missing: ' + ($missing -join ', ') } else { '' })
    $exes = @('secedit', 'auditpol', 'reg', 'net', 'netsh', 'w32tm', 'powercfg', 'reagentc', 'mountvol', 'diskpart', 'shutdown')
    $missingExe = @($exes | Where-Object { -not (Test-Path -LiteralPath (Join-Path $Script:Sys32 "$_.exe")) })
    & $check ('{0} system programs in System32' -f $exes.Count) ($missingExe.Count -eq 0) $(if ($missingExe.Count) { 'missing: ' + ($missingExe -join ', ') } else { '' })
    $dm = 'unknown'; try { $dm = [string](Get-MpComputerStatus -ErrorAction Stop).AMRunningMode } catch { }
    & $check 'Microsoft Defender active' ($dm -eq 'Normal') $dm -WarnOnly
    $merge = (Get-VwhRegState -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name 'DisableLocalAdminMerge').Value
    & $check 'Local Defender exclusions effective' ($merge -ne 1) $(if ($merge -eq 1) { 'DisableLocalAdminMerge = 1' } else { '' }) -WarnOnly
    $hideAdm = (Get-VwhRegState -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name 'HideExclusionsFromLocalAdmins').Value
    & $check 'Defender exclusion list readable' ($hideAdm -ne 1) $(if ($hideAdm -eq 1) { 'HideExclusionsFromLocalAdmins = 1: checked with MpCmdRun instead' } else { '' }) -WarnOnly
    $mpc = Get-VwhMpCmdRunPath
    & $check 'MpCmdRun.exe (exclusion checks)' ([bool]$mpc) $mpc -WarnOnly

    Write-Host 'Catalog' -ForegroundColor Cyan
    $manifest = $null
    try { $manifest = Test-VwhCatalogIntegrity; & $check 'Manifest and hashes' $true ("version $($manifest.catalogVersion)") }
    catch { & $check 'Manifest and hashes' $false $_.Exception.Message }
    if ($manifest) {
        try {
            $osCat = Import-VwhCatalog -Name 'os-hardening.json'
            $known = @('Registry', 'SecEdit', 'AuditPol', 'Service', 'Custom', 'UserRight', 'UserRegistry', 'Feature')
            $badType = @($osCat.settings | Where-Object { $known -notcontains [string]$_.type } | ForEach-Object { $_.id })
            $dup = @($osCat.settings | Group-Object id | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
            & $check ('{0} OS settings, known types, unique IDs' -f @($osCat.settings).Count) ($badType.Count -eq 0 -and $dup.Count -eq 0) (@($badType) + @($dup) -join ', ')
            $fw = Import-VwhCatalog -Name 'firewall.json'
            $def = Import-VwhCatalog -Name 'defender-exclusions.json'
            # The role menu is built from the Defender catalog; every role needs an entry in the firewall catalog and vice versa.
            $defNames = @($def.components.PSObject.Properties | ForEach-Object { $_.Name })
            $fwNames = @($fw.components.PSObject.Properties | ForEach-Object { $_.Name })
            $noFw = @($defNames | Where-Object { $fwNames -notcontains $_ })
            $noDef = @($fwNames | Where-Object { $defNames -notcontains $_ })
            & $check 'Components in Defender and Firewall catalogs' ($noDef.Count -eq 0 -and $noFw.Count -eq 0) (@($noDef) + @($noFw) -join ', ')
            # Defender catalog: options and conditions known to the script, no wildcards in optional paths.
            $badOpt = @()
            foreach ($sp in $def.sets.PSObject.Properties) {
                foreach ($op in @(Get-VwhProp $sp.Value 'optionalPaths' @())) {
                    $opPath = [string](Get-VwhProp $op 'path' '')
                    if ([string](Get-VwhProp $op 'option' '') -ne 'flr' -or -not $opPath -or $opPath.Contains('*') -or $opPath.Contains('?')) { $badOpt += $sp.Name }
                }
            }
            foreach ($cp in $def.components.PSObject.Properties) {
                $cond = [string](Get-VwhProp $cp.Value 'extensionSetsCondition' '')
                if ($cond -and $cond -ne 'localRepository') { $badOpt += $cp.Name }
            }
            & $check 'Defender catalog options' ($badOpt.Count -eq 0) (@($badOpt) -join ', ')
        } catch { & $check 'Catalog readable' $false $_.Exception.Message }
    }

    Write-Host 'Locations' -ForegroundColor Cyan
    $paths = @($PSCommandPath, $PSScriptRoot, $CatalogPath) + @(Get-ChildItem -LiteralPath $CatalogPath -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $untrusted = @($paths | Where-Object { $_ -and -not (Test-VwhDirectoryTrusted -Path $_) })
    & $check 'Script and catalog changeable by administrators only' ($untrusted.Count -eq 0) $(if ($untrusted.Count) { ($untrusted -join '; ') + ' (DEV-010, information only)' } else { '' }) -WarnOnly
    if (Test-Path -LiteralPath $OutputRoot) { & $check "Output folder $OutputRoot protected" (Test-VwhDirectoryTrusted -Path $OutputRoot) '(the run folder is always protected)' -WarnOnly }
    else { & $check "Output folder $OutputRoot" $true '(created and protected on the first run)' }
    $chain = Test-VwhPathChainSafe -Path $OutputRoot
    & $check 'Output folder and parent folders not replaceable by other users' (-not $chain) $chain

    Write-Host ''
    Write-Host ('Self-test: {0} error(s), {1} warning(s).' -f $script:stFail, $script:stWarn) -ForegroundColor $(if ($script:stFail) { 'Red' } elseif ($script:stWarn) { 'Yellow' } else { 'Green' })
    return [int]$script:stFail
}
#endregion

#region ---------------------------------------------------------------- Main
try {
    if ($SelfTest) {
        $Script:Ctx.System = Get-VwhSystemInfo
        $f = Invoke-VwhSelfTest
        if ($f -gt 0) { exit 1 }
        exit 0
    }

    $Script:Ctx.System = Get-VwhSystemInfo
    if ($Script:Ctx.System.Build -lt 26100) { Write-Host 'WARNING: The script is designed for Windows Server 2025 (build 26100+).' -ForegroundColor Yellow }

    $null = Test-VwhCatalogIntegrity
    $defCat = Import-VwhCatalog -Name 'defender-exclusions.json'
    $osCatMenu = Import-VwhCatalog -Name 'os-hardening.json'

    # All questions first; afterwards the run needs no input until the restart question.
    Show-VwhMenu -DefenderCatalog $defCat -OsCatalog $osCatMenu
    # Role: PAW is a pseudo component; all other entries are Veeam components.
    if (@($Components) -contains 'PAW') {
        $SystemType = 'PAW'
        $Components = [string[]]@($Components | Where-Object { $_ -ne 'PAW' })
    }

    # Location of script and catalog: information only, no abort (DEV-010). Below C:\Install files inherit
    # write permissions for all authenticated users; this is documented in the report.
    $checkPaths = @($PSCommandPath, $PSScriptRoot, $CatalogPath) + @(Get-ChildItem -LiteralPath $CatalogPath -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $untrusted = @($checkPaths | Where-Object { $_ -and -not (Test-VwhDirectoryTrusted -Path $_) })
    if ($untrusted.Count -gt 0) { $Script:DevFlags['UntrustedLocation'] = $true }

    # Run folder: reports\<timestamp>-auditonly or reports\<timestamp>-apply (named like the parameter).
    Initialize-VwhRun -Suffix $(if ($Mode -eq 'Audit') { 'auditonly' } else { 'apply' })
    if ($untrusted.Count -gt 0) {
        Add-VwhResult -Module 'Main' -Id 'VWH-LOCATION' -Title 'Location of script and catalog' -Expected 'changeable by Administrators/SYSTEM only' `
            -Actual ('{0} path(s) writable for other users' -f $untrusted.Count) -Status Info -Message ('DEV-010: ' + ($untrusted -join '; '))
    }
    try { Start-Transcript -LiteralPath (Join-Path $Script:Ctx.RunDir 'transcript.txt') -Append | Out-Null }
    catch { Write-VwhLog -Message ('Transcript not started (log.txt is written anyway): {0}' -f $_.Exception.Message) -Level warn -Component 'Main' }
    Write-VwhLog -Message ("Veeam Win Hardening v{0} | {1} | components {2} | profile {3} | mode {4}" -f $Script:ToolVersion, $SystemType, (@($Components) -join ','), $Baseline, $Mode) -Component 'Main'
    Write-VwhLog -Message ("System: {0}" -f (($Script:Ctx.System | ConvertTo-Json -Compress))) -Component 'Main'
    if ($Mode -eq 'Apply') { Backup-VwhState }

    $step = 0
    foreach ($mod in $Script:AllModules) {
        $step++
        Write-Progress -Activity "Veeam Win Hardening ($Mode)" -Status ("Step {0}/{1}: {2}" -f $step, $Script:AllModules.Count, $mod) -PercentComplete ([int](($step - 1) / $Script:AllModules.Count * 100))
        Write-VwhLog -Message "=== Module $mod ===" -Component 'Main'
        try {
            switch ($mod) {
                'BaseSetup'   { Invoke-VwhBaseSetup }
                'Accounts'    { Invoke-VwhAccounts }
                'OSHardening' { Invoke-VwhOSHardening }
                'Defender'    { Invoke-VwhDefender }
                'Firewall'    { Invoke-VwhFirewall }
                'WinRE'       { Invoke-VwhWinRE }
            }
        } catch {
            Add-VwhResult -Module $mod -Id $mod -Title "Module $mod" -Status Failed -Message (Get-VwhErrorText $_)
        }
    }
    Write-Progress -Activity "Veeam Win Hardening ($Mode)" -Completed
    # Steps after the modules: an error is logged with its line and does not stop the report.
    try { if ($Script:DeferredAccountChecks.Count -gt 0) { Invoke-VwhDeferredAccountChecks } }
    catch { Add-VwhResult -Module 'Main' -Id 'VWH-DEFERRED' -Title 'Deferred account checks' -Status Failed -Message (Get-VwhErrorText $_) }
    # Passwords are no longer needed (also if a module failed before Accounts).
    $Script:BuiltinAdminPassword = $null
    $Script:NewAccounts.Clear()

    try { if ($Script:PendingRenames.Count -gt 0) { Invoke-VwhPendingRenames } }
    catch { Add-VwhResult -Module 'Main' -Id 'VWH-RENAME' -Title 'Rename built-in accounts' -Status Failed -Message (Get-VwhErrorText $_) }

    try { Export-VwhReport }
    catch {
        Write-VwhLog -Message ('Report not written: {0}' -f (Get-VwhErrorText $_)) -Level error -Component 'Report'
        $Script:Ctx.Errors++
    }
    try { Stop-Transcript | Out-Null } catch { }

    Write-Host ''
    if ($Script:Ctx.Errors -gt 0) { Write-Host ('{0} setting(s) failed - see the report.' -f $Script:Ctx.Errors) -ForegroundColor Red }
    if ($Mode -eq 'Apply' -and $Script:Ctx.Changes -gt 0) {
        Write-Host 'A restart is required for all settings to take effect.' -ForegroundColor Yellow
        if (Read-VwhYesNo -Prompt 'Restart now (in 30 seconds)?' -Default $true) {
            Write-VwhLog -Message 'Restart in 30 seconds (shutdown /a cancels).' -Level warn -Component 'Main'
            & "$Script:Sys32\shutdown.exe" /r /t 30 /c 'Veeam Win Hardening: restart to apply the settings' | Out-Null
        } else {
            Write-VwhLog -Message 'Restart later to apply all settings.' -Level warn -Component 'Main'
        }
    }
    if ($Script:Ctx.Errors -gt 0) { exit 2 }
    exit 0
} catch {
    Write-VwhLog -Message ('Aborted: {0}' -f (Get-VwhErrorText $_)) -Level error -Component 'Main'
    try { Stop-Transcript | Out-Null } catch { }
    exit 1
}
#endregion
