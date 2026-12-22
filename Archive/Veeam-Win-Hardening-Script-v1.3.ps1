# -----------------------------------
# Veeam Windows Hardening Script v1.3 (Optimized for Windows Server 2022/2025)
# CIS Benchmark Windows Server 2025
# -----------------------------------
# by Lukas Klostermann
#
# Run this script as Administrator

$Script:Version = "1.3"

# -------------------------------
# Logging
# -------------------------------
$Script:LogPath = "C:\Install\Output-Veeam-Win-Hardening-Script.txt"
$Script:StructuredLogPath = "C:\Install\Output-Veeam-Win-Hardening-Script.jsonl" # JSON Lines (one object per line)
$Script:EnableTranscript = $false
$Script:TranscriptPath = "C:\Install\Transcript-Veeam-Win-Hardening-Script.txt"

$logDir = [System.IO.Path]::GetDirectoryName($Script:LogPath)
if ($logDir -and -not (Test-Path -LiteralPath $logDir)) { [System.IO.Directory]::CreateDirectory($logDir) | Out-Null }

# Reset logs
if (Test-Path -LiteralPath $Script:LogPath) { Remove-Item -LiteralPath $Script:LogPath -Force -ErrorAction SilentlyContinue }
if (Test-Path -LiteralPath $Script:StructuredLogPath) { Remove-Item -LiteralPath $Script:StructuredLogPath -Force -ErrorAction SilentlyContinue }
if (Test-Path -LiteralPath $Script:TranscriptPath) { Remove-Item -LiteralPath $Script:TranscriptPath -Force -ErrorAction SilentlyContinue }

# Console coloring (ANSI)
$esc = [char]27
$GreenBG = "$esc[42;30m"
$RedBG   = "$esc[41;37m"
$Yellow  = "$esc[33m"
$Reset   = "$esc[0m"

function Write-Log {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Message,
        [ValidateSet("info","success","error","warn")][string]$Level = "info",
        [ValidateSet("changed","alreadycompliant","failed","")][string]$Status = "",
        [string]$Component = ""
    )

    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss.fff zzz")
    $prefix = if ($Component) { "[{0}] " -f $Component } else { "" }
    $line = "{0} [{1}]{2}{3}" -f $ts, $Level.ToUpper(), $(if($Status){ " ($Status)" } else { "" }), " $prefix$Message"

    switch ($Level) {
        "success" { Write-Host "$GreenBG$line$Reset" }
        "error"   { Write-Host "$RedBG$line$Reset" }
        "warn"    { Write-Host "$Yellow$line$Reset" }
        default   { Write-Host "$line" }
    }

    # Human-readable log
    $line | Out-File -FilePath $Script:LogPath -Append -Encoding utf8

    # Structured log (JSONL)
    try {
        $obj = [ordered]@{
            timestamp = $ts
            level     = $Level
            status    = $Status
            component = $Component
            step      = $script:CurrentStep
            message   = $Message
        }
        ($obj | ConvertTo-Json -Compress) | Out-File -FilePath $Script:StructuredLogPath -Append -Encoding utf8
    } catch {
        # Ignore structured logging failures to avoid breaking the hardening run
    }
}

$Script:TotalSteps = 38
$Script:CurrentStep = 0

# --- Script timing: START ---
$Script:StartTime = Get-Date
Write-Log ("===== Script started at {0} =====" -f $Script:StartTime.ToString("yyyy-MM-dd HH:mm:ss.fff zzz"))

# Check for Administrator privileges
If (-Not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole] "Administrator")) {
    Write-Log "Please run this script as Administrator." -Level "error"
    exit 1
}

# Check whether the operating system is natively installed in English
# This ensures that the base OS language is English and not another language with an English language pack.

try {
    $installLanguageHex = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Nls\Language" -Name "InstallLanguage" -ErrorAction Stop).InstallLanguage
    $uiCulture = Get-UICulture

    # English primary language ID = 0x09
    # Examples:
    # 0409 = English (United States)
    # 0809 = English (United Kingdom)
    # 0C09 = English (Australia)
    # 1009 = English (Canada)
    # 1409 = English (New Zealand)
    # 1809 = English (Ireland)
    # 1C09 = English (South Africa)

    $isEnglishBaseOS = $false

    if ($installLanguageHex -match '^[0-9A-Fa-f]{4}$') {
        $langValue = [Convert]::ToInt32($installLanguageHex, 16)
        $primaryLanguageId = $langValue -band 0x3FF

        if ($primaryLanguageId -eq 9) {
            $isEnglishBaseOS = $true
        }
    }

    $isEnglishUICulture = $uiCulture.Name -like 'en-*'

    if (-not $isEnglishBaseOS) {
        Write-Log ("Unsupported operating system language detected. Base OS install language is not English. InstallLanguage={0}, UICulture={1}" -f $installLanguageHex, $uiCulture.Name) -Level "error"
        exit 1
    }

    if (-not $isEnglishUICulture) {
        Write-Log ("Unsupported operating system language detected. The current UI language is not English. InstallLanguage={0}, UICulture={1}" -f $installLanguageHex, $uiCulture.Name) -Level "error"
        exit 1
    }

    Write-Log ("Verified operating system language: English base OS detected. InstallLanguage={0}, UICulture={1}" -f $installLanguageHex, $uiCulture.Name) -Level "success"
}
catch {
    Write-Log ("Failed to verify operating system language. Error: {0}" -f $_.Exception.Message) -Level "error"
    exit 1
}

if ($Script:EnableTranscript) {
    try {
        Start-Transcript -Path $Script:TranscriptPath -Append -ErrorAction Stop | Out-Null
        Write-Log ("Transcript enabled: {0}" -f $Script:TranscriptPath) -Level info -Component "Logging"
    } catch {
        Write-Log ("Failed to start transcript. Error: {0}" -f $_.Exception.Message) -Level warn -Component "Logging"
    }
}

Write-Log "Starting the comprehensive Veeam Windows hardening script..."

# Declare the function "Set-RegistryValue"
function Get-RegistryValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Name
    )
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $null }
        $item = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
        return $item.$Name
    } catch {
        return $null
    }
}

function Set-RegistryValue {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][ValidateSet("String","ExpandString","Binary","DWord","MultiString","QWord")][string]$Type,
        [Parameter(Mandatory=$true)]$Value,
        [string]$Component = "Registry"
    )
    try {
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -Force | Out-Null
        }

        $current = Get-RegistryValue -Path $Path -Name $Name
        $isCompliant = $false

        if ($null -ne $current) {
            # Normalize numeric comparisons
            if ($Type -in @("DWord","QWord")) {
                $isCompliant = ([Int64]$current -eq [Int64]$Value)
            } else {
                $isCompliant = ($current -eq $Value)
            }
        }

        if ($isCompliant) {
            Write-Log ("Already compliant: {0} -> {1}={2}" -f $Path, $Name, $Value) -Level info -Status alreadycompliant -Component $Component
            return
        }

        New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Type -Value $Value -Force | Out-Null
        Write-Log ("Set registry: {0} -> {1}={2}" -f $Path, $Name, $Value) -Level success -Status changed -Component $Component
    } catch {
        Write-Log ("Failed to set registry: {0} -> {1}. Error: {2}" -f $Path, $Name, $_.Exception.Message) -Level error -Status failed -Component $Component
        throw
    }
}

function Set-ServiceState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [ValidateSet("Automatic","Manual","Disabled")][string]$StartupType = "Disabled",
        [switch]$StopService,
        [string]$Component = "Service"
    )

    try {
        $svc = Get-Service -Name $Name -ErrorAction Stop

        if ($StopService -and $svc.Status -ne 'Stopped') {
            try { Stop-Service -Name $Name -Force -ErrorAction Stop } catch { }
        }

        # Detect current StartMode via CIM (more reliable than Set-Service output)
        $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
        $currentStartup = $cim.StartMode

        $desiredStartup = switch ($StartupType) {
            "Automatic" { "Auto" }
            "Manual"    { "Manual" }
            "Disabled"  { "Disabled" }
        }

        $isStoppedOk = (-not $StopService) -or ((Get-Service -Name $Name -ErrorAction SilentlyContinue).Status -eq 'Stopped')

        if ($currentStartup -eq $desiredStartup -and $isStoppedOk) {
            Write-Log ("Already compliant: {0} -> StartupType={1}{2}" -f $Name, $StartupType, $(if($StopService){", Stopped"} else {""})) -Level info -Status alreadycompliant -Component $Component
            return
        }

        # Primary attempt: Set-Service (standard approach)
        try {
            Set-Service -Name $Name -StartupType $StartupType -ErrorAction Stop
            if ($StopService) { try { Stop-Service -Name $Name -Force -ErrorAction Stop } catch { } }

            Write-Log ("Set service: {0} -> StartupType={1}{2}" -f $Name, $StartupType, $(if($StopService){", Stopped"} else {""})) -Level success -Status changed -Component $Component
            return
        }
        catch {
            # Fallback for services protected by SDDL/GPO hardening where Set-Service can fail with Access Denied
            $msg = $_.Exception.Message

            if ($msg -match '(?i)access\s+is\s+denied') {
                # Registry fallback: Start value controls startup type
                # Start: 2=Automatic, 3=Manual, 4=Disabled
                $startValue = switch ($StartupType) {
                    "Automatic" { 2 }
                    "Manual"    { 3 }
                    "Disabled"  { 4 }
                }

                $svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"

                try {
                    Set-RegistryValue -Path $svcKey -Name "Start" -Type DWord -Value $startValue -Component $Component

                    if ($StopService) {
                        # Try stopping via sc.exe as an additional fallback
                        try { & sc.exe stop $Name | Out-Null } catch { }
                    }

                    Write-Log ("Set service via registry fallback (Access Denied on Set-Service): {0} -> StartupType={1}{2}" -f $Name, $StartupType, $(if($StopService){", Stop attempted"} else {""})) -Level warn -Status changed -Component $Component
                    return
                }
                catch {
                    Write-Log ("Registry fallback failed for service '{0}'. Error: {1}" -f $Name, $_.Exception.Message) -Level error -Status failed -Component $Component
                    throw
                }
            }

            # Not an access denied scenario -> raise as before
            Write-Log ("Failed to set service: {0}. Error: {1}" -f $Name, $msg) -Level error -Status failed -Component $Component
            throw
        }
    }
    catch {
        Write-Log ("Failed to set service: {0}. Error: {1}" -f $Name, $_.Exception.Message) -Level error -Status failed -Component $Component
        throw
    }
}

function Enable-SmbServerEncryption {
    [CmdletBinding()]
    param(
        [string]$Component = "SMB"
    )

    try {
        if (-not (Get-Command -Name Get-SmbServerConfiguration -ErrorAction SilentlyContinue)) {
            Write-Log "SMB cmdlets are not available on this system. Skipping SMB server encryption enforcement." -Level warn -Component $Component
            return
        }

        $cfg = Get-SmbServerConfiguration

        # Veeam SCA recommendation: SMBv3 encryption should be enabled/required on the server side
        if ($cfg.EncryptData -eq $true) {
            Write-Log "Already compliant: SMB server encryption (EncryptData) is enabled." -Level info -Status alreadycompliant -Component $Component
            return
        }

        Set-SmbServerConfiguration -EncryptData $true -Force | Out-Null
        Write-Log "Changed: SMB server encryption (EncryptData) enabled." -Level success -Status changed -Component $Component
    }
    catch {
        Write-Log ("Failed to enable SMB server encryption. Error: {0}" -f $_.Exception.Message) -Level error -Status failed -Component $Component
        throw
    }
}

function Disable-NetBIOSOnAllAdapters {
    [CmdletBinding()]
    param(
        [string]$Component = "NetBIOS"
    )

    try {
        $changedAny = $false

        # Primary method (preferred by many analyzers): apply NetBIOS setting per adapter via CIM/WMI
        # TcpipNetbiosOptions: 0=Default (DHCP), 1=Enable, 2=Disable
        $adapters = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" -ErrorAction Stop

        foreach ($a in $adapters) {
            try {
                $result = Invoke-CimMethod -InputObject $a -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = 2 } -ErrorAction Stop

                if ($null -ne $result -and $result.ReturnValue -eq 0) {
                    Write-Log ("Changed: NetBIOS disabled via CIM on adapter '{0}'." -f $a.Description) -Level success -Status changed -Component $Component
                    $changedAny = $true
                }
                else {
                    Write-Log ("CIM method returned non-zero for adapter '{0}'. ReturnValue={1}" -f $a.Description, $result.ReturnValue) -Level warn -Component $Component
                }
            }
            catch {
                Write-Log ("Failed to disable NetBIOS via CIM on adapter '{0}'. Error: {1}" -f $a.Description, $_.Exception.Message) -Level warn -Component $Component
            }
        }

        # Registry fallback / enforcement (covers interface keys and makes state persistent)
        $basePath = "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
        if (Test-Path -LiteralPath $basePath) {
            $ifKeys = Get-ChildItem -LiteralPath $basePath -ErrorAction Stop
            foreach ($k in $ifKeys) {
                $path = $k.PSPath
                $name = "TcpipNetbiosOptions"
                $current = Get-RegistryValue -Path $path -Name $name

                if ($null -ne $current -and [int]$current -eq 2) {
                    Write-Log ("Already compliant: NetBIOS disabled on interface key '{0}'." -f $k.PSChildName) -Level info -Status alreadycompliant -Component $Component
                    continue
                }

                Set-RegistryValue -Path $path -Name $name -Type DWord -Value 2 -Component $Component
                $changedAny = $true
            }
        }
        else {
            Write-Log "NetBT interface registry path not found. Skipping registry enforcement for NetBIOS." -Level warn -Component $Component
        }

        if (-not $changedAny) {
            Write-Log "Already compliant: NetBIOS appears disabled across all detected interfaces/adapters." -Level info -Status alreadycompliant -Component $Component
        }
        else {
            Write-Log "NetBIOS disablement completed. A reboot may be required for all changes to fully apply." -Level warn -Component $Component
        }
    }
    catch {
        Write-Log ("Failed to process NetBIOS disablement. Error: {0}" -f $_.Exception.Message) -Level error -Status failed -Component $Component
        throw
    }
}

function Set-VolumeLabelSafe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidatePattern("^[A-Z]$")][string]$DriveLetter,
        [Parameter(Mandatory=$true)][string]$Label,
        [string]$Component = "Storage"
    )

    try {
        $vol = Get-Volume -DriveLetter $DriveLetter -ErrorAction Stop

        if ($vol.FileSystemLabel -eq $Label) {
            Write-Log ("Already compliant: {0}: label is '{1}'" -f $DriveLetter, $Label) -Level info -Status alreadycompliant -Component $Component
            return
        }

        Set-Volume -DriveLetter $DriveLetter -NewFileSystemLabel $Label -ErrorAction Stop
        Write-Log ("Changed: {0}: label set to '{1}'" -f $DriveLetter, $Label) -Level success -Status changed -Component $Component
    }
    catch {
        Write-Log ("Failed to set volume label for {0}:. Error: {1}" -f $DriveLetter, $_.Exception.Message) -Level error -Status failed -Component $Component
        throw
    }
}

function Write-DiskLayoutSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][int]$DiskNumber,
        [string]$Component = "WinRE"
    )
    try {
        Write-Log ("Disk layout snapshot for Disk {0}:" -f $DiskNumber) -Level info -Component $Component
        Get-Disk -Number $DiskNumber | ForEach-Object {
            Write-Log ("Disk {0}: FriendlyName='{1}', Size={2}GB, PartitionStyle={3}" -f $_.Number, $_.FriendlyName, [Math]::Round($_.Size/1GB,2), $_.PartitionStyle) -Level info -Component $Component
        }
        Get-Partition -DiskNumber $DiskNumber | Sort-Object Offset | ForEach-Object {
            Write-Log ("  Partition {0}: Type='{1}', Size={2}MB, Offset={3}, DriveLetter='{4}'" -f $_.PartitionNumber, $_.Type, [Math]::Round($_.Size/1MB,0), $_.Offset, $_.DriveLetter) -Level info -Component $Component
        }
        Get-Volume | Where-Object { $_.DriveLetter } | ForEach-Object {
            # Only show volumes on that disk if possible (best effort)
        }
    } catch {
        Write-Log ("Failed to capture disk layout snapshot. Error: {0}" -f $_.Exception.Message) -Level warn -Component $Component
    }
}

# Setup mode selection (interactive)
Write-Host ""
Write-Host "======================================================="
Write-Host "Welcome to Veeam Windows Hardening!"
Write-Host ""
Write-Host "Choose the installation type for this run:"
Write-Host "1 - New Installation"
Write-Host "2 - Existing Installation (skips account creation)"
Write-Host "======================================================="
Write-Host ""

$rawSelection = Read-Host "Enter selection (1 or 2, default: 1)"

# Normalize user input (default to Existing)
if ([string]::IsNullOrWhiteSpace($rawSelection)) {
    $Script:SetupMode = 'Existing'
}
elseif ($rawSelection -match '^(?i)(1|n|new)$') {
    $Script:SetupMode = 'New'
}
elseif ($rawSelection -match '^(?i)(2|e|exist|existing)$') {
    $Script:SetupMode = 'Existing'
}
else {
    Write-Host ("[WARN] Unrecognized selection '{0}'. Falling back to 'Existing'." -f $rawSelection)
    $Script:SetupMode = 'Existing'
}

$Script:IsNewInstall      = ($Script:SetupMode -eq 'New')
$Script:IsExistingInstall = ($Script:SetupMode -eq 'Existing')

Write-Log ("Setup mode selected: {0}" -f $Script:SetupMode)
if ($Script:IsExistingInstall) {
    Write-Host "[INFO] Existing install selected: skipping directly to '# Set Account Lockout Policies'..."
}

if ($Script:IsNewInstall) {
# Rename Local Disk C: to "OSDisk"
# Get the volume object for C:
Write-Progress -Activity "System Hardening" -Status "Step 1/38: Renaming system drive (C:)" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Set-VolumeLabelSafe -DriveLetter "C" -Label "OSDisk"

# Create the new local administrator user and set password policies
Write-Progress -Activity "System Hardening" -Status "Step 2/38: Creating new local administrator account(s)" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
do {
    # Prompt for new local administrator user credentials
    Write-Log "Prompting for new local administrator user credentials..."
    $newAdminUser = Read-Host "Enter the new local administrator username"
    $newAdminPass = Read-Host "Enter the password for '$newAdminUser'" -AsSecureString
    Write-Log "Creating the new local administrator user and setting password policies..."
    try {
        # Create the new local admin user
        Write-Log "Creating the new local admin user account..."
        New-LocalUser -Name $newAdminUser -Password $newAdminPass -Description "Local Administrator" -ErrorAction Stop
        Write-Log "Setting the password to never expire for the new admin user..."
        Set-LocalUser -Name $newAdminUser -PasswordNeverExpires $true
        Write-Log "Adding the new admin user to the 'Administrators' group..."
        Add-LocalGroupMember -Group "Administrators" -Member $newAdminUser -ErrorAction SilentlyContinue
        Write-Log "Adding the new admin user to the 'Remote Desktop Users' group..."
        Add-LocalGroupMember -Group "Remote Desktop Users" -Member $newAdminUser -ErrorAction SilentlyContinue
    } catch {
        Write-Log ("Error creating the new local administrator: {0}" -f $_.Exception.Message) -Level "error"
    }
    # Deny "Log on as a service" right to new local admin account
    Write-Log "Denying 'Log on as a service' right for user $newAdminUser..."
    & "C:\Install\ntrights.exe" -u $newAdminUser +r SeDenyServiceLogonRight
    $response = Read-Host "Do you want to create another local admin? (y/n)"
} while ($response -eq 'y')

# Create the new service account
Write-Progress -Activity "System Hardening" -Status "Step 3/38: Creating new service account(s)" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
do {
    Write-Log "Creating the new service account..."
    $serviceAccount = Read-Host "Enter the new service account username"
    $newServicePass = Read-Host "Enter the password for '$serviceAccount'" -AsSecureString
    $serviceAccountDescription = Read-Host "Enter a description for the service account"

    Write-Log "Creating the new service account and setting password policies..."
    try {
        Write-Log "Creating the service account..."
        New-LocalUser -Name $serviceAccount -Password $newServicePass -Description $serviceAccountDescription -ErrorAction Stop
        Write-Log "Setting the password to never expire for the service account..."
        Set-LocalUser -Name $serviceAccount -PasswordNeverExpires $true
        Write-Log "Adding the service account to the 'Administrators' group..."
        Add-LocalGroupMember -Group "Administrators" -Member $serviceAccount -ErrorAction SilentlyContinue
    } catch {
        Write-Log ("Error creating service account: {0}" -f $_.Exception.Message) -Level "error"
    }
    # Grant "Log on as a service" right to Veeam Service Account
    Write-Log "Granting 'Log on as a service' right to the new service account..."
    & "C:\Install\ntrights.exe" -u $serviceAccount +r SeServiceLogonRight
    $response = Read-Host "Do you want to create another service account? (y/n)"
} while ($response -eq 'y')

# Disable the built-in Administrator account
Write-Progress -Activity "System Hardening" -Status "Step 4/38: Disabling built-in Administrator account" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Prompting for the built-in Administrator account password..."
$builtinAdminPass = Read-Host "Enter the password for the built-in Administrator account (Administrator)" -AsSecureString

Write-Log "Disabling the built-in Administrator account by setting its password and deactivating it..."
Try {
    Write-Log "Setting new password for the built-in Administrator account..."
    net user Administrator $((New-Object System.Net.NetworkCredential("", $builtinAdminPass)).Password)
    Write-Log "Deactivating the built-in Administrator account..."
    net user Administrator /active:no
} catch {
    Write-Log ("Error disabling the built-in Administrator: {0}" -f $_.Exception.Message) -Level "error"
}

# Set NTP servers
Write-Progress -Activity "System Hardening" -Status "Step 5/38: Configuring NTP settings" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Prompting for NTS servers..."
$NTSpeerList = Read-Host "Enter NTS servers (comma separated, no space)"
Write-Log "Configuring NTP peers with NTS..."
w32tm /config /syncfromflags:manual /manualpeerlist:"$NTSpeerList" /update /reliable:yes
Write-Log "Setting NTP service startup type Automatic..."
Set-Service -Name w32time -StartupType Automatic

# Modify 'Allow log on through Remote Desktop Services' user right assignments
Write-Progress -Activity "System Hardening" -Status "Step 6/38: Modifying RDP logon rights" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Modifying 'Allow log on through Remote Desktop Services' user right assignments..."
Write-Log "Removing 'Administrators' group from 'Allow log on through Remote Desktop Services'..."
& "C:\Install\ntrights.exe" -u "Administrators" -r SeRemoteInteractiveLogonRight

# Deny "Log on as a service" right to built-in Administrator account
Write-Progress -Activity "System Hardening" -Status "Step 7/38: Restricting 'Log on as a service' for built-in Administrator" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Denying 'Log on as a service' right to the built-in Administrator account..."
& "C:\Install\ntrights.exe" -u Administrator +r SeDenyServiceLogonRight
} # end: run early baseline only for NEW installations

# Set Account Lockout Policies
Write-Progress -Activity "System Hardening" -Status "Step 8/38: Setting account lockout policies" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Setting Account Lockout Policies..."
Write-Log "Configuring lockout threshold..."
net accounts /lockoutthreshold:5
Write-Log "Configuring lockout duration..."
net accounts /lockoutduration:15
Write-Log "Configuring lockout window..."
net accounts /lockoutwindow:15

# Enable 'AllowAdminLockout' in registry
Write-Log "Enabling 'AllowAdminLockout' in registry..."
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Control\Lsa" -Name "AllowAdminLockout" -Value 1 -Type DWord

# Activate the "High Performance" Power Plan
Write-Progress -Activity "System Hardening" -Status "Step 10/38: Activating High Performance power plan" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Activating the 'High Performance' Power Plan..."
$HighPerfGUID = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
powercfg -setactive $HighPerfGUID

# Optional: Verify that the High Performance plan is active
$currentPlan = powercfg -getactivescheme
Write-Log "Active Power Plan: $currentPlan"

# Accounts Section
Write-Progress -Activity "System Hardening" -Status "Step 11/38: Configuring local accounts settings" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++

# Block Microsoft accounts
Write-Log "Blocking Microsoft account user authentication..."
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'NoConnectedUser' -Type DWord -Value 3

# Disable Guest account
Write-Log "Disabling the Guest account..."
net user guest /active:no

# Limit local account use of blank passwords to console logon only
Write-Log "Enabling limitation for blank password use..."
Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'limitblankpassworduse' -Type DWord -Value 1

# Audit Section
Write-Progress -Activity "System Hardening" -Status "Step 12/38: Configuring audit policies" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring Audit Policies..."
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
auditpol /set /subcategory:"Application Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:disable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Plug and Play Events" /success:enable /failure:disable
auditpol /set /subcategory:"Process Creation" /success:enable /failure:disable
auditpol /set /subcategory:"Account Lockout" /success:disable /failure:enable
auditpol /set /subcategory:"Group Membership" /success:enable /failure:disable
auditpol /set /subcategory:"Logoff" /success:enable /failure:disable
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable
auditpol /set /subcategory:"Special Logon" /success:enable /failure:disable
auditpol /set /subcategory:"Audit Policy Change" /success:enable /failure:disable
auditpol /set /subcategory:"Authentication Policy Change" /success:enable /failure:disable
auditpol /set /subcategory:"Authorization Policy Change" /success:enable /failure:disable
auditpol /set /subcategory:"Other Policy Change Events" /success:disable /failure:enable
auditpol /set /subcategory:"Sensitive Privilege Use" /success:enable /failure:enable
auditpol /set /subcategory:"IPsec Driver" /success:enable /failure:enable
auditpol /set /subcategory:"Other System Events" /success:enable /failure:enable

auditpol /set /subcategory:"Security State Change" /success:enable /failure:disable
auditpol /set /subcategory:"Security System Extension" /success:enable /failure:disable
auditpol /set /subcategory:"System Integrity" /success:enable /failure:enable
auditpol /set /subcategory:"MPSSVC Rule-Level Policy Change" /success:enable /failure:enable

# Force subcategory policy to override legacy category settings
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" `
                 -Name "SCENoApplyLegacyAuditPolicy" `
                 -Type DWord `
                 -Value 1

# Devices Section
Write-Progress -Activity "System Hardening" -Status "Step 13/38: Configuring device installation policy" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++

# Prevent users from installing printer drivers
Write-Log "Preventing users from installing printer drivers..."
$printerPolicyPath = 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers'
if (-not (Test-Path $printerPolicyPath)) {
    New-Item -Path $printerPolicyPath -Force | Out-Null
}
Set-RegistryValue -Path $printerPolicyPath -Name 'PreventUserInstall' -Type DWord -Value 1

# Interactive logon Section
Write-Progress -Activity "System Hardening" -Status "Step 14/38: Configuring interactive logon policies" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring Interactive Logon settings..."
# Do not require CTRL+ALT+DEL
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'DisableCAD' -Type DWord -Value 0

# Don't display last signed-in user name
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'DontDisplayLastUserName' -Type DWord -Value 1

# Machine inactivity limit
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'InactivityTimeoutSecs' -Type DWord -Value 900

# Number of previous logons to cache
$winlogonPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if (-not (Test-Path $winlogonPath)) {
    New-Item -Path $winlogonPath -Force | Out-Null
}
Set-RegistryValue -Path $winlogonPath -Name 'CachedLogonsCount' -Type String -Value "3"

# Microsoft network server Section
Write-Progress -Activity "System Hardening" -Status "Step 15/38: Configuring network server settings" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring Microsoft Network Server settings..."
$lanmanPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
if (-not (Test-Path $lanmanPath)) {
    New-Item -Path $lanmanPath -Force | Out-Null
}
Set-RegistryValue -Path $lanmanPath -Name 'AutoDisconnect' -Type DWord -Value 15
Set-RegistryValue -Path $lanmanPath -Name 'EnableSecuritySignature' -Type DWord -Value 1
Set-RegistryValue -Path $lanmanPath -Name 'RequireSecuritySignature' -Type DWord -Value 1

# Network access Section
Write-Progress -Activity "System Hardening" -Status "Step 16/38: Configuring network access settings" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring Network Access settings..."
# Let Everyone permissions apply to anonymous users
Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'EveryoneIncludesAnonymous' -Type DWord -Value 0

# Shares that can be accessed anonymously
$nullSessionSharesPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
if (-not (Test-Path $nullSessionSharesPath)) {
    New-Item -Path $nullSessionSharesPath -Force | Out-Null
}
Set-RegistryValue -Path $nullSessionSharesPath -Name 'NullSessionShares' -Type MultiString -Value @()

# Sharing and security model for local accounts
Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'ForceGuest' -Type DWord -Value 0

# LAN Manager authentication level: NTLMv2 only, refuse LM & NTLM
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" `
                 -Name "LmCompatibilityLevel" `
                 -Type DWord `
                 -Value 5

# Minimum session security for NTLM SSP clients: Require NTLMv2 + 128-bit (CIS 2.3.11.10)
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" `
                 -Name "NTLMMinClientSec" `
                 -Type DWord `
                 -Value 537395200

# Minimum session security for NTLM SSP servers: Require NTLMv2 + 128-bit (CIS 2.3.11.11)
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" `
                 -Name "NTLMMinServerSec" `
                 -Type DWord `
                 -Value 537395200

# Restrict NTLM: Audit incoming NTLM traffic (CIS 2.3.11.12)
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" `
                 -Name "AuditReceivingNTLMTraffic" `
                 -Type DWord `
                 -Value 1

# Restrict NTLM: Outgoing NTLM traffic = Audit all (CIS 2.3.11.8)
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" `
                 -Name "RestrictSendingNTLMTraffic" `
                 -Type DWord `
                 -Value 0

# Shutdown Section
Write-Progress -Activity "System Hardening" -Status "Step 17/38: Configuring shutdown settings" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring Shutdown settings..."
# Allow system to be shut down without having to log on
Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'ShutdownWithoutLogon' -Type DWord -Value 0

# System objects Section
Write-Progress -Activity "System Hardening" -Status "Step 18/38: Configuring system object policies" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring System Objects settings..."
# Strengthen default permissions of internal system objects
$sessionManagerPath = 'HKLM:\System\CurrentControlSet\Control\Session Manager'
if (-not (Test-Path $sessionManagerPath)) {
    New-Item -Path $sessionManagerPath -Force | Out-Null
}
Set-RegistryValue -Path $sessionManagerPath -Name 'ProtectionMode' -Type DWord -Value 1

# System Services
Write-Progress -Activity "System Hardening" -Status "Step 19/38: Configuring system services" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring System Services..."
# Print Spooler: disabled
Set-ServiceState -Name "Spooler" -StartupType Disabled -StopService

# Remote Registry: disabled (Veeam SCA recommendation)
Stop-Service "RemoteRegistry" -Force -ErrorAction SilentlyContinue
Set-ServiceState -Name "RemoteRegistry" -StartupType Disabled -Component "Service"


# WinHTTP Web Proxy Auto-Discovery Service: disabled (Veeam SCA recommendation)
Set-ServiceState -Name "WinHttpAutoProxySvc" -StartupType Disabled -StopService -Component "Service"

# Windows Firewall
Write-Progress -Activity "System Hardening" -Status "Step 20/38: Configuring Windows Firewall" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
# Windows Defender Firewall with Advanced Security settings
# Domain Profile
Set-NetFirewallProfile -Name Domain -Enabled True -LogFileName '%SystemRoot%\System32\logfiles\firewall\domainfw.log' -LogMaxSizeKilobytes 16384 -LogBlocked True

# Private Profile
Set-NetFirewallProfile -Name Private -Enabled True -LogFileName '%SystemRoot%\System32\logfiles\firewall\privatefw.log' -LogMaxSizeKilobytes 16384 -LogBlocked True

# Public Profile
Set-NetFirewallProfile -Name Public -Enabled True -LogFileName '%SystemRoot%\System32\logfiles\firewall\publicfw.log' -LogMaxSizeKilobytes 16384 -LogBlocked True

# GPO: Administrative Templates (Computer)
Write-Progress -Activity "System Hardening" -Status "Step 21/38: Applying GPO administrative template settings" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring GPO Administrative Templates..."

# Prevent enabling lock screen camera: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization" `
                 -Name "NoLockScreenCamera" `
                 -Type DWord `
                 -Value 1

# Prevent enabling lock screen slideshow: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization" `
                 -Name "NoLockScreenSlideshow" `
                 -Type DWord `
                 -Value 1

# Allow users to enable online speech recognition services: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Speech" `
                 -Name "AllowOnlineSpeechRecognition" `
                 -Type DWord `
                 -Value 0

# Allow online tips: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent" `
                 -Name "DisableSoftLanding" `
                 -Type DWord `
                 -Value 1

# Configure SMB v1 server: disabled
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" `
                 -Name "SMB1" `
                 -Type DWord `
                 -Value 0
				 
# Configure SMB v1 client driver (MRxSmb10): disabled
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10" `
                 -Name "Start" `
                 -Type DWord `
                 -Value 4

# SMB Server: Mandate minimum SMB version 3.1.1
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer" `
                 -Name "MinSmb2Dialect" `
                 -Type DWord `
                 -Value 311

# SMB Server: Enable authentication rate limiter
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer" `
                 -Name "EnableAuthRateLimiter" `
                 -Type DWord `
                 -Value 1

# SMB Server: Set authentication rate limiter delay (ms) = 2000
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer" `
                 -Name "InvalidAuthenticationDelayTimeInMs" `
                 -Type DWord `
                 -Value 2000

# SMB Server: Require encryption (Veeam SCA recommendation)
Enable-SmbServerEncryption -Component "SMB"

# Lanman Server: Disable remote mailslots
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Bowser" `
                 -Name "EnableMailslots" `
                 -Type DWord `
                 -Value 0

# Enable certificate padding: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Cryptography" `
                 -Name "EnableCertificatePaddingCheck" `
                 -Type DWord `
                 -Value 1
				 
# --- Schannel protocols: TLS 1.0/1.1 off, TLS 1.2/1.3 on; SSL 2.0/3.0 off ---
$schannelBase = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'

$protocols = @(
    @{ Name = 'TLS 1.0'; Enabled = 0; DisabledByDefault = 1 },
    @{ Name = 'TLS 1.1'; Enabled = 0; DisabledByDefault = 1 },
    @{ Name = 'TLS 1.2'; Enabled = 1; DisabledByDefault = 0 },
    @{ Name = 'TLS 1.3'; Enabled = 1; DisabledByDefault = 0 },
    @{ Name = 'SSL 2.0'; Enabled = 0; DisabledByDefault = 1 },
    @{ Name = 'SSL 3.0'; Enabled = 0; DisabledByDefault = 1 }
)

foreach ($p in $protocols) {
    foreach ($role in 'Server','Client') {
        $path = Join-Path -Path $schannelBase -ChildPath ("{0}\{1}" -f $p.Name, $role)
        Set-RegistryValue -Path $path -Name 'Enabled'           -Type DWord -Value $p.Enabled
        Set-RegistryValue -Path $path -Name 'DisabledByDefault' -Type DWord -Value $p.DisabledByDefault
    }
}

# WDigest authentication: disabled
Remove-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -ErrorAction Ignore

# Windows Script Host (WSH): disabled (Veeam SCA recommendation)
# Note: Disabling WSH can affect legacy login scripts and some administrative tooling.
Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings" `
                 -Name "Enabled" `
                 -Type DWord `
                 -Value 0

# Enable Structured Exception Handling Overwrite Protection (SEHOP)
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel" `
                 -Name "DisableExceptionChainValidation" `
                 -Type DWord `
                 -Value 0

# MSS - Enable automatic logon: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" `
                 -Name "AutoAdminLogon" `
                 -Type String `
                 -Value "0"

# MSS - DisableIPSourceRouting (IPv6): Highest protection
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Services\Tcpip6\Parameters" `
                 -Name "DisableIPSourceRouting" `
                 -Type DWord `
                 -Value 2

# MSS - DisableIPSourceRouting (IPv4): Highest protection
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters" `
                 -Name "DisableIPSourceRouting" `
                 -Type DWord `
                 -Value 2

# MSS - (EnableICMPRedirect): disabled
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters" `
                 -Name "EnableICMPRedirect" `
                 -Type DWord `
                 -Value 0

# MSS - (KeepAliveTime): 300,000 ms
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters" `
                 -Name "KeepAliveTime" `
                 -Type DWord `
                 -Value 300000

# NetBIOS: disable on all network interfaces (Veeam SCA recommendation)
try {
    $interfaces = Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces" | Select-Object -ExpandProperty PSChildName

    foreach ($interface in $interfaces) {
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\$interface" -Name "NetbiosOptions" -Value 2
    }

    Write-Log "NetBIOS successfully disabled on all network interfaces." -Level "success"
}
catch {
    Write-Log ("Failed to disable NetBIOS on all interfaces. Error: {0}" -f $_.Exception.Message) -Level "error"
}

# MSS - (NoNameReleaseOnDemand): enabled
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Services\NetBT\Parameters" `
                 -Name "NoNameReleaseOnDemand" `
                 -Type DWord `
                 -Value 1

# MSS - (PerformRouterDiscovery): disabled
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters" `
                 -Name "PerformRouterDiscovery" `
                 -Type DWord `
                 -Value 0

# MSS - (SafeDllSearchMode): enabled
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Control\Session Manager" `
                 -Name "SafeDllSearchMode" `
                 -Type DWord `
                 -Value 1

# MSS - (ScreenSaverGracePeriod): enabled (example: 5 seconds)
Set-RegistryValue -Path "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" `
                 -Name "ScreenSaverGracePeriod" `
                 -Type String `
                 -Value "5"

# MSS - (TcpMaxDataRetransmissions IPv6): enabled (3)
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Services\Tcpip6\Parameters" `
                 -Name "TcpMaxDataRetransmissions" `
                 -Type DWord `
                 -Value 3

# MSS - (TcpMaxDataRetransmissions IPv4): enabled - 3
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters" `
                 -Name "TcpMaxDataRetransmissions" `
                 -Type DWord `
                 -Value 3

# MSS - (WarningLevel): enabled - 90%
Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Services\Eventlog\Security" `
                 -Name "WarningLevel" `
                 -Type DWord `
                 -Value 90

# Turn off multicast name resolution: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" `
                 -Name "EnableMulticast" `
                 -Type DWord `
                 -Value 0

# Enable font providers: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" `
                 -Name "EnableFontProviders" `
                 -Type DWord `
                 -Value 0

# Enable insecure guest logons: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation" `
                 -Name "AllowInsecureGuestAuth" `
                 -Type DWord `
                 -Value 0
				 
# SMB Client: Require SMB signing
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" `
                 -Name "EnableSecuritySignature" `
                 -Type DWord `
                 -Value 1
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" `
                 -Name "RequireSecuritySignature" `
                 -Type DWord `
                 -Value 1

# SMB Client: Mandate minimum SMB version 3.1.1
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation" `
                 -Name "MinSmb2Dialect" `
                 -Type DWord `
                 -Value 311

# SMB Client: Require encryption
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation" `
                 -Name "RequireEncryption" `
                 -Type DWord `
                 -Value 1				 

# Turn off Microsoft Peer-to-Peer networking services: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Peernet" `
                 -Name "Disabled" `
                 -Type DWord `
                 -Value 1

# Prohibit installation and configuration of network bridge on your DNS domain network: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections" `
                 -Name "NC_AllowNetBridge_NLA" `
                 -Type DWord `
                 -Value 0

# Prohibit use of internet connection sharing on your DNS domain network: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections" `
                 -Name "NC_AllowICS_NLA" `
                 -Type DWord `
                 -Value 0

# Require domain users to elevate when setting a network's location: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections" `
                 -Name "NC_StdDomainUserSetLocation" `
                 -Type DWord `
                 -Value 1

# Hardened UNC paths: enabled with mutual auth, integrity, privacy
$hardenedPathsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"
if (-not (Test-Path $hardenedPathsPath)) {
    New-Item -Path $hardenedPathsPath -Force | Out-Null
}
Set-RegistryValue -Path $hardenedPathsPath -Name "\\*\NETLOGON" -Type String -Value "RequireMutualAuthentication=1,RequireIntegrity=1,RequirePrivacy=1"
Set-RegistryValue -Path $hardenedPathsPath -Name "\\*\SYSVOL" -Type String -Value "RequireMutualAuthentication=1,RequireIntegrity=1,RequirePrivacy=1"

# TCPIP6 parameter "DisabledComponents": 0xFF (255)
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters" `
                 -Name "DisabledComponents" `
                 -Type DWord `
                 -Value 0xFF
				 
# NetBT: NodeType = P-node (no NetBIOS broadcasts)
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" `
                 -Name "NodeType" `
                 -Type DWord `
                 -Value 2

# Configuration of wireless settings using Windows Connect Now: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\UI" `
                 -Name "DisableWcnUi" `
                 -Type DWord `
                 -Value 1

# Prohibit access of the Windows Connect Now wizards: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\UI" `
                 -Name "DisableWcnUi" `
                 -Type DWord `
                 -Value 1

# Minimize the number of simultaneous connections: enabled (Prevent Wi-Fi when on Ethernet)
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy" `
                 -Name "fMinimizeConnections" `
                 -Type DWord `
                 -Value 1

# Allow print spooler to accept client connections: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers" `
                 -Name "RegisterSpoolerRemoteRpcEndPoint" `
                 -Type DWord `
                 -Value 2

# Configure Redirection Guard: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                 -Name "fBlockRedirectedEndpoints" `
                 -Type DWord `
                 -Value 1

# Configure RPC connection settings: Protocol to use for outgoing RPC: RPC over TCP
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc" `
                 -Name "DefaultProtocol" `
                 -Type String `
                 -Value "ncacn_tcp"

# Configure RPC connection settings: Use authentication for outgoing RPC: default
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc" `
                 -Name "EnableAuthEpResolution" `
                 -Type DWord `
                 -Value 1

# Configure RPC listener settings: Protocols for incoming RPC: RPC over TCP
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc" `
                 -Name "EnabledProtocols" `
                 -Type String `
                 -Value "ncacn_tcp"

# Configure RPC listener settings: Authentication protocol for incoming RPC: negotiate
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc" `
                 -Name "DefaultAuthServices" `
                 -Type DWord `
                 -Value 9

# Configure RPC over TCP port: 0
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc" `
                 -Name "ServerTcpPort" `
                 -Type DWord `
                 -Value 0

# Limits print driver installation to Administrators: enabled
$pointAndPrintPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
if (-not (Test-Path $pointAndPrintPath)) {
    New-Item -Path $pointAndPrintPath -Force | Out-Null
}
Set-RegistryValue -Path $pointAndPrintPath -Name "RestrictDriverInstallationToAdministrators" -Type DWord -Value 1

# Point and Print restrictions - Show warning and elevation prompt
Set-RegistryValue -Path $pointAndPrintPath -Name "NoWarningNoElevationOnInstall" -Type DWord -Value 0
Set-RegistryValue -Path $pointAndPrintPath -Name "UpdatePromptSettings" -Type DWord -Value 2

# Turn off notifications network usage: enabled
$pushNotificationsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications"
if (-not (Test-Path $pushNotificationsPath)) {
    New-Item -Path $pushNotificationsPath -Force | Out-Null
}
Set-RegistryValue -Path $pushNotificationsPath -Name "DisableCloudNotifications" -Type DWord -Value 1

# Include command line in process creation events: enabled
$auditPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
if (-not (Test-Path $auditPath)) {
    New-Item -Path $auditPath -Force | Out-Null
}
Set-RegistryValue -Path $auditPath -Name "ProcessCreationIncludeCmdLine_Enabled" -Type DWord -Value 1

# Encryption Oracle Remediation: force updated clients
$credSSPPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters"
if (-not (Test-Path $credSSPPath)) {
    New-Item -Path $credSSPPath -Force | Out-Null
}
Set-RegistryValue -Path $credSSPPath -Name "AllowEncryptionOracle" -Type DWord -Value 2

# Remote host allows delegation of non-exportable credentials: enabled
$credDelegationPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation"
if (-not (Test-Path $credDelegationPath)) {
    New-Item -Path $credDelegationPath -Force | Out-Null
}
Set-RegistryValue -Path $credDelegationPath -Name "AllowProtectedCreds" -Type DWord -Value 1

# Virtualization based security
$deviceGuardPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard"
if (-not (Test-Path $deviceGuardPath)) {
    New-Item -Path $deviceGuardPath -Force | Out-Null
}
Set-RegistryValue -Path $deviceGuardPath -Name "EnableVirtualizationBasedSecurity" -Type DWord -Value 1
Set-RegistryValue -Path $deviceGuardPath -Name "PlatformSecurityLevel" -Type DWord -Value 1
Set-RegistryValue -Path $deviceGuardPath -Name "RequireSecureLaunch" -Type DWord -Value 1

# Prevent device metadata retrieval from the internet: enabled
$deviceMetadataPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Device Metadata"
if (-not (Test-Path $deviceMetadataPath)) {
    New-Item -Path $deviceMetadataPath -Force | Out-Null
}
Set-RegistryValue -Path $deviceMetadataPath -Name "PreventDeviceMetadataFromNetwork" -Type DWord -Value 1

# Boot-Start driver initialization policy: good, unknown, bad but critical
$earlyLaunchPath = "HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch"
if (-not (Test-Path $earlyLaunchPath)) {
    New-Item -Path $earlyLaunchPath -Force | Out-Null
}
Set-RegistryValue -Path $earlyLaunchPath -Name "DriverLoadPolicy" -Type DWord -Value 3

# Registry and security policy processing
Write-Progress -Activity "System Hardening" -Status "Step 22/38: Configuring registry and policy processing" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring Registry and Security Policy Processing..."
# Configure registry policy processing - Do not apply during periodic background: false
$groupPolicyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System\GroupPolicy"
if (-not (Test-Path $groupPolicyPath)) {
    New-Item -Path $groupPolicyPath -Force | Out-Null
}
Set-RegistryValue -Path $groupPolicyPath -Name "DisableBkGndRegistryPolicy" -Type DWord -Value 0
# Process even if GPO not changed: true
Set-RegistryValue -Path $groupPolicyPath -Name "NoGPOListChanges" -Type DWord -Value 0

# Security policy processing
$secEditPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System\GroupPolicy\SecEdit"
if (-not (Test-Path $secEditPath)) {
    New-Item -Path $secEditPath -Force | Out-Null
}
# Do not apply during periodic background: false
Set-RegistryValue -Path $secEditPath -Name "DisableBkGndSecurityPolicy" -Type DWord -Value 0
# Process even if GPO not changed: true
Set-RegistryValue -Path $secEditPath -Name "NoGPOListChanges" -Type DWord -Value 0

# Continue experiences on this device: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableCdp" -Type DWord -Value 0

# Turn off background refresh of Group Policy: disabled (set to 0 to allow)
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System\GroupPolicy" -Name "DisableBkGndPolicy" -Type DWord -Value 0

# Turn off downloading of print drivers over HTTP: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers" -Name "DisableWebPnPDownload" -Type DWord -Value 1

# Turn off handwriting personalization data sharing: enabled
$handwritingErrorReportsPath = "HKLM:\SOFTWARE\Policies\Microsoft\HandwritingErrorReports"
if (-not (Test-Path $handwritingErrorReportsPath)) {
    New-Item -Path $handwritingErrorReportsPath -Force | Out-Null
}
Set-RegistryValue -Path $handwritingErrorReportsPath -Name "PreventHandwritingDataSharing" -Type DWord -Value 1

# Turn off handwriting recognition error reporting: enabled
Set-RegistryValue -Path $handwritingErrorReportsPath -Name "PreventHandwritingErrorReports" -Type DWord -Value 1

# Turn off Internet Connection Wizard if referring to Microsoft.com: enabled
$icwPath = "HKLM:\SOFTWARE\Policies\Microsoft\Internet Connection Wizard"
if (-not (Test-Path $icwPath)) {
    New-Item -Path $icwPath -Force | Out-Null
}
Set-RegistryValue -Path $icwPath -Name "DisableICW" -Type DWord -Value 1

# Turn off Internet download for Web publishing wizards: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "DisableWebPublishingWizard" -Type DWord -Value 1

# Turn off printing over HTTP: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers" -Name "DisableHTTPPrinting" -Type DWord -Value 1

# Turn off Registration if URL referring to Microsoft.com: enabled
$registrationWizardPath = "HKLM:\SOFTWARE\Policies\Microsoft\RegistrationWizard"
if (-not (Test-Path $registrationWizardPath)) {
    New-Item -Path $registrationWizardPath -Force | Out-Null
}
Set-RegistryValue -Path $registrationWizardPath -Name "DisableRegistration" -Type DWord -Value 1

# Turn off Search Companion content file updates: enabled
$searchCompanionPath = "HKLM:\SOFTWARE\Policies\Microsoft\SearchCompanion"
if (-not (Test-Path $searchCompanionPath)) {
    New-Item -Path $searchCompanionPath -Force | Out-Null
}
Set-RegistryValue -Path $searchCompanionPath -Name "DisableContentFileUpdates" -Type DWord -Value 1

# Turn off the "Order Prints": enabled
$photoPrintingWizardPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PhotoPrintingWizard"
if (-not (Test-Path $photoPrintingWizardPath)) {
    New-Item -Path $photoPrintingWizardPath -Force | Out-Null
}
Set-RegistryValue -Path $photoPrintingWizardPath -Name "DisableOnlinePrints" -Type DWord -Value 1

# Turn off the "Publish to Web" task: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "DisablePublishToWebTask" -Type DWord -Value 1

# Turn off the Windows Messenger CEIP: enabled
$messengerCEIPPath = "HKLM:\SOFTWARE\Policies\Microsoft\Messenger\CEIP"
if (-not (Test-Path $messengerCEIPPath)) {
    New-Item -Path $messengerCEIPPath -Force | Out-Null
}
Set-RegistryValue -Path $messengerCEIPPath -Name "DisableCEIP" -Type DWord -Value 1

# Turn off Windows CEIP: enabled
$sqmClientPath = "HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows"
if (-not (Test-Path $sqmClientPath)) {
    New-Item -Path $sqmClientPath -Force | Out-Null
}
Set-RegistryValue -Path $sqmClientPath -Name "CEIPEnable" -Type DWord -Value 0

# Turn off Windows Error Reporting: enabled
$errorReportingPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting"
if (-not (Test-Path $errorReportingPath)) {
    New-Item -Path $errorReportingPath -Force | Out-Null
}
Set-RegistryValue -Path $errorReportingPath -Name "Disabled" -Type DWord -Value 1

# Password Policies (Complexity and Length)
Write-Progress -Activity "System Hardening" -Status "Step 23/38: Configuring password policies" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring Password Policies..."
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "PasswordComplexity" -Type DWord -Value 1
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" -Name "MinimumPasswordLength" -Type DWord -Value 15
# Enable password encryption (no reversible encryption):
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "ClearTextPassword" -Type DWord -Value 0

# Allow Custom SSPs and APs: disabled
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "DisableCustomSSPs" -Type DWord -Value 1

# LSASS as a protected process: enabled
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Type DWord -Value 1

# Credential Guard: enabled (Veeam SCA recommendation)
# Note: Credential Guard requires virtualization-based security (VBS) and typically UEFI + Secure Boot.
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" -Name "EnableVirtualizationBasedSecurity" -Type DWord -Value 1
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" -Name "RequirePlatformSecurityFeatures" -Type DWord -Value 1

# Credential Guard flag (LSA): 0=disabled, 1=enabled, 2=enabled without UEFI persistence
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LsaCfgFlags" -Type DWord -Value 1

# Disallow copying user input methods to system account for sign-in: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "DisallowCopyingInputMethodsToSystemAccount" -Type DWord -Value 1

# Sign-in UI Settings
Write-Progress -Activity "System Hardening" -Status "Step 24/38: Configuring sign-in UI settings" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring Sign-in UI Settings..."
# Block user from showing account details: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" `
                -Name "BlockUserFromShowingAccountDetailsOnSignin" `
                -Type DWord `
                -Value 1

# Do not display network selection UI: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" `
                -Name "DontDisplayNetworkSelectionUI" `
                -Type DWord `
                -Value 1

# Turn off app notifications on lock screen: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" `
                -Name "DisableLockScreenAppNotifications" `
                -Type DWord `
                -Value 1

# Turn off picture password sign-in: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" `
                -Name "BlockDomainPicturePassword" `
                -Type DWord `
                -Value 1

# Turn on convenience PIN sign-in: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" `
                -Name "AllowDomainPINLogon" `
                -Type DWord `
                -Value 0

# Require a password when a computer wakes:
Write-Progress -Activity "System Hardening" -Status "Step 25/38: Configuring wake-up password requirement" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring power settings for wake-up password requirements..."
powercfg /SETDCVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 1
powercfg /SETACVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 1

# Remote Assistance settings: disabled
Write-Progress -Activity "System Hardening" -Status "Step 26/38: Disabling Remote Assistance and RPC settings" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Disabling Remote Assistance settings..."
$terminalServicesPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
if (-not (Test-Path $terminalServicesPath)) {
    New-Item -Path $terminalServicesPath -Force | Out-Null
}
Set-RegistryValue -Path $terminalServicesPath -Name "fAllowToGetHelp" -Type DWord -Value 0
Set-RegistryValue -Path $terminalServicesPath -Name "fAllowUnsolicited" -Type DWord -Value 0

# Enable RPC Endpoint Mapper Client Auth: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc" `
                -Name "EnableAuthEpResolution" `
                -Type DWord `
                -Value 1

# Restrict Unauthenticated RPC clients: authenticated
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc" `
                -Name "RestrictRemoteClients" `
                -Type DWord `
                -Value 1

# MSDT interactive communication with support provider: disabled
Write-Progress -Activity "System Hardening" -Status "Step 27/38: Applying additional security policies" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
$msdtPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnosticsProvider\Policy"
if (-not (Test-Path $msdtPath)) {
    New-Item -Path $msdtPath -Force | Out-Null
}
Set-RegistryValue -Path $msdtPath -Name "DisableQueryRemoteServer" -Type DWord -Value 1

# PerfTrack: disabled
$perfTrackPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WDI\{9C5A3C52-EE91-4AFA-9A20-101346A0F8A3}"
if (-not (Test-Path $perfTrackPath)) {
    New-Item -Path $perfTrackPath -Force | Out-Null
}
Set-RegistryValue -Path $perfTrackPath -Name "ScenarioExecutionEnabled" -Type DWord -Value 0

# Windows NTP Client: enabled, Windows NTP Server: disabled
$ntpClientPath = "HKLM:\SOFTWARE\Policies\Microsoft\W32time\TimeProviders\NtpClient"
$ntpServerPath = "HKLM:\SOFTWARE\Policies\Microsoft\W32time\TimeProviders\NtpServer"
if (-not (Test-Path $ntpClientPath)) {
    New-Item -Path $ntpClientPath -Force | Out-Null
}
if (-not (Test-Path $ntpServerPath)) {
    New-Item -Path $ntpServerPath -Force | Out-Null
}
Set-RegistryValue -Path $ntpClientPath -Name "Enabled" -Type DWord -Value 1
Set-RegistryValue -Path $ntpServerPath -Name "Enabled" -Type DWord -Value 0

# Allow Microsoft accounts to be optional: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" `
                -Name "MSAOptional" `
                -Type DWord `
                -Value 1

# Disallow Autoplay for non-volume devices: enabled
$explorerPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer"
if (-not (Test-Path $explorerPath)) {
    New-Item -Path $explorerPath -Force | Out-Null
}
Set-RegistryValue -Path $explorerPath -Name "NoAutoplayfornonVolume" -Type DWord -Value 1

# Turn off Autoplay: all drives
Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" `
                -Name "NoDriveTypeAutoRun" `
                -Type DWord `
                -Value 255

# Set default behavior for AutoRun: do not execute any autorun commands
Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" `
                -Name "NoAutorun" `
                -Type DWord `
                -Value 1

# Configure enhanced anti-spoofing: enabled
$facialFeaturesPath = "HKLM:\SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures"
if (-not (Test-Path $facialFeaturesPath)) {
    New-Item -Path $facialFeaturesPath -Force | Out-Null
}
Set-RegistryValue -Path $facialFeaturesPath -Name "EnhancedAntiSpoofing" -Type DWord -Value 1

# Allow Use of Camera: disabled
$cameraPath = "HKLM:\SOFTWARE\Policies\Microsoft\Camera"
if (-not (Test-Path $cameraPath)) {
    New-Item -Path $cameraPath -Force | Out-Null
}
Set-RegistryValue -Path $cameraPath -Name "AllowCamera" -Type DWord -Value 0

# Turn off cloud consumer account state content: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent" `
                -Name "DisableConsumerAccountStateContent" `
                -Type DWord `
                -Value 1

# Turn off cloud optimized content: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent" `
                -Name "DisableCloudOptimizedContent" `
                -Type DWord `
                -Value 1

# Turn off Microsoft consumer experiences: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent" `
                -Name "DisableWindowsConsumerFeatures" `
                -Type DWord `
                -Value 1

# Require pin for pairing: enabled - always
$connectPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Connect"
if (-not (Test-Path $connectPath)) {
    New-Item -Path $connectPath -Force | Out-Null
}
Set-RegistryValue -Path $connectPath -Name "RequirePinForPairing" -Type DWord -Value 1

# Enumerate administrator accounts on elevation: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
                -Name "FilterAdministratorToken" `
                -Type DWord `
                -Value 1

# Allow Diagnostic Data: enabled - diagnostic data off
$dataCollectionPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection"
if (-not (Test-Path $dataCollectionPath)) {
    New-Item -Path $dataCollectionPath -Force | Out-Null
}
Set-RegistryValue -Path $dataCollectionPath -Name "AllowTelemetry" -Type DWord -Value 0

# Configure Authenticated Proxy usage for Telemetry: disable authenticated proxy usage
Set-RegistryValue -Path $dataCollectionPath -Name "DisableEnterpriseAuthProxy" -Type DWord -Value 1

# Disable OneSettings Downloads: enabled
Set-RegistryValue -Path $dataCollectionPath -Name "DisableOneSettingsDownloads" -Type DWord -Value 1

# Do not show feedback notifications: enabled
$siufPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\SIUF"
if (-not (Test-Path $siufPath)) {
    New-Item -Path $siufPath -Force | Out-Null
}
Set-RegistryValue -Path $siufPath -Name "DisableNotifications" -Type DWord -Value 1

# Enable OneSettings Auditing: enabled
Set-RegistryValue -Path $dataCollectionPath -Name "EnableOneSettingsAuditing" -Type DWord -Value 1

# Limit Diagnostic Log Collection: enabled
Set-RegistryValue -Path $dataCollectionPath -Name "LimitDiagnosticLogCollection" -Type DWord -Value 1

# Limit Dump Collection: enabled
Set-RegistryValue -Path $dataCollectionPath -Name "LimitDumpCollection" -Type DWord -Value 1

# App Installer settings: disabled
$appInstallerPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller"
if (-not (Test-Path $appInstallerPath)) {
    New-Item -Path $appInstallerPath -Force | Out-Null
}
Set-RegistryValue -Path $appInstallerPath -Name "EnableAppInstaller" -Type DWord -Value 0
Set-RegistryValue -Path $appInstallerPath -Name "EnableAppInstallerExpFeatures" -Type DWord -Value 0
Set-RegistryValue -Path $appInstallerPath -Name "EnableHashOverride" -Type DWord -Value 0
Set-RegistryValue -Path $appInstallerPath -Name "EnableAppInstallerProtocol" -Type DWord -Value 0

# Event log size and behavior (Application, Security, Setup, System)
Write-Progress -Activity "System Hardening" -Status "Step 28/38: Configuring Event Log sizes" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring Event Log sizes..."
function Set-EventLogMaxSize {
    param (
        [string]$LogName,
        [int]$MaxSizeKB
    )
    $eventLogPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\{0}" -f $LogName
    Set-RegistryValue -Path $eventLogPath -Name "MaxSize" -Type DWord -Value $MaxSizeKB
}

# Application Log
Set-EventLogMaxSize -LogName "Application" -MaxSizeKB 32768

# Security Log
Set-EventLogMaxSize -LogName "Security" -MaxSizeKB 196608

# Setup Log
Set-EventLogMaxSize -LogName "Setup" -MaxSizeKB 32768

# System Log
Set-EventLogMaxSize -LogName "System" -MaxSizeKB 32768

# Turn off location: enabled
Write-Progress -Activity "System Hardening" -Status "Step 29/38: Disabling location services" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Disabling location services..."
$locationAndSensorsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors"
if (-not (Test-Path $locationAndSensorsPath)) {
    New-Item -Path $locationAndSensorsPath -Force | Out-Null
}
Set-RegistryValue -Path $locationAndSensorsPath -Name "DisableLocation" -Type DWord -Value 1

# Allow Message Service Cloud Sync: disabled
$messagingPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Messaging"
if (-not (Test-Path $messagingPath)) {
    New-Item -Path $messagingPath -Force | Out-Null
}
Set-RegistryValue -Path $messagingPath -Name "AllowMessageSync" -Type DWord -Value 0

# Block all consumer Microsoft account user authentication: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" `
                -Name "NoConnectedUser" `
                -Type DWord `
                -Value 3

# Configure local setting override for Microsoft MAPS: disabled
$spyNetPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\SpyNet"
if (-not (Test-Path $spyNetPath)) {
    New-Item -Path $spyNetPath -Force | Out-Null
}
Set-RegistryValue -Path $spyNetPath -Name "LocalSettingOverride" -Type DWord -Value 0

# Join Microsoft MAPS: disabled
Set-RegistryValue -Path $spyNetPath -Name "SpyNetReporting" -Type DWord -Value 0

# Configure Attack Surface Reduction rules: enabled
$asrPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR"
if (-not (Test-Path $asrPath)) {
    New-Item -Path $asrPath -Force | Out-Null
}
Set-RegistryValue -Path $asrPath -Name "ASRRules" -Type DWord -Value 1

# Prevent users and apps from accessing dangerous websites: block
$smartScreenPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\SmartScreen"
if (-not (Test-Path $smartScreenPath)) {
    New-Item -Path $smartScreenPath -Force | Out-Null
}
Set-RegistryValue -Path $smartScreenPath -Name "ConfigureAppInstallControl" -Type DWord -Value 2

# Turn off Microsoft Defender AntiVirus: disabled (AV on)
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" `
                -Name "DisableAntiSpyware" `
                -Type DWord `
                -Value 0

# Prevent usage of OneDrive for file storage: enabled
$oneDrivePath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive"
if (-not (Test-Path $oneDrivePath)) {
    New-Item -Path $oneDrivePath -Force | Out-Null
}
Set-RegistryValue -Path $oneDrivePath -Name "DisableFileSyncNGSC" -Type DWord -Value 1

# RDP Settings
Write-Progress -Activity "System Hardening" -Status "Step 30/38: Configuring RDP settings" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring RDP Settings..."
# Restrict RDS users to a single session: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "fSingleSessionPerUser" `
                -Type DWord `
                -Value 1

# Allow UI Automation redirection: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "fDisableUARedirection" `
                -Type DWord `
                -Value 1

# Do not allow COM/LPT/drive/location/PlugAndPlay/WebAuthn redirection: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "fDisableCcm" `
                -Type DWord `
                -Value 1
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "fDisableLPT" `
                -Type DWord `
                -Value 1
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "fDisableCdm" `
                -Type DWord `
                -Value 1
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "fDisablePNPRedir" `
                -Type DWord `
                -Value 1
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "fDisableWebAuthnRedir" `
                -Type DWord `
                -Value 1

# Always prompt for password upon connection: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "fPromptForPassword" `
                -Type DWord `
                -Value 1

# Require secure RPC communication: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "fEncryptRPCTraffic" `
                -Type DWord `
                -Value 1

# Require specific security layer: SSL (2)
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "SecurityLayer" `
                -Type DWord `
                -Value 2

# Require NLA: enabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "UserAuthentication" `
                -Type DWord `
                -Value 1

# Set client connection encryption level: High (3)
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "MinEncryptionLevel" `
                -Type DWord `
                -Value 3

# Set time limit for active but idle sessions: 15 minutes
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "MaxIdleTime" `
                -Type DWord `
                -Value 900000

# Set time limit for disconnected sessions: 1 minute
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" `
                -Name "MaxDisconnectionTime" `
                -Type DWord `
                -Value 60000

# Turn off KMS Client Online AVS Validation: enabled
$KMSOnlineAVSValid = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Software Protection Platform"
if (-not (Test-Path $KMSOnlineAVSValid)) {
    New-Item -Path $KMSOnlineAVSValid -Force | Out-Null
}
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Software Protection Platform" `
                -Name "NoCbsAvsValidation" `
                -Type DWord `
                -Value 1

# Configure Windows Defender SmartScreen: warn and prevent bypass
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" `
                -Name "EnableSmartScreen" `
                -Type DWord `
                -Value 1
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" `
                -Name "ConfigureAppInstallControl" `
                -Type DWord `
                -Value 2

# Allow suggested apps in Windows Ink Workspace: disabled
$WindowsInkWSPath = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace"
if (-not (Test-Path $WindowsInkWSPath)) {
    New-Item -Path $WindowsInkWSPath -Force | Out-Null
}
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace" `
                -Name "AllowSuggestedAppsInWindowsInkWorkspace" `
                -Type DWord `
                -Value 0

# Allow Windows Ink Workspace: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace" `
                -Name "AllowWindowsInkWorkspace" `
                -Type DWord `
                -Value 0

# Sign-in and lock last interactive user automatically after a restart: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
                -Name "DisableAutomaticRestartSignOn" `
                -Type DWord `
                -Value 1

# Turn on PowerShell Script Block Logging: enabled
$scriptBlockLoggingPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
if (-not (Test-Path $scriptBlockLoggingPath)) {
    New-Item -Path $scriptBlockLoggingPath -Force | Out-Null
}
Set-RegistryValue -Path $scriptBlockLoggingPath -Name "EnableScriptBlockLogging" -Type DWord -Value 1

# Turn on PowerShell Transcription: enabled
$transcriptionPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"
if (-not (Test-Path $transcriptionPath)) {
    New-Item -Path $transcriptionPath -Force | Out-Null
}
Set-RegistryValue -Path $transcriptionPath -Name "EnableTranscripting" -Type DWord -Value 1

# WinRM Client settings
Write-Progress -Activity "System Hardening" -Status "Step 31/38: Configuring WinRM settings" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring WinRM Client settings..."
$winrmClientPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client"
if (-not (Test-Path $winrmClientPath)) {
    New-Item -Path $winrmClientPath -Force | Out-Null
}
Set-RegistryValue -Path $winrmClientPath -Name "AllowBasic" -Type DWord -Value 0
Set-RegistryValue -Path $winrmClientPath -Name "AllowUnencryptedTraffic" -Type DWord -Value 0
Set-RegistryValue -Path $winrmClientPath -Name "AllowDigest" -Type DWord -Value 0

# WinRM Service
Write-Log "Configuring WinRM Service settings..."
$winrmServicePath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"
if (-not (Test-Path $winrmServicePath)) {
    New-Item -Path $winrmServicePath -Force | Out-Null
}
Set-RegistryValue -Path $winrmServicePath -Name "AllowBasic" -Type DWord -Value 0
Set-RegistryValue -Path $winrmServicePath -Name "AllowUnencryptedTraffic" -Type DWord -Value 0
Set-RegistryValue -Path $winrmServicePath -Name "DisableRunAs" -Type DWord -Value 1
Set-RegistryValue -Path $winrmServicePath -Name "DisableAutoConfig" -Type DWord -Value 1

# Windows Remote Shell: disabled
Write-Progress -Activity "System Hardening" -Status "Step 32/38: Disabling Windows Remote Shell" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Disabling Windows Remote Shell..."
$winrsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\WinRS"
if (-not (Test-Path $winrsPath)) {
    New-Item -Path $winrsPath -Force | Out-Null
}
Set-RegistryValue -Path $winrsPath -Name "AllowRemoteShellAccess" -Type DWord -Value 0

# WinRM service: disabled (Veeam SCA recommendation)
# Important: This will disable remote PowerShell/WinRM management. Ensure this aligns with your operational model.
Set-ServiceState -Name "WinRM" -StartupType Disabled -Component "Service"

# App and browser protection:
Write-Progress -Activity "System Hardening" -Status "Step 33/38: Configuring App and Browser Protection" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring App and Browser Protection..."
$appBrowserProtectionPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Security Center\App And Browser Protection"
if (-not (Test-Path $appBrowserProtectionPath)) {
    New-Item -Path $appBrowserProtectionPath -Force | Out-Null
}
Set-RegistryValue -Path $appBrowserProtectionPath -Name "DisallowExploitProtectionOverride" -Type DWord -Value 1

# Legacy Policies:
Write-Progress -Activity "System Hardening" -Status "Step 34/38: Configuring legacy policies" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Configuring Legacy Policies..."
# No auto-restart with logged on users: disabled
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" `
                -Name "NoAutoRebootWithLoggedOnUsers" `
                -Type DWord `
                -Value 0

# Select when Preview Builds and Feature Updates are received: enabled - 180 days
$deferUpgradePath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\DeferUpgrade"
if (-not (Test-Path $deferUpgradePath)) {
    New-Item -Path $deferUpgradePath -Force | Out-Null
}
Set-RegistryValue -Path $deferUpgradePath -Name "DeferFeatureUpdates" -Type DWord -Value 1
Set-RegistryValue -Path $deferUpgradePath -Name "DeferFeatureUpdatesPeriodInDays" -Type DWord -Value 180

# Select when Quality Updates are received: enabled - 0 days
Set-RegistryValue -Path $deferUpgradePath -Name "DeferQualityUpdates" -Type DWord -Value 1
Set-RegistryValue -Path $deferUpgradePath -Name "DeferQualityUpdatesPeriodInDays" -Type DWord -Value 0

# Disable remote UAC to be able to use the service account for Veeam services
Write-Progress -Activity "System Hardening" -Status "Step 35/38: Disabling Remote UAC" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "Disabling remote UAC for service accounts..."
$remoteUACPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
if (-not (Test-Path $remoteUACPath)) {
    New-Item -Path $remoteUACPath -Force | Out-Null
}
Set-RegistryValue -Path $remoteUACPath -Name "LocalAccountTokenFilterPolicy" -Type DWord -Value 1

# Prompt if WinRE should be disabled and the recovery partition will be deleted
if ($null -eq $ApplyWinRE) {
    Write-Host ""
    Write-Host "Please select if the the Windows recovery partition shall be deleted:"
    Write-Host "1 - Delete recovery partition and disable WinRE (recommended)"
    Write-Host "2 - Keep recovery partition"
    Write-Host ""
    $raw = Read-Host "Enter selection (1 or 2, default: 2)"

    if ([string]::IsNullOrWhiteSpace($raw)) {
        $ApplyWinRE = $false
    }
    elseif ($raw -match '^(?i)(1|y|yes|apply)$') {
        $ApplyWinRE = $true
    }
    elseif ($raw -match '^(?i)(2|n|no|skip)$') {
        $ApplyWinRE = $false
    }
    else {
        Write-Host ("[WARN] Unrecognized selection '{0}'. Falling back to 'Skip'." -f $raw)
        $ApplyWinRE = $false
    }
}

Write-Log ("WinRE section consent: {0}" -f $(if ($ApplyWinRE) {'granted'} else {'denied'})) -Component "WinRE"

if ($ApplyWinRE) {
    Write-Progress -Activity "System Hardening" -Status "Step 36/38: Removing recovery partition and extending C: drive" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
    $Script:CurrentStep++

    $Component = "WinRE"

    # Safety controls
    $ForceWinRERemoval = $false  # Set to $true only if you fully understand the risks and need to override safeguards

    # Log WinRE status BEFORE
    try {
        Write-Log "Capturing current WinRE configuration (reagentc /info)..." -Component $Component
        $winreInfoBefore = (reagentc /info 2>&1 | Out-String).Trim()
        if ($winreInfoBefore) { Write-Log $winreInfoBefore -Component $Component }
    } catch {
        Write-Log ("Failed to query WinRE state. Error: {0}" -f $_.Exception.Message) -Level warn -Component $Component
    }

    # Identify system disk (disk where C: resides)
    $cPartition = Get-Partition | Where-Object { $_.DriveLetter -eq "C" } | Select-Object -First 1
    if (-not $cPartition) {
        Write-Log "C: partition not found. Aborting WinRE removal section." -Level error -Status failed -Component $Component
        throw "C partition not found."
    }

    $systemDiskNumber = [int]$cPartition.DiskNumber
    Write-DiskLayoutSnapshot -DiskNumber $systemDiskNumber -Component $Component

    # Disable Windows Recovery Environment (WinRE)
    Write-Log "Disabling Windows Recovery Environment (WinRE)..." -Component $Component
    $disableOut = (reagentc /disable 2>&1 | Out-String).Trim()
    if ($disableOut) { Write-Log $disableOut -Component $Component }
    Start-Sleep -Seconds 2

    # Find Recovery partitions on the SYSTEM disk only
    Write-Log ("Searching for Recovery partition(s) on system disk {0}..." -f $systemDiskNumber) -Component $Component
    $recoveryPartitions = Get-Partition -DiskNumber $systemDiskNumber | Where-Object { $_.Type -eq 'Recovery' }

    if (-not $recoveryPartitions -or $recoveryPartitions.Count -eq 0) {
        Write-Log "No Recovery partition found on the system disk. Skipping recovery partition deletion." -Component $Component
    }
    else {
        if ($recoveryPartitions.Count -gt 1 -and -not $ForceWinRERemoval) {
            Write-Log ("Multiple Recovery partitions detected on system disk {0}. For safety, skipping deletion. Set `$ForceWinRERemoval = `$true to override." -f $systemDiskNumber) -Level warn -Component $Component
        }
        else {
            # Pick the most likely WinRE partition (best-effort): no drive letter, small size typical of WinRE
            $candidate = $recoveryPartitions |
                Where-Object { -not $_.DriveLetter } |
                Sort-Object Size |
                Select-Object -First 1

            if (-not $candidate) { $candidate = $recoveryPartitions | Select-Object -First 1 }

            $diskNumber = [int]$candidate.DiskNumber
            $partitionNumber = [int]$candidate.PartitionNumber

            Write-Log ("Recovery partition candidate: Disk {0}, Partition {1}, Size {2} MB" -f $diskNumber, $partitionNumber, [Math]::Round($candidate.Size/1MB,0)) -Component $Component

            # Final safety: ensure target is NOT the C: partition
            if ($partitionNumber -eq [int]$cPartition.PartitionNumber -and -not $ForceWinRERemoval) {
                Write-Log "Safety check failed: recovery candidate equals C: partition. Skipping deletion." -Level error -Status failed -Component $Component
            }
            else {
                Write-Log "Creating diskpart script to delete the Recovery partition..." -Component $Component
                $diskpartScript = @"
select disk $diskNumber
select partition $partitionNumber
detail partition
delete partition override
"@
                $scriptPath = Join-Path $env:TEMP "delete_recovery_partition.txt"
                $diskpartScript | Set-Content -Path $scriptPath -Encoding ASCII

                Write-Log "Running diskpart to delete the Recovery partition..." -Component $Component
                Start-Process -FilePath "diskpart.exe" -ArgumentList "/s `"$scriptPath`"" -Wait -WindowStyle Hidden

                # Cleanup
                Remove-Item -Path $scriptPath -Force -ErrorAction SilentlyContinue
                Write-Log "Recovery partition deleted." -Level success -Status changed -Component $Component

                # Refresh disk layout snapshot AFTER deletion
                Start-Sleep -Seconds 2
                Write-DiskLayoutSnapshot -DiskNumber $systemDiskNumber -Component $Component

                # Extend C: partition safely (prefer Resize-Partition)
                Write-Log "Extending C: partition to the maximum supported size..." -Component $Component
                try {
                    $supported = Get-PartitionSupportedSize -DiskNumber $systemDiskNumber -PartitionNumber $cPartition.PartitionNumber -ErrorAction Stop
                    if ($supported.SizeMax -gt $cPartition.Size) {
                        Resize-Partition -DiskNumber $systemDiskNumber -PartitionNumber $cPartition.PartitionNumber -Size $supported.SizeMax -ErrorAction Stop
                        Write-Log "C: partition extended successfully (Resize-Partition)." -Level success -Status changed -Component $Component
                    } else {
                        Write-Log "C: partition already at maximum supported size." -Level info -Status alreadycompliant -Component $Component
                    }
                } catch {
                    Write-Log ("Resize-Partition failed ({0}). Falling back to diskpart extend..." -f $_.Exception.Message) -Level warn -Component $Component

                    $diskpartScript = @"
select disk $systemDiskNumber
select partition $($cPartition.PartitionNumber)
extend
"@
                    $scriptPath = Join-Path $env:TEMP "extend_c_partition.txt"
                    $diskpartScript | Set-Content -Path $scriptPath -Encoding ASCII
                    Start-Process -FilePath "diskpart.exe" -ArgumentList "/s `"$scriptPath`"" -Wait -WindowStyle Hidden
                    Remove-Item -Path $scriptPath -Force -ErrorAction SilentlyContinue
                    Write-Log "C: partition extend attempted (diskpart)." -Level success -Status changed -Component $Component
                }
            }
        }
    }

    # Disable related services (idempotent)
    Write-Progress -Activity "System Hardening" -Status "Step 37/38: Disabling recovery-related services and automount" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
    $Script:CurrentStep++

    Write-Log "Disabling dependent services..." -Component $Component
    $services = @("wercplsupport", "werSvc")
    foreach ($service in $services) {
        Set-ServiceState -Name $service -StartupType Disabled -StopService -Component $Component
    }
}

# Run diskpart to disable automount
$scriptPath = "$env:TEMP\disable_automount.txt"
@"
automount disable
exit
"@ | Set-Content -Path $scriptPath -Encoding ASCII

Start-Process -FilePath "diskpart.exe" -ArgumentList "/s $scriptPath" -Wait -WindowStyle Hidden
Remove-Item -Path $scriptPath -Force -ErrorAction SilentlyContinue

Write-Log "Automount disabled successfully!" -Level "success"

# Finalizing the script
Write-Progress -Activity "System Hardening" -Status "Step 38/38: Finalizing script" -PercentComplete ([int](($Script:CurrentStep / $Script:TotalSteps) * 100))
$Script:CurrentStep++
Write-Log "All policies have been applied." -Level "success"
Write-Log "A reboot is recommended for all changes to take effect."
Write-Log "Please test this system thoroughly in a test environment before production use."
Write-Log "The output file is located at C:\Install."

if ($Script:IsNewInstall) {
# Delete the file
Remove-Item -Path "C:\Install\ntrights.exe" -Force -ErrorAction Stop
}

Write-Progress -Activity "System Hardening" -Completed

Write-Log "The system will reboot in 30 seconds..."

# --- Script timing: END ---
$Script:EndTime = Get-Date
$duration = $Script:EndTime - $Script:StartTime
Write-Log ("===== Script finished at {0} =====" -f $Script:EndTime.ToString("yyyy-MM-dd HH:mm:ss.fff zzz")) -Level "success"
Write-Log ("Total runtime: {0}d {1}h {2}m {3}s {4}ms" -f $duration.Days,$duration.Hours,$duration.Minutes,$duration.Seconds,$duration.Milliseconds)

if ($Script:EnableTranscript) {
    try { Stop-Transcript | Out-Null } catch { }
}

Start-Process "shutdown" -ArgumentList "-r","-t","30"
