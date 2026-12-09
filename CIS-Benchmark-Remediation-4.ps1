<#
.SYNOPSIS
    Remediates or rolls back failed CIS Benchmark controls from Amazon Inspector via Active Directory GPO.
.DESCRIPTION
    Creates/modifies a dedicated GPO to apply failed CIS Level 1 settings for Windows Server 2022/2025,
    while explicitly bypassing controls that restrict or block Remote Desktop Protocol (RDP) access.
.PARAMETER Action
    Specify 'Enable' to apply CIS remediations or 'Disable' to remove the GPO settings/rollback.
.PARAMETER GPOName
    Name of the Active Directory Group Policy Object to create or modify.
.PARAMETER TargetOU
    (Optional) Distinguished Name of the OU to link the GPO to (e.g., "OU=Servers,DC=example,DC=com").
.EXAMPLE
    .\Invoke-CISRemediation.ps1 -Action Enable -GPOName "CIS-WindowsServer-Hardening" -TargetOU "OU=AWS-Servers,DC=corp,DC=local"
.EXAMPLE
    .\Invoke-CISRemediation.ps1 -Action Disable -GPOName "CIS-WindowsServer-Hardening"
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $true)]
    [ValidateSet("Enable", "Disable")]
    [string]$Action,

    [Parameter(Mandatory = $false)]
    [string]$GPOName = "CIS-Benchmark-Remediation-4",

    [Parameter(Mandatory = $false)]
    [string]$TargetOU
)

Import-Module GroupPolicy -ErrorAction Stop

# ==============================================================================
# 1. REGISTRY-BASED GPO SETTINGS (Computer & User Configuration)
# ==============================================================================
$RegistryPolicies = @(
    # --- 18.10.4.2 Ensure 'Not allow per-user unsigned packages to install by default' is Enabled ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx"; ValueName = "BlockNonAdminUserInstall"; Type = "DWord"; EnableVal = 1 },

    # --- 18.10.43.11.1.1.2 Ensure 'Configure Remote Encryption Protection Mode' (Brute-Force Protection) is Enabled: Audit (2) or Block (1) ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Remediation\BehavioralNetworkBlocks\BruteForceProtection"; ValueName = "BruteForceProtectionAggressiveness"; Type = "DWord"; EnableVal = 2 },

    # --- 18.10.93.4.1 Ensure 'Manage preview builds' is Disabled ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuilds"; Type = "DWord"; EnableVal = 1 },
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuildsPolicyValue"; Type = "DWord"; EnableVal = 0 },

    # --- 18.10.93.4.2 Ensure 'Select when Preview Builds and Feature Updates are received' is Enabled: 180+ days ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferFeatureUpdates"; Type = "DWord"; EnableVal = 1 },
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferFeatureUpdatesPeriodInDays"; Type = "DWord"; EnableVal = 180 },

    # --- 18.10.93.4.3 Ensure 'Select when Quality Updates are received' is Enabled: 0 days ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferQualityUpdates"; Type = "DWord"; EnableVal = 1 },
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferQualityUpdatesPeriodInDays"; Type = "DWord"; EnableVal = 0 },

    # --- 18.6.14.1 Ensure 'Hardened UNC Paths' is Enabled for NETLOGON and SYSVOL ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"; ValueName = "\\*\NETLOGON"; Type = "String"; EnableVal = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1" },
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"; ValueName = "\\*\SYSVOL"; Type = "String"; EnableVal = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1" },

    # --- 18.6.7.1 / 18.6.7.6 Ensure 'Mandate the minimum version of SMB' (Server) is Enabled: 3.1.1 (0x311 = 785) ---
    @{ Context = "Computer"; Key = "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "MinSmb2Dialect"; Type = "DWord"; EnableVal = 0x0311 },

    # --- 18.6.7.3 Ensure 'Audit insecure guest logon' (Server) is Enabled ---
    @{ Context = "Computer"; Key = "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "AuditInsecureGuestLogon"; Type = "DWord"; EnableVal = 1 },

    # --- 18.6.7.4 Ensure 'Enable authentication rate limiter' (Server) is Enabled ---
    @{ Context = "Computer"; Key = "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "EnableAuthRateLimiter"; Type = "DWord"; EnableVal = 1 },

    # --- 18.6.7.5 Ensure 'Enable remote mailslots' (Server) is Disabled ---
    @{ Context = "Computer"; Key = "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "EnableMailslots"; Type = "DWord"; EnableVal = 0 },

    # --- 18.6.8.1 Ensure 'Audit insecure guest logon' (Workstation) is Enabled ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "AuditInsecureGuestLogon"; Type = "DWord"; EnableVal = 1 },

    # --- 18.6.8.3 Ensure 'Audit server does not support signing' (Workstation) is Enabled ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "AuditServerDoesNotSupportSigning"; Type = "DWord"; EnableVal = 1 },

    # --- 18.6.8.5 Ensure 'Enable remote mailslots' (Workstation) is Disabled ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "EnableMailslots"; Type = "DWord"; EnableVal = 0 },

    # --- 18.6.8.6 Ensure 'Mandate the minimum version of SMB' (Workstation) is Enabled: 3.1.1 (0x311 = 785) ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "MinSmb2Dialect"; Type = "DWord"; EnableVal = 0x0311 },

    # --- 18.6.8.7 Ensure 'Require Encryption' (Workstation) is Enabled ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "RequireEncryption"; Type = "DWord"; EnableVal = 1 },

    # --- 18.9.19.2 & 18.9.19.3 Configure registry policy processing ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"; ValueName = "NoBackgroundPolicy"; Type = "DWord"; EnableVal = 0 },
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"; ValueName = "NoGPOListChanges"; Type = "DWord"; EnableVal = 0 },

    # --- 18.9.19.4 & 18.9.19.5 Configure security policy processing ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"; ValueName = "NoBackgroundPolicy"; Type = "DWord"; EnableVal = 0 },
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"; ValueName = "NoGPOListChanges"; Type = "DWord"; EnableVal = 0 },

    # --- 18.9.25.2 Ensure 'Do not allow password expiration time longer than required by policy' (LAPS) is Enabled ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "ADPasswordExpirationProtectionEnabled"; Type = "DWord"; EnableVal = 1 },

    # --- 18.9.39.3 Ensure 'Configure SAM change password RPC methods policy' is Enabled: Block all (1) ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SAM"; ValueName = "SamChangePasswordRPCMethods"; Type = "DWord"; EnableVal = 1 },

    # --- 9.1.4, 9.2.4, 9.3.6 Windows Firewall Logging Paths ---
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\domainfw.log" },
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\privatefw.log" },
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\publicfw.log" },

    # --- User Configuration Controls (Section 19) ---
    # 19.5.1.1 Turn off toast notifications on the lock screen
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications"; ValueName = "NoToastApplicationNotificationOnLockScreen"; Type = "DWord"; EnableVal = 1 },
    # 19.7.26.1 Prevent users from sharing files within their profile
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; ValueName = "NoInplaceSharing"; Type = "DWord"; EnableVal = 1 },
    # 19.7.44.1 Always install with elevated privileges (User) -> Disabled (0)
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer"; ValueName = "AlwaysInstallElevated"; Type = "DWord"; EnableVal = 0 },
    # 19.7.5.1 Do not preserve zone information in file attachments -> Disabled (2)
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "SaveZoneInformation"; Type = "DWord"; EnableVal = 2 },
    # 19.7.5.2 Notify antivirus programs when opening attachments -> Enabled (3)
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "ScanWithAntiVirus"; Type = "DWord"; EnableVal = 3 },
    # 19.7.8.1 Configure Windows spotlight on lock screen -> Disabled (2)
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent"; ValueName = "ConfigureWindowsSpotlight"; Type = "DWord"; EnableVal = 2 },
    # 19.7.8.2 Do not suggest third-party content in Windows spotlight -> Enabled (1)
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableThirdPartySuggestions"; Type = "DWord"; EnableVal = 1 },
    # 19.7.8.5 Turn off Spotlight collection on Desktop -> Enabled (1)
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableSpotlightCollectionOnDesktop"; Type = "DWord"; EnableVal = 1 }
)

# ==============================================================================
# 2. ADVANCED AUDIT POLICY SUBCATEGORIES (Section 17)
# ==============================================================================
# Applied via GPO Machine\Microsoft\Windows NT\Audit\audit.csv
$AuditSettings = @(
    # Subcategory GUIDs & Inclusion Settings (1=Success, 2=Failure, 3=Success and Failure)
    @{ Subcategory = "Credential Validation"; GUID = "{0CCE923F-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Application Group Management"; GUID = "{0CCE9239-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Security Group Management"; GUID = "{0CCE9237-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "User Account Management"; GUID = "{0CCE9235-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Plug and Play Events"; GUID = "{0CCE9248-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "Process Creation"; GUID = "{0CCE922B-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "Account Lockout"; GUID = "{0CCE9217-69AE-11D9-BED3-505054503030}"; Setting = "Failure"; Value = 2 },
    @{ Subcategory = "Group Membership"; GUID = "{0CCE9249-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "Logoff"; GUID = "{0CCE9216-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "Logon"; GUID = "{0CCE9215-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Other Logon/Logoff Events"; GUID = "{0CCE921C-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Special Logon"; GUID = "{0CCE921B-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "Detailed File Share"; GUID = "{0CCE9244-69AE-11D9-BED3-505054503030}"; Setting = "Failure"; Value = 2 },
    @{ Subcategory = "File Share"; GUID = "{0CCE9224-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Other Object Access Events"; GUID = "{0CCE9227-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Removable Storage"; GUID = "{0CCE9245-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Audit Policy Change"; GUID = "{0CCE922F-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "Authentication Policy Change"; GUID = "{0CCE9230-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "Authorization Policy Change"; GUID = "{0CCE9231-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "MPSSVC Rule-Level Policy Change"; GUID = "{0CCE9232-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Other Policy Change Events"; GUID = "{0CCE9234-69AE-11D9-BED3-505054503030}"; Setting = "Failure"; Value = 2 },
    @{ Subcategory = "Sensitive Privilege Use"; GUID = "{0CCE9228-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "IPsec Driver"; GUID = "{0CCE9213-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Other System Events"; GUID = "{0CCE9214-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 },
    @{ Subcategory = "Security State Change"; GUID = "{0CCE9210-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "Security System Extension"; GUID = "{0CCE9211-69AE-11D9-BED3-505054503030}"; Setting = "Success"; Value = 1 },
    @{ Subcategory = "System Integrity"; GUID = "{0CCE9212-69AE-11D9-BED3-505054503030}"; Setting = "Success and Failure"; Value = 3 }
)

# ==============================================================================
# 3. SECURITY OPTIONS & USER RIGHTS ASSIGNMENT (Section 2 - GptTmpl.inf)
# ==============================================================================
# NOTE: 2.2.27 (SeDenyRemoteInteractiveLogonRight) and 2.2.22 (SeDenyNetworkLogonRight)
# are EXPLICITLY EXCLUDED to preserve RDP and administrative access.
$SeceditInfContent = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
; 2.3.1.3 & 2.3.1.4 Rename built-in Administrator and Guest accounts
NewAdministratorName = "SysAdmin_Local"
NewGuestName = "Visitor_Local"
[Privilege Rights]
; 2.2.3 Ensure 'Access this computer from the network' -> Administrators, Authenticated Users
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11
; 2.2.8 Ensure 'Allow log on locally' -> Administrators
SeInteractiveLogonRight = *S-1-5-32-544
; 2.2.11 Ensure 'Back up files and directories' -> Administrators
SeBackupPrivilege = *S-1-5-32-544
; 2.2.23 Ensure 'Deny log on as a batch job' -> Guests
SeDenyBatchLogonRight = *S-1-5-32-546
; 2.2.24 Ensure 'Deny log on as a service' -> Guests
SeDenyServiceLogonRight = *S-1-5-32-546
; 2.2.25 Ensure 'Deny log on locally' -> Guests
SeDenyInteractiveLogonRight = *S-1-5-32-546
; 2.2.31 Ensure 'Generate security audits' -> LOCAL SERVICE, NETWORK SERVICE
SeAuditPrivilege = *S-1-5-19,*S-1-5-20
; 2.2.33 Ensure 'Impersonate a client after authentication' -> Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
; 2.2.46 Ensure 'Restore files and directories' -> Administrators
SeRestorePrivilege = *S-1-5-32-544
; 2.2.47 Ensure 'Shut down the system' -> Administrators
SeShutdownPrivilege = *S-1-5-32-544
"@

# ==============================================================================
# EXECUTION LOGIC
# ==============================================================================
function Enable-CISRemediation {
    Write-Host "[*] Starting CIS Remediation for GPO: $GPOName" -ForegroundColor Cyan

    $gpo = Get-GPO -Name $GPOName -ErrorAction SilentlyContinue
    if (-not $gpo) {
        Write-Host "[+] Creating new GPO: $GPOName" -ForegroundColor Green
        $gpo = New-GPO -Name $GPOName -Comment "CIS Level 1 Benchmark Remediation (RDP-Safe)"
    }

    if ($TargetOU) {
        $existingLink = (Get-GPInheritance -Target $TargetOU).GpoLinks | Where-Object { $_.DisplayName -eq $GPOName }
        if (-not $existingLink) {
            Write-Host "[+] Linking GPO to OU: $TargetOU" -ForegroundColor Green
            New-GPLink -Name $GPOName -Target $TargetOU -LinkEnabled Yes | Out-Null
        }
    }

    # 1. Apply Registry Policies
    Write-Host "[+] Applying Registry-based CIS controls..." -ForegroundColor Yellow
    foreach ($pol in $RegistryPolicies) {
        Set-GPRegistryValue -Name $GPOName -Key $pol.Key -ValueName $pol.ValueName -Type $pol.Type -Value $pol.EnableVal | Out-Null
    }

    # Resolve SYSVOL GPO Path
    $domain = (Get-ADDomain).DNSRoot
    $gpoSysvolPath = "\\$domain\SYSVOL\$domain\Policies\{$($gpo.Id.ToString().ToUpper())}"

    # 2. Write Advanced Audit Policy (audit.csv)
    Write-Host "[+] Configuring Advanced Audit Policies (Section 17)..." -ForegroundColor Yellow
    $auditFolder = Join-Path $gpoSysvolPath "Machine\Microsoft\Windows NT\Audit"
    if (-not (Test-Path $auditFolder)) { New-Item -Path $auditFolder -ItemType Directory -Force | Out-Null }
    $auditCsvPath = Join-Path $auditFolder "audit.csv"

    $csvLines = @("Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value")
    foreach ($audit in $AuditSettings) {
        $csvLines += ",System,$($audit.Subcategory),$($audit.GUID),$($audit.Setting),,$($audit.Value)"
    }
    $csvLines | Out-File -FilePath $auditCsvPath -Encoding utf8 -Force

    # 3. Write Security Template (GptTmpl.inf) for User Rights & Security Options
    Write-Host "[+] Configuring User Rights & Security Options (Section 2 - Excluding RDP Blocks)..." -ForegroundColor Yellow
    $secEditFolder = Join-Path $gpoSysvolPath "Machine\Microsoft\Windows NT\SecEdit"
    if (-not (Test-Path $secEditFolder)) { New-Item -Path $secEditFolder -ItemType Directory -Force | Out-Null }
    $gptTmplPath = Join-Path $secEditFolder "GptTmpl.inf"
    $SeceditInfContent | Out-File -FilePath $gptTmplPath -Encoding unicode -Force

    # 4. Register CSE GUIDs in GPT.INI so Windows clients process SecEdit and Advanced Audit Policy
    $gptIniPath = Join-Path $gpoSysvolPath "GPT.INI"
    $cseExtensions = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}][{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]"
    $gptIniContent = @"
[General]
Version=65537
displayName=$GPOName
gPCMachineExtensionNames=$cseExtensions
"@
    $gptIniContent | Out-File -FilePath $gptIniPath -Encoding ascii -Force

    Write-Host "[SUCCESS] CIS Remediation GPO '$GPOName' configured. Run 'gpupdate /force' on target servers." -ForegroundColor Green
}

function Disable-CISRemediation {
    Write-Host "[*] Rolling back CIS Remediation for GPO: $GPOName" -ForegroundColor Cyan

    $gpo = Get-GPO -Name $GPOName -ErrorAction SilentlyContinue
    if (-not $gpo) {
        Write-Warning "GPO '$GPOName' does not exist. Nothing to roll back."
        return
    }

    # Remove Registry values from GPO
    Write-Host "[-] Removing Registry-based CIS controls from GPO..." -ForegroundColor Yellow
    foreach ($pol in $RegistryPolicies) {
        Remove-GPRegistryValue -Name $GPOName -Key $pol.Key -ValueName $pol.ValueName -ErrorAction SilentlyContinue | Out-Null
    }

    # Remove Audit & SecEdit files from SYSVOL
    $domain = (Get-ADDomain).DNSRoot
    $gpoSysvolPath = "\\$domain\SYSVOL\$domain\Policies\{$($gpo.Id.ToString().ToUpper())}"
    $auditCsvPath = Join-Path $gpoSysvolPath "Machine\Microsoft\Windows NT\Audit\audit.csv"
    $gptTmplPath = Join-Path $gpoSysvolPath "Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"

    if (Test-Path $auditCsvPath) { Remove-Item $auditCsvPath -Force }
    if (Test-Path $gptTmplPath) { Remove-Item $gptTmplPath -Force }

    # Optionally unlink or remove the GPO
    if ($TargetOU) {
        Write-Host "[-] Unlinking GPO from OU: $TargetOU" -ForegroundColor Yellow
        Remove-GPLink -Name $GPOName -Target $TargetOU -ErrorAction SilentlyContinue | Out-Null
    }

    Write-Host "[SUCCESS] Rollback completed for '$GPOName'. Note: User Rights and renamed accounts may require manual reset or a baseline GPO if previously tattooed." -ForegroundColor Green
}

# Main Switch
switch ($Action) {
    "Enable"  { Enable-CISRemediation }
    "Disable" { Disable-CISRemediation }
}
