#Requires -Modules GroupPolicy
<#
.SYNOPSIS
    Populates an existing Active Directory GPO with the 26 failed CIS Level 1 settings
    for Windows Server 2025 (Scan ARN: 346b0ee0-f019-4e4a-95a6-f6adf828ebb0).
#>

param (
    [Parameter(Mandatory = $true)]
    [string]$GPOName = "CIS-Win2025-L1-Remediation"
)

$ErrorActionPreference = "Stop"

# Verify GPO exists
$GPO = Get-GPO -Name $GPOName
$DomainDNS = (Get-ADDomain).DNSRoot
$GPOGuid = $GPO.Id.ToString("B").ToUpper()
$SysvolPath = "\\$DomainDNS\SYSVOL\$DomainDNS\Policies\$GPOGuid"

Write-Host "Configuring GPO: '$GPOName' ($GPOGuid)..." -ForegroundColor Cyan

# ==============================================================================
# 1. COMPUTER CONFIGURATION: ADMINISTRATIVE TEMPLATES & FIREWALL (Sections 9 & 18)
# ==============================================================================
Write-Host "Applying Computer Registry Policies to GPO..." -ForegroundColor Yellow

$ComputerPolicies = @(
    # 2.3.2.1 - Ensure subcategory override is enforced (Prerequisite for Section 17)
    @{ Key = "HKLM\SYSTEM\CurrentControlSet\Control\Lsa"; ValueName = "SCENoApplyLegacyAuditPolicy"; Type = "DWord"; Value = 1 },

    # 9.1.4 / 9.2.4 / 9.3.6 - Windows Firewall Logging File Paths
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFilePath"; Type = "ExpandString"; Value = "%SystemRoot%\System32\logfiles\firewall\domainfw.log" },
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFilePath"; Type = "ExpandString"; Value = "%SystemRoot%\System32\logfiles\firewall\privatefw.log" },
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFilePath"; Type = "ExpandString"; Value = "%SystemRoot%\System32\logfiles\firewall\publicfw.log" },

    # 18.6.7.5 - LanmanServer: Enable remote mailslots -> Disabled
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer"; ValueName = "EnableMailslots"; Type = "DWord"; Value = 0 },

    # 18.6.8.5 - LanmanWorkstation: Enable remote mailslots -> Disabled
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "EnableMailslots"; Type = "DWord"; Value = 0 },

    # 18.9.39.3 - Configure SAM change password RPC methods policy -> Enabled: Block all (1)
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\System"; ValueName = "SamChangePasswordRpcMethods"; Type = "DWord"; Value = 1 },

    # 18.10.4.2 - Not allow per-user unsigned packages to install by default -> Enabled
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx"; ValueName = "BlockNonAdminUserInstall"; Type = "DWord"; Value = 1 },

    # 18.10.18.6 - Disable App Installer MS Store Source Certificate Validation Bypass
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableBypassCertificatePinningForMicrosoftStore"; Type = "DWord"; Value = 0 },

    # 18.10.29.2 - Do not apply Mark of the Web tag to files from insecure sources -> Disabled
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer"; ValueName = "SaveZoneInformation"; Type = "DWord"; Value = 2 },

    # 18.10.43.11.1.1.2 - Configure Remote Encryption Protection Mode -> Enabled: Audit (1) [Use 2 for Block]
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager"; ValueName = "RemoteEncryptionProtectionMode"; Type = "DWord"; Value = 1 },

    # 18.10.43.13.4 - Trigger a quick scan after X days without any scans -> Enabled: 7
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan"; ValueName = "QuickScanInterval"; Type = "DWord"; Value = 7 },

    # 18.10.93.4.1 - Manage preview builds -> Disabled
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuilds"; Type = "DWord"; Value = 1 },
    @{ Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuildsPolicyValue"; Type = "DWord"; Value = 0 }
)

foreach ($Policy in $ComputerPolicies) {
    Set-GPRegistryValue -Name $GPOName -Key $Policy.Key -ValueName $Policy.ValueName -Type $Policy.Type -Value $Policy.Value | Out-Null
}

# ==============================================================================
# 2. USER CONFIGURATION: ADMINISTRATIVE TEMPLATES (Section 19)
# ==============================================================================
Write-Host "Applying User Registry Policies to GPO..." -ForegroundColor Yellow

$UserPolicies = @(
    # 19.5.1.1 - Turn off toast notifications on the lock screen -> Enabled
    @{ Key = "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications"; ValueName = "NoToastApplicationNotificationOnLockScreen"; Type = "DWord"; Value = 1 },

    # 19.7.5.1 - Do not preserve zone information in file attachments -> Disabled (2)
    @{ Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "SaveZoneInformation"; Type = "DWord"; Value = 2 },

    # 19.7.5.2 - Notify antivirus programs when opening attachments -> Enabled (3)
    @{ Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "ScanWithAntiVirus"; Type = "DWord"; Value = 3 },

    # 19.7.8.1 - Configure Windows spotlight on lock screen -> Disabled (2)
    @{ Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "ConfigureWindowsSpotlight"; Type = "DWord"; Value = 2 },

    # 19.7.8.2 - Do not suggest third-party content in Windows spotlight -> Enabled (1)
    @{ Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableThirdPartySuggestions"; Type = "DWord"; Value = 1 },

    # 19.7.8.5 - Turn off Spotlight collection on Desktop -> Enabled (1)
    @{ Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableSpotlightCollectionOnDesktop"; Type = "DWord"; Value = 1 },

    # 19.7.26.1 - Prevent users from sharing files within their profile -> Enabled (1)
    @{ Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"; ValueName = "NoInplaceSharing"; Type = "DWord"; Value = 1 },

    # 19.7.44.1 - Always install with elevated privileges (User) -> Disabled (0)
    @{ Key = "HKCU\Software\Policies\Microsoft\Windows\Installer"; ValueName = "AlwaysInstallElevated"; Type = "DWord"; Value = 0 }
)

foreach ($Policy in $UserPolicies) {
    Set-GPRegistryValue -Name $GPOName -Key $Policy.Key -ValueName $Policy.ValueName -Type $Policy.Type -Value $Policy.Value | Out-Null
}

# ==============================================================================
# 3. ADVANCED AUDIT POLICY CONFIGURATION (Section 17 via SYSVOL audit.csv)
# ==============================================================================
Write-Host "Writing Advanced Audit Policy (audit.csv) to SYSVOL..." -ForegroundColor Yellow

$AuditDir = "$SysvolPath\Machine\Microsoft\Windows NT\Audit"
if (-not (Test-Path $AuditDir)) {
    New-Item -Path $AuditDir -ItemType Directory -Force | Out-Null
}

$AuditCsvContent = @"
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
,System,Security Group Management,{0CCE9237-69AE-11D9-BED3-505054503030},Success,,1
,System,Logoff,{0CCE9216-69AE-11D9-BED3-505054503030},Success,,1
,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Special Logon,{0CCE921B-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Policy Change,{0CCE922F-69AE-11D9-BED3-505054503030},Success,,1
,System,Authentication Policy Change,{0CCE9230-69AE-11D9-BED3-505054503030},Success,,1
,System,Other System Events,{0CCE9214-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Security State Change,{0CCE9210-69AE-11D9-BED3-505054503030},Success,,1
,System,System Integrity,{0CCE9212-69AE-11D9-BED3-505054503030},Success and Failure,,3
"@

$AuditCsvContent | Out-File -FilePath "$AuditDir\audit.csv" -Encoding UTF8 -Force

# Register the Advanced Audit Policy Client-Side Extension (CSE) in the GPO's GPT.INI
# CSE GUID for Audit Policy Configuration: {F3CCC681-B74C-4060-9F26-CD84525DCA2A}
$GptIniPath = "$SysvolPath\GPT.INI"
$GptContent = Get-Content $GptIniPath

if ($GptContent -notmatch "F3CCC681-B74C-4060-9F26-CD84525DCA2A") {
    # Increment version number and append CSE GUID
    $UpdatedGpt = $GptContent | ForEach-Object {
        if ($_ -match "^Version=(\d+)") {
            $NewVer = [int]$Matches[1] + 1
            "Version=$NewVer"
        } else {
            $_
        }
    }
    $UpdatedGpt += "gPCMachineExtensionNames=[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}][{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]"
    $UpdatedGpt | Out-File -FilePath $GptIniPath -Encoding ASCII -Force
}

Write-Host "`nGPO '$GPOName' successfully populated!" -ForegroundColor Green
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "1. Open GPMC and refresh/verify the Settings tab on '$GPOName'."
Write-Host "2. Ensure Windows Server 2025 (24H2) ADMX templates are in your SYSVOL Central Store so settings display by name rather than 'Extra Registry Settings'."
Write-Host "3. Run 'gpupdate /force' on target instances and reboot to apply Remote Mailslot changes (18.6.7.5 & 18.6.8.5)."
