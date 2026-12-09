<#
.SYNOPSIS
    Creates a new Domain Group Policy Object (GPO) on an Active Directory Domain Controller (DC)
    to remediate all 52 failed CIS Benchmark checks for Microsoft Windows Server 2025.
.DESCRIPTION
    Run this script on a Domain Controller (or a management server with RSAT GroupPolicy
    and ActiveDirectory modules installed) as a Domain Admin / Group Policy Creator Owner.
    It creates a brand-new GPO, populates:
      - Computer & User Registry Policies (Set-GPRegistryValue)
      - Windows Defender Firewall Log Paths (SYSVOL Registry.pol via LGPO.exe or native POL writer)
      - Security Settings & User Rights Assignment (SYSVOL GptTmpl.inf)
      - Advanced Audit Policy Configuration (SYSVOL audit.csv)
    And optionally links the GPO to a specified Organizational Unit (OU).
.PARAMETER GPOName
    Name of the new Domain GPO to create. Default: "CIS_WinServer2025_L1_Remediation"
.PARAMETER TargetOU
    Optional Distinguished Name (DN) of an OU to link the new GPO to (e.g., "OU=MemberServers,DC=corp,DC=contoso,DC=com").
.PARAMETER NewAdminName
    Custom name for the built-in Administrator account (Rule 2.3.1.3). Default: "SysAdmin_Local"
.PARAMETER NewGuestName
    Custom name for the built-in Guest account (Rule 2.3.1.4). Default: "Visitor_Disabled"
.EXAMPLE
    .\Create_Domain_GPO_CIS_Remediation.ps1 -GPOName "CIS-Win2025-L1-Hardening" -TargetOU "OU=Servers,DC=example,DC=com"
#>

[CmdletBinding()]
param(
    [string]$GPOName = "CIS_WinServer2025_L1_Remediation-52",
    [string]$TargetOU = "",
    [string]$NewAdminName = "SysAdmin_Local",
    [string]$NewGuestName = "Visitor_Disabled"
)

#Requires -RunAsAdministrator
#Requires -Modules GroupPolicy, ActiveDirectory

$ErrorActionPreference = "Stop"

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host " Active Directory Domain GPO Generator - CIS Windows Server 2025 (L1)" -ForegroundColor Cyan
Write-Host " Remediating 52 Failed Benchmark Checks on Domain Controller" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# 1. Verify Domain Environment & Create New GPO
# ---------------------------------------------------------------------------
$Domain = Get-ADDomain
$DomainDNS = $Domain.DNSRoot
$PDC = $Domain.PDCEmulator
Write-Host "`n[1/6] Connected to Domain: $DomainDNS (PDC: $PDC)" -ForegroundColor Yellow

$ExistingGPO = Get-GPO -Name $GPOName -Domain $DomainDNS -Server $PDC -ErrorAction SilentlyContinue
if ($ExistingGPO) {
    throw "A GPO named '$GPOName' already exists (ID: $($ExistingGPO.Id)). Please specify a unique -GPOName or remove the existing GPO first."
}

$GPO = New-GPO -Name $GPOName -Comment "CIS Microsoft Windows Server 2025 Level 1 Benchmark Remediation (52 Failed Findings)" -Domain $DomainDNS -Server $PDC
$GPOGuid = $GPO.Id.ToString("B").ToUpper()
$SysvolGPOPath = "\\$DomainDNS\SYSVOL\$DomainDNS\Policies\$GPOGuid"

Write-Host "      Created GPO '$GPOName'" -ForegroundColor Green
Write-Host "      GPO GUID : $GPOGuid" -ForegroundColor Green
Write-Host "      SYSVOL   : $SysvolGPOPath" -ForegroundColor Green

# Ensure SYSVOL Machine & User subfolders exist
$MachineSysvol = Join-Path $SysvolGPOPath "Machine"
$UserSysvol    = Join-Path $SysvolGPOPath "User"
$SecEditDir    = Join-Path $MachineSysvol "Microsoft\Windows NT\SecEdit"
$AuditDir      = Join-Path $MachineSysvol "Microsoft\Windows NT\Audit"

foreach ($Dir in @($MachineSysvol, $UserSysvol, $SecEditDir, $AuditDir)) {
    if (-not (Test-Path $Dir)) {
        New-Item -Path $Dir -ItemType Directory -Force | Out-Null
    }
}

# ---------------------------------------------------------------------------
# 2. Configure Administrative Templates & Firewall Settings (Set-GPRegistryValue)
#    Covers Section 9 (3 rules) & Sections 18/19 (17 rules) = 20 Registry Rules
# ---------------------------------------------------------------------------
Write-Host "`n[2/6] Writing Administrative Templates & Firewall Policies into GPO..." -ForegroundColor Yellow

$RegPolicies = @(
    # --- Section 9: Windows Defender Firewall Logging ---
    # 9.1.4 Domain Firewall Log Name
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFilePath"; Type = "ExpandString"; Value = "%SystemRoot%\System32\logfiles\firewall\domainfw.log" },
    # 9.2.4 Private Firewall Log Name
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFilePath"; Type = "ExpandString"; Value = "%SystemRoot%\System32\logfiles\firewall\privatefw.log" },
    # 9.3.6 Public Firewall Log Name
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFilePath"; Type = "ExpandString"; Value = "%SystemRoot%\System32\logfiles\firewall\publicfw.log" },

    # --- Section 18: Computer Configuration Administrative Templates ---
    # 18.10.4.2 Not allow per-user unsigned packages to install by default
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx"; ValueName = "BlockNonAdminUserInstall"; Type = "DWord"; Value = 1 },
    # 18.10.18.4 Enable App Installer Local Archive Malware Scan Override -> Disabled
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableLocalArchiveMalwareScanOverride"; Type = "DWord"; Value = 0 },
    # 18.10.18.6 Enable App Installer Microsoft Store Source Certificate Validation Bypass -> Disabled
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableMSStoreSourceCertificateValidationBypass"; Type = "DWord"; Value = 0 },
    # 18.10.29.2 Do not apply the Mark of the Web tag to files copied from insecure sources -> Disabled
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer"; ValueName = "NoZoneInfoOnFileCopy"; Type = "DWord"; Value = 0 },
    # 18.10.43.11.1.1.2 Configure Remote Encryption Protection Mode -> Enabled: Audit (1)
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Behavioral Network Blocks\BruteForceProtection"; ValueName = "RemoteEncryptionProtectionMode"; Type = "DWord"; Value = 1 },
    # 18.10.43.13.4 Trigger a quick scan after X days without any scans -> Enabled: 7
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan"; ValueName = "QuickScanInterval"; Type = "DWord"; Value = 7 },
    # 18.10.93.4.1 Manage preview builds -> Disabled
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuilds"; Type = "DWord"; Value = 0 },
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuildsPolicyValue"; Type = "DWord"; Value = 0 },
    # 18.6.7.5 Enable remote mailslots (LanmanServer) -> Disabled
    @{ Context = "Computer"; Key = "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "EnableMailslots"; Type = "DWord"; Value = 0 },
    # 18.6.8.5 Enable remote mailslots (LanmanWorkstation) -> Disabled
    @{ Context = "Computer"; Key = "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "EnableMailslots"; Type = "DWord"; Value = 0 },
    # 18.9.39.3 Configure SAM change password RPC methods policy -> Enabled: Block all (1)
    @{ Context = "Computer"; Key = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SAM"; ValueName = "SamChangePasswordRpcMethods"; Type = "DWord"; Value = 1 },

    # --- Section 19: User Configuration Administrative Templates ---
    # 19.5.1.1 Turn off toast notifications on the lock screen -> Enabled
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications"; ValueName = "NoToastApplicationNotificationOnLockScreen"; Type = "DWord"; Value = 1 },
    # 19.7.5.1 Do not preserve zone information in file attachments -> Disabled
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "SaveZoneInformation"; Type = "DWord"; Value = 2 },
    # 19.7.5.2 Notify antivirus programs when opening attachments -> Enabled
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "ScanWithAntiVirus"; Type = "DWord"; Value = 3 },
    # 19.7.8.1 Configure Windows spotlight on lock screen -> Disabled
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent"; ValueName = "ConfigureWindowsSpotlight"; Type = "DWord"; Value = 2 },
    # 19.7.8.2 Do not suggest third-party content in Windows spotlight -> Enabled
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableThirdPartySuggestions"; Type = "DWord"; Value = 1 },
    # 19.7.8.5 Turn off Spotlight collection on Desktop -> Enabled
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableSpotlightCollectionOnDesktop"; Type = "DWord"; Value = 1 },
    # 19.7.26.1 Prevent users from sharing files within their profile -> Enabled
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; ValueName = "NoInplaceSharing"; Type = "DWord"; Value = 1 },
    # 19.7.44.1 Always install with elevated privileges (User) -> Disabled
    @{ Context = "User"; Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer"; ValueName = "AlwaysInstallElevated"; Type = "DWord"; Value = 0 }
)

foreach ($Pol in $RegPolicies) {
    Set-GPRegistryValue -Name $GPOName `
                        -Key $Pol.Key `
                        -ValueName $Pol.ValueName `
                        -Type $Pol.Type `
                        -Value $Pol.Value `
                        -Domain $DomainDNS `
                        -Server $PDC | Out-Null
}
Write-Host "      Applied $($RegPolicies.Count) Computer & User Registry.pol entries." -ForegroundColor Green

# ---------------------------------------------------------------------------
# 3. Write Security Options & User Rights Assignment (SYSVOL GptTmpl.inf)
#    Covers Section 2 (14 failed rules)
# ---------------------------------------------------------------------------
Write-Host "`n[3/6] Writing User Rights Assignment & Security Options (GptTmpl.inf)..." -ForegroundColor Yellow

# Well-Known Windows Security Identifiers (SIDs):
# *S-1-5-32-544 = BUILTIN\Administrators
# *S-1-5-32-546 = BUILTIN\Guests
# *S-1-5-32-555 = BUILTIN\Remote Desktop Users
# *S-1-5-11     = NT AUTHORITY\Authenticated Users
# *S-1-5-19     = NT AUTHORITY\LOCAL SERVICE
# *S-1-5-20     = NT AUTHORITY\NETWORK SERVICE
# *S-1-5-6      = NT AUTHORITY\SERVICE
# *S-1-5-113    = NT AUTHORITY\Local account
# *S-1-5-114    = NT AUTHORITY\Local account and member of Administrators group

$GptTmplContent = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
; 2.3.1.3 Configure 'Accounts: Rename administrator account'
NewAdministratorName = "$NewAdminName"
; 2.3.1.4 Configure 'Accounts: Rename guest account'
NewGuestName = "$NewGuestName"
[Privilege Rights]
; 2.2.3 Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users' (MS only)
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11
; 2.2.8 Ensure 'Allow log on locally' is set to 'Administrators' (MS only)
SeInteractiveLogonRight = *S-1-5-32-544
; 2.2.11 Ensure 'Back up files and directories' is set to 'Administrators'
SeBackupPrivilege = *S-1-5-32-544
; 2.2.22 Ensure 'Deny access to this computer from the network' to include 'Guests, Local account and member of Administrators group' (MS only)
SeDenyNetworkLogonRight = *S-1-5-32-546,*S-1-5-114
; 2.2.23 Ensure 'Deny log on as a batch job' to include 'Guests'
SeDenyBatchLogonRight = *S-1-5-32-546
; 2.2.24 Ensure 'Deny log on as a service' to include 'Guests'
SeDenyServiceLogonRight = *S-1-5-32-546
; 2.2.25 Ensure 'Deny log on locally' to include 'Guests'
SeDenyInteractiveLogonRight = *S-1-5-32-546
; 2.2.27 Ensure 'Deny log on through Remote Desktop Services' is set to 'Guests, Local account' (MS only)
SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546,*S-1-5-113
; 2.2.31 Ensure 'Generate security audits' is set to 'LOCAL SERVICE, NETWORK SERVICE'
SeAuditPrivilege = *S-1-5-19,*S-1-5-20
; 2.2.33 Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE'
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
; 2.2.46 Ensure 'Restore files and directories' is set to 'Administrators'
SeRestorePrivilege = *S-1-5-32-544
; 2.2.47 Ensure 'Shut down the system' is set to 'Administrators'
SeShutdownPrivilege = *S-1-5-32-544
"@

$GptTmplPath = Join-Path $SecEditDir "GptTmpl.inf"
$GptTmplContent | Out-File -FilePath $GptTmplPath -Encoding Unicode -Force
Write-Host "      Created $GptTmplPath" -ForegroundColor Green

# ---------------------------------------------------------------------------
# 4. Write Advanced Audit Policy Configuration (SYSVOL audit.csv)
#    Covers Section 17 (18 failed rules)
# ---------------------------------------------------------------------------
Write-Host "`n[4/6] Writing Advanced Audit Policy Configuration (audit.csv)..." -ForegroundColor Yellow

$AuditCsvContent = @"
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
,System,Audit Credential Validation,{0CCE923F-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Application Group Management,{0CCE9239-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit User Account Management,{0CCE9235-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit PNP Activity,{0CCE9248-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Account Lockout,{0CCE9217-69AE-11D9-BED3-505054503030},Failure,,2
,System,Audit Group Membership,{0CCE9249-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Other Logon/Logoff Events,{0CCE921C-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Detailed File Share,{0CCE9244-69AE-11D9-BED3-505054503030},Failure,,2
,System,Audit File Share,{0CCE9224-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Other Object Access Events,{0CCE9227-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Removable Storage,{0CCE9245-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Authorization Policy Change,{0CCE9231-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit MPSSVC Rule-Level Policy Change,{0CCE9232-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Other Policy Change Events,{0CCE9234-69AE-11D9-BED3-505054503030},Failure,,2
,System,Audit Sensitive Privilege Use,{0CCE9228-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit IPsec Driver,{0CCE9213-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Security System Extension,{0CCE9211-69AE-11D9-BED3-505054503030},Success,,1
"@

$AuditCsvPath = Join-Path $AuditDir "audit.csv"
$AuditCsvContent | Out-File -FilePath $AuditCsvPath -Encoding UTF8 -Force
Write-Host "      Created $AuditCsvPath" -ForegroundColor Green

# ---------------------------------------------------------------------------
# 5. Register Client-Side Extensions (CSEs) & Increment GPO Version in AD/GPT.INI
#    Required so Windows clients process GptTmpl.inf and audit.csv from SYSVOL!
# ---------------------------------------------------------------------------
Write-Host "`n[5/6] Registering Group Policy Client-Side Extensions (CSEs) in AD..." -ForegroundColor Yellow

# CSE GUIDs required for Security Settings (GptTmpl.inf) and Advanced Audit Policy (audit.csv):
# [{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}] -> Security Configuration CSE
# [{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}] -> Audit Policy Configuration CSE
$SecurityCSE = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
$AuditCSE    = "[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]"

$GPODN = "CN=$GPOGuid,CN=Policies,CN=System,$($Domain.DistinguishedName)"
$ADGPOObj = Get-ADObject -Identity $GPODN -Properties gPCMachineExtensionNames, versionNumber -Server $PDC

$CurrentCSE = [string]$ADGPOObj.gPCMachineExtensionNames
if ($CurrentCSE -notlike "*827D319E-6EAC-11D2-A4EA-00C04F79F83A*") {
    $CurrentCSE += $SecurityCSE
}
if ($CurrentCSE -notlike "*F3CCC681-B74C-4060-9F26-CD84525DCA2A*") {
    $CurrentCSE += $AuditCSE
}

# Sort CSE blocks alphabetically as required by Active Directory Group Policy engine
$CSEBlocks = [regex]::Matches($CurrentCSE, '\[[^\]]+\]') | ForEach-Object { $_.Value } | Sort-Object -Unique
$SortedCSE = ($CSEBlocks -join "")

# Increment Computer Version (upper 16 bits = +65536) so clients detect SYSVOL INF/CSV changes
$NewVersion = [int]$ADGPOObj.versionNumber + 65536

Set-ADObject -Identity $GPODN -Server $PDC -Replace @{
    gPCMachineExtensionNames = $SortedCSE
    versionNumber            = $NewVersion
}

# Sync version number inside SYSVOL GPT.INI
$GptIniPath = Join-Path $SysvolGPOPath "GPT.INI"
$GptIniContent = @"
[General]
Version=$NewVersion
displayName=$GPOName
"@
$GptIniContent | Out-File -FilePath $GptIniPath -Encoding ASCII -Force
Write-Host "      Updated AD gPCMachineExtensionNames and synced GPT.INI (Version: $NewVersion)." -ForegroundColor Green

# ---------------------------------------------------------------------------
# 6. Optional: Link the New GPO to the Target Organizational Unit (OU)
# ---------------------------------------------------------------------------
Write-Host "`n[6/6] Finalizing GPO Link..." -ForegroundColor Yellow
if (-not [string]::IsNullOrWhiteSpace($TargetOU)) {
    New-GPLink -Name $GPOName -Target $TargetOU -LinkEnabled Yes -Domain $DomainDNS -Server $PDC | Out-Null
    Write-Host "      Linked '$GPOName' to '$TargetOU' (Enabled)." -ForegroundColor Green
} else {
    Write-Host "      No -TargetOU specified. GPO created unlinked in Group Policy Objects." -ForegroundColor Cyan
    Write-Host "      To link later, run: New-GPLink -Name '$GPOName' -Target 'OU=YourServers,DC=domain,DC=com'" -ForegroundColor Cyan
}

Write-Host "`n=====================================================================" -ForegroundColor Cyan
Write-Host " SUCCESS! New Domain GPO '$GPOName' created with all 52 fixes." -ForegroundColor Green
Write-Host " Run 'gpupdate /force' on target Windows Server 2025 member servers." -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
