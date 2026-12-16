<#
.SYNOPSIS
    Remediates or rolls back failed CIS Benchmark findings from the Amazon Inspector report via Active Directory GPO.
.DESCRIPTION
    Applies registry-based GPO settings directly to a specified GPO and generates Security/Audit policy templates 
    (GptTmpl.inf and audit.csv) for import. Explicitly bypasses policies that restrict or block RDP access.
.PARAMETER GPOName
    The name of the target Active Directory Group Policy Object. Will be created if it does not exist.
.PARAMETER Action
    Specify 'Enable' to apply CIS remediations or 'Disable' to roll back changes.
.PARAMETER ExportPath
    Directory path where Security Policy (.inf) and Advanced Audit Policy (.csv) files will be generated.
.EXAMPLE
    .\Invoke-CISRemediation.ps1 -GPOName "CIS-WindowsServer-Hardening" -Action Enable
.EXAMPLE
    .\Invoke-CISRemediation.ps1 -GPOName "CIS-WindowsServer-Hardening" -Action Disable
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [string]$GPOName,

    [Parameter(Mandatory = $true)]
    [ValidateSet("Enable", "Disable")]
    [string]$Action,

    [Parameter(Mandatory = $false)]
    [string]$ExportPath = "$PSScriptRoot\CIS_GPO_Templates"
)

#Requires -Modules GroupPolicy

function Set-CISRegistryPolicy {
    param (
        [string]$Name,
        [string]$Key,
        [string]$ValueName,
        [string]$Type,
        [object]$EnableValue,
        [object]$DisableValue,
        [string]$Mode
    )

    try {
        if ($Mode -eq "Enable") {
            Write-Host "[ENABLE] $Name" -ForegroundColor Green
            Set-GPRegistryValue -Name $GPOName -Key $Key -ValueName $ValueName -Type $Type -Value $EnableValue | Out-Null
        }
        else {
            Write-Host "[DISABLE/ROLLBACK] $Name" -ForegroundColor Yellow
            if ($null -eq $DisableValue) {
                Remove-GPRegistryValue -Name $GPOName -Key $Key -ValueName $ValueName -ErrorAction SilentlyContinue | Out-Null
            }
            else {
                Set-GPRegistryValue -Name $GPOName -Key $Key -ValueName $ValueName -Type $Type -Value $DisableValue | Out-Null
            }
        }
    }
    catch {
        Write-Warning "Failed to process '$Name': $_"
    }
}

# Ensure GPO exists
$GPO = Get-GPO -Name $GPOName -ErrorAction SilentlyContinue
if (-not $GPO) {
    if ($Action -eq "Enable") {
        Write-Host "Creating new GPO: $GPOName" -ForegroundColor Cyan
        $GPO = New-GPO -Name $GPOName
    }
    else {
        Write-Error "GPO '$GPOName' not found. Cannot perform rollback."
        exit 1
    }
}

Write-Host "`n========================================================" -ForegroundColor Cyan
Write-Host " Starting CIS Remediation Script | Action: $Action" -ForegroundColor Cyan
Write-Host " Target GPO: $GPOName" -ForegroundColor Cyan
Write-Host "========================================================`n" -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# 1. EXPLICITLY BYPASSED RDP-RESTRICTING SETTINGS
# ---------------------------------------------------------------------------
Write-Host "[BYPASSED - RDP SAFETY] 2.2.22 - Deny access to this computer from the network (Local Admin)" -ForegroundColor DarkGray
Write-Host "[BYPASSED - RDP SAFETY] 2.2.27 - Deny log on through Remote Desktop Services (Local Account)" -ForegroundColor DarkGray

# ---------------------------------------------------------------------------
# 2. REGISTRY-BASED GPO SETTINGS (Administrative Templates & Security Options)
# ---------------------------------------------------------------------------
$RegistryPolicies = @(
    # 18.10.4.2 - App Package Deployment
    @{
        Name = "18.10.4.2 - Not allow per-user unsigned packages to install by default"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx"
        ValueName = "AllowAllTrustedApps"
        Type = "DWord"
        EnableValue = 0
        DisableValue = $null
    },
    # 18.10.18.6 - Desktop App Installer
    @{
        Name = "18.10.18.6 - Disable App Installer Microsoft Store Source Certificate Validation Bypass"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller"
        ValueName = "EnableMSStoreSourceCertificateValidationBypass"
        Type = "DWord"
        EnableValue = 0
        DisableValue = $null
    },
    # 18.10.29.2 - File Explorer MOTW
    @{
        Name = "18.10.29.2 - Do not apply Mark of the Web tag to files copied from insecure sources (Disabled)"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer"
        ValueName = "DisableMotwOnInsecureSources"
        Type = "DWord"
        EnableValue = 0
        DisableValue = $null
    },
    # 18.10.43.11.1.1.2 - Defender Brute-Force Protection
    @{
        Name = "18.10.43.11.1.1.2 - Configure Remote Encryption Protection Mode (Audit)"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\BruteForceProtection"
        ValueName = "BruteForceProtectionAggressiveness"
        Type = "DWord"
        EnableValue = 1
        DisableValue = $null
    },
    # 18.10.43.13.1 - Defender Quick Scan Exclusions
    @{
        Name = "18.10.43.13.1 - Scan excluded files and directories during quick scans"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan"
        ValueName = "QuickScanIncludeExclusions"
        Type = "DWord"
        EnableValue = 1
        DisableValue = $null
    },
    # 18.10.43.13.4 - Defender Trigger Quick Scan
    @{
        Name = "18.10.43.13.4 - Trigger a quick scan after 7 days without any scans"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan"
        ValueName = "DaysUntilAggressiveCatchUpQuickScan"
        Type = "DWord"
        EnableValue = 7
        DisableValue = $null
    },
    # 18.10.57.3.9.1 - RDS Always prompt for password
    @{
        Name = "18.10.57.3.9.1 - RDS: Always prompt for password upon connection"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
        ValueName = "fPromptForPassword"
        Type = "DWord"
        EnableValue = 1
        DisableValue = $null
    },
    # 18.10.57.3.9.2 - RDS Require secure RPC
    @{
        Name = "18.10.57.3.9.2 - RDS: Require secure RPC communication"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
        ValueName = "fEncryptRPCTraffic"
        Type = "DWord"
        EnableValue = 1
        DisableValue = $null
    },
    # 18.10.57.3.9.3 - RDS Security Layer SSL (TLS)
    @{
        Name = "18.10.57.3.9.3 - RDS: Require use of specific security layer (SSL/TLS)"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
        ValueName = "SecurityLayer"
        Type = "DWord"
        EnableValue = 2
        DisableValue = $null
    },
    # 18.10.57.3.9.4 - RDS Network Level Authentication
    @{
        Name = "18.10.57.3.9.4 - RDS: Require user authentication for remote connections by using NLA"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
        ValueName = "UserAuthentication"
        Type = "DWord"
        EnableValue = 1
        DisableValue = $null
    },
    # 18.10.57.3.9.5 - RDS Encryption Level High
    @{
        Name = "18.10.57.3.9.5 - RDS: Set client connection encryption level (High)"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
        ValueName = "MinEncryptionLevel"
        Type = "DWord"
        EnableValue = 3
        DisableValue = $null
    },
    # 18.6.4.1 - Disable mDNS
    @{
        Name = "18.6.4.1 - Configure multicast DNS (mDNS) protocol (Disabled)"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
        ValueName = "EnableMulticast"
        Type = "DWord"
        EnableValue = 0
        DisableValue = $null
    },
    # 18.6.4.2 - Configure NetBIOS settings
    @{
        Name = "18.6.4.2 - Disable NetBIOS name resolution on public networks"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
        ValueName = "EnableNetbios"
        Type = "DWord"
        EnableValue = 2
        DisableValue = $null
    },
    # 18.6.7.3 - SMB Server Audit insecure guest logon
    @{
        Name = "18.6.7.3 - Lanman Server: Audit insecure guest logon"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer"
        ValueName = "AuditInsecureGuestLogon"
        Type = "DWord"
        EnableValue = 1
        DisableValue = $null
    },
    # 18.6.7.4 - SMB Server Authentication rate limiter
    @{
        Name = "18.6.7.4 - Lanman Server: Enable authentication rate limiter"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer"
        ValueName = "EnableAuthRateLimiter"
        Type = "DWord"
        EnableValue = 1
        DisableValue = $null
    },
    # 18.6.7.5 - SMB Server Disable remote mailslots
    @{
        Name = "18.6.7.5 - Lanman Server: Enable remote mailslots (Disabled)"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer"
        ValueName = "EnableRemoteMailslots"
        Type = "DWord"
        EnableValue = 0
        DisableValue = $null
    },
    # 18.6.7.1 (2022) & 18.6.7.6 (2025) - SMB Server Mandate minimum version 3.1.1
    @{
        Name = "18.6.7.1 / 18.6.7.6 - Lanman Server: Mandate minimum version of SMB (3.1.1)"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer"
        ValueName = "MinSmb2DialectServer"
        Type = "DWord"
        EnableValue = 0x0311
        DisableValue = $null
    },
    # 18.6.8.1 (2025) - SMB Workstation Audit insecure guest logon
    @{
        Name = "18.6.8.1 - Lanman Workstation: Audit insecure guest logon"
        Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"
        ValueName = "AuditInsecureGuestLogon"
        Type = "DWord"
        EnableValue = 1
        DisableValue = $null
    },
# 18.6.8.3 (2025) - SMB Workstation Audit server does not support signing
@{
Name = "18.6.8.3 - Lanman Workstation: Audit server does not support signing"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"
ValueName = "AuditServerDoesNotSupportSigning"
Type = "DWord"
EnableValue = 1
DisableValue = $null
},
# 18.6.8.5 (2025) - SMB Workstation Disable remote mailslots
@{
Name = "18.6.8.5 - Lanman Workstation: Enable remote mailslots (Disabled)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"
ValueName = "EnableRemoteMailslots"
Type = "DWord"
EnableValue = 0
DisableValue = $null
},
# 18.6.8.6 (2025) - SMB Workstation Mandate minimum version 3.1.1
@{
Name = "18.6.8.6 - Lanman Workstation: Mandate minimum version of SMB (3.1.1)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"
ValueName = "MinSmb2Dialect"
Type = "DWord"
EnableValue = 0x0311
DisableValue = $null
},
# 18.6.8.2 (2022) & 18.6.8.7 (2025) - SMB Workstation Require Encryption
@{
Name = "18.6.8.2 / 18.6.8.7 - Lanman Workstation: Require Encryption"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"
ValueName = "RequireEncryption"
Type = "DWord"
EnableValue = 1
DisableValue = $null
},
# 18.6.14.1 - Hardened UNC Paths (NETLOGON & SYSVOL)
@{
Name = "18.6.14.1 - Hardened UNC Paths (NETLOGON)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"
ValueName = "\\NETLOGON"
Type = "String"
EnableValue = "RequireMutualAuthentication=1,RequireIntegrity=1,RequirePrivacy=1"
DisableValue = $null
},
@{
Name = "18.6.14.1 - Hardened UNC Paths (SYSVOL)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"
ValueName = "\\SYSVOL"
Type = "String"
EnableValue = "RequireMutualAuthentication=1,RequireIntegrity=1,RequirePrivacy=1"
DisableValue = $null
},
# 18.9.19.2 & 18.9.19.3 - Group Policy Registry Processing
@{
Name = "18.9.19.2 - Configure registry policy processing: Do not apply during periodic background processing (FALSE)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"
ValueName = "NoBackgroundPolicy"
Type = "DWord"
EnableValue = 0
DisableValue = $null
},
@{
Name = "18.9.19.3 - Configure registry policy processing: Process even if GPOs have not changed (TRUE)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"
ValueName = "NoGPOListChanges"
Type = "DWord"
EnableValue = 0
DisableValue = $null
},
# 18.9.19.4 & 18.9.19.5 - Group Policy Security Processing
@{
Name = "18.9.19.4 - Configure security policy processing: Do not apply during periodic background processing (FALSE)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"
ValueName = "NoBackgroundPolicy"
Type = "DWord"
EnableValue = 0
DisableValue = $null
},
@{
Name = "18.9.19.5 - Configure security policy processing: Process even if GPOs have not changed (TRUE)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"
ValueName = "NoGPOListChanges"
Type = "DWord"
EnableValue = 0
DisableValue = $null
},
# 18.9.25.2 - Windows LAPS
@{
Name = "18.9.25.2 - LAPS: Do not allow password expiration time longer than required by policy"
Key = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS"
ValueName = "ADPasswordExpirationProtectionEnabled"
Type = "DWord"
EnableValue = 1
DisableValue = $null
},
# 18.9.39.3 - SAM Change Password RPC Methods
@{
Name = "18.9.39.3 - SAM: Configure SAM change password RPC methods policy (Block all)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\System"
ValueName = "SamChangePasswordRpcMethods"
Type = "DWord"
EnableValue = 1
DisableValue = $null
},
# 18.10.93.4.1, 18.10.93.4.2, 18.10.93.4.3 - Windows Update Deferrals
@{
Name = "18.10.93.4.1 - Windows Update: Manage preview builds (Disabled)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
ValueName = "ManagePreviewBuildsPolicyValue"
Type = "DWord"
EnableValue = 1
DisableValue = $null
},
@{
Name = "18.10.93.4.2 - Windows Update: Select when Preview Builds and Feature Updates are received (180 days)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
ValueName = "DeferFeatureUpdatesPeriodInDays"
Type = "DWord"
EnableValue = 180
DisableValue = $null
},
@{
Name = "18.10.93.4.3 - Windows Update: Select when Quality Updates are received (0 days)"
Key = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
ValueName = "DeferQualityUpdatesPeriodInDays"
Type = "DWord"
EnableValue = 0
DisableValue = $null
},
# 9.1.4, 9.2.4, 9.3.6 - Windows Firewall Logging Paths
@{
Name = "9.1.4 - Windows Firewall: Domain: Logging: Name"
Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"
ValueName = "LogFilePath"
Type = "String"
EnableValue = "%SystemRoot%\System32\logfiles\firewall\domainfw.log"
DisableValue = $null
},
@{
Name = "9.2.4 - Windows Firewall: Private: Logging: Name"
Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"
ValueName = "LogFilePath"
Type = "String"
EnableValue = "%SystemRoot%\System32\logfiles\firewall\privatefw.log"
DisableValue = $null
},
@{
Name = "9.3.6 - Windows Firewall: Public: Logging: Name"
Key = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"
ValueName = "LogFilePath"
Type = "String"
EnableValue = "%SystemRoot%\System32\logfiles\firewall\publicfw.log"
DisableValue = $null
},
# 19.x - User Configuration Policies
@{
Name = "19.5.1.1 - User: Turn off toast notifications on the lock screen"
Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications"
ValueName = "NoToastApplicationNotificationOnLockScreen"
Type = "DWord"
EnableValue = 1
DisableValue = $null
},
@{
Name = "19.7.5.1 - User: Do not preserve zone information in file attachments (Disabled)"
Key = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"
ValueName = "SaveZoneInformation"
Type = "DWord"
EnableValue = 2
DisableValue = $null
},
@{
Name = "19.7.5.2 - User: Notify antivirus programs when opening attachments (Enabled)"
Key = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"
ValueName = "ScanWithAntiVirus"
Type = "DWord"
EnableValue = 3
DisableValue = $null
},
@{
Name = "19.7.8.1 - User: Configure Windows spotlight on lock screen (Disabled)"
Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
ValueName = "ConfigureWindowsSpotlight"
Type = "DWord"
EnableValue = 2
DisableValue = $null
},
@{
Name = "19.7.8.2 - User: Do not suggest third-party content in Windows spotlight (Enabled)"
Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
ValueName = "DisableThirdPartySuggestions"
Type = "DWord"
EnableValue = 1
DisableValue = $null
},
@{
Name = "19.7.8.5 - User: Turn off Spotlight collection on Desktop (Enabled)"
Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
ValueName = "DisableSpotlightCollectionOnDesktop"
Type = "DWord"
EnableValue = 1
DisableValue = $null
},
@{
Name = "19.7.26.1 - User: Prevent users from sharing files within their profile (Enabled)"
Key = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
ValueName = "NoInplaceSharing"
Type = "DWord"
EnableValue = 1
DisableValue = $null
},
@{
Name = "19.7.44.1 - User: Always install with elevated privileges (Disabled)"
Key = "HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer"
ValueName = "AlwaysInstallElevated"
Type = "DWord"
EnableValue = 0
DisableValue = $null
}
)
foreach ($Policy in $RegistryPolicies) {
    $PolicyParams = @{
        Name         = $Policy.Name
        Key          = $Policy.Key
        ValueName    = $Policy.ValueName
        Type         = $Policy.Type
        EnableValue  = $Policy.EnableValue
        DisableValue = $Policy.DisableValue
        Mode         = $Action
    }
    Set-CISRegistryPolicy @PolicyParams
}


#---------------------------------------------------------------------------


#3. SECURITY POLICY & ADVANCED AUDIT POLICY TEMPLATES (GptTmpl.inf & audit.csv)


#---------------------------------------------------------------------------

if (-not (Test-Path $ExportPath)) {
New-Item -ItemType Directory -Path $ExportPath -Force | Out-Null
}
$InfPath = Join-Path $ExportPath "GptTmpl.inf"
$AuditCsvPath = Join-Path $ExportPath "audit.csv"
if ($Action -eq "Enable") {
Write-Host "`n[GENERATE] Creating Security Template (GptTmpl.inf) at $InfPath" -ForegroundColor Green
# Covers:
# 2.2.3  - SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11 (Administrators, Authenticated Users)
# 2.2.8  - SeInteractiveLogonRight = *S-1-5-32-544 (Administrators)
# 2.2.11 - SeBackupPrivilege = *S-1-5-32-544 (Administrators)
# 2.2.23 - SeDenyBatchLogonRight = *S-1-5-32-546 (Guests)
# 2.2.24 - SeDenyServiceLogonRight = *S-1-5-32-546 (Guests)
# 2.2.25 - SeDenyInteractiveLogonRight = *S-1-5-32-546 (Guests)
# 2.2.31 - SeAuditPrivilege = *S-1-5-19,*S-1-5-20 (LOCAL SERVICE, NETWORK SERVICE)
# 2.2.33 - SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6 (Admin, Local/Net Service, Service)
# 2.2.46 - SeRestorePrivilege = *S-1-5-32-544 (Administrators)
# 2.2.47 - SeShutdownPrivilege = *S-1-5-32-544 (Administrators)
# 2.3.1.3 - NewAdministratorName = "SysAdmin_Local"
# 2.3.1.4 - NewGuestName = "Visitor_Disabled"
# Note: 2.2.22 (SeDenyNetworkLogonRight) and 2.2.27 (SeDenyRemoteInteractiveLogonRight) are EXCLUDED for RDP safety.
$InfContent = @"
[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[System Access]
NewAdministratorName = "SysAdmin_Local"
NewGuestName = "Visitor_Disabled"
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11
SeInteractiveLogonRight = *S-1-5-32-544
SeBackupPrivilege = *S-1-5-32-544
SeDenyBatchLogonRight = *S-1-5-32-546
SeDenyServiceLogonRight = *S-1-5-32-546
SeDenyInteractiveLogonRight = *S-1-5-32-546
SeAuditPrivilege = *S-1-5-19,*S-1-5-20
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
SeRestorePrivilege = *S-1-5-32-544
SeShutdownPrivilege = *S-1-5-32-544
"@
Set-Content -Path $InfPath -Value $InfContent -Encoding Unicode
Write-Host "[GENERATE] Creating Advanced Audit Policy CSV (audit.csv) at $AuditCsvPath" -ForegroundColor Green
# Covers 17.1.1 through 17.9.5
$AuditContent = @"
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
,System,Audit Credential Validation,{0CCE923F-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Application Group Management,{0CCE9239-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Security Group Management,{0CCE9237-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit User Account Management,{0CCE9235-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit PNP Activity,{0CCE9248-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Account Lockout,{0CCE9217-69AE-11D9-BED3-505054503030},Failure,,2
,System,Audit Group Membership,{0CCE9249-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Logoff,{0CCE9216-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Other Logon/Logoff Events,{0CCE921C-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Special Logon,{0CCE921B-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Detailed File Share,{0CCE9244-69AE-11D9-BED3-505054503030},Failure,,2
,System,Audit File Share,{0CCE9224-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Other Object Access Events,{0CCE9227-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Removable Storage,{0CCE9245-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Audit Policy Change,{0CCE922F-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Authentication Policy Change,{0CCE9230-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Authorization Policy Change,{0CCE9231-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit MPSSVC Rule-Level Policy Change,{0CCE9232-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Other Policy Change Events,{0CCE9234-69AE-11D9-BED3-505054503030},Failure,,2
,System,Audit Sensitive Privilege Use,{0CCE9228-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit IPsec Driver,{0CCE9213-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Other System Events,{0CCE9214-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Security State Change,{0CCE9210-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Security System Extension,{0CCE9211-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit System Integrity,{0CCE9212-69AE-11D9-BED3-505054503030},Success and Failure,,3
"@
Set-Content -Path $AuditCsvPath -Value $AuditContent -Encoding ASCII
# Copy templates directly into SYSVOL for the target GPO
$Domain = (Get-ADDomain).DNSRoot
$GPOGuid = $GPO.Id.ToString("B").ToUpper()
$SysvolSecEdit = "\\$Domain\SYSVOL\$Domain\Policies\$GPOGuid\Machine\Microsoft\Windows NT\SecEdit"
$SysvolAudit = "\\$Domain\SYSVOL\$Domain\Policies\$GPOGuid\Machine\Microsoft\Windows NT\Audit"
New-Item -ItemType Directory -Path $SysvolSecEdit -Force | Out-Null
New-Item -ItemType Directory -Path $SysvolAudit -Force | Out-Null
Copy-Item -Path $InfPath -Destination (Join-Path $SysvolSecEdit "GptTmpl.inf") -Force
Copy-Item -Path $AuditCsvPath -Destination (Join-Path $SysvolAudit "audit.csv") -Force
Write-Host "[SYSVOL] Copied GptTmpl.inf and audit.csv to GPO SYSVOL directory." -ForegroundColor Cyan
}
else {
Write-Host "`n[ROLLBACK] Removing Security and Audit policy files from GPO SYSVOL..." -ForegroundColor Yellow
$Domain = (Get-ADDomain).DNSRoot
$GPOGuid = $GPO.Id.ToString("B").ToUpper()
$SysvolInf = "\\$Domain\SYSVOL\$Domain\Policies\$GPOGuid\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
$SysvolCsv = "\\$Domain\SYSVOL\$Domain\Policies\$GPOGuid\Machine\Microsoft\Windows NT\Audit\audit.csv"
if (Test-Path $SysvolInf) { Remove-Item $SysvolInf -Force }
if (Test-Path $SysvolCsv) { Remove-Item $SysvolCsv -Force }
Write-Host "[ROLLBACK] Removed GptTmpl.inf and audit.csv from SYSVOL." -ForegroundColor Yellow
}
Write-Host "`n========================================================" -ForegroundColor Cyan
Write-Host " Completed! Run 'gpupdate /force' on target servers." -ForegroundColor Cyan
Write-Host "========================================================`n" -ForegroundColor Cyan
