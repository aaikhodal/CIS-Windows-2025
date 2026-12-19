#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Production-ready consolidated remediation and rollback automation for CIS Benchmark Level 1
    (Microsoft Windows Server 2025 / 2022) via Active Directory Group Policy Object (GPO).

.DESCRIPTION
    Combines all CIS Level 1 policies into a single idempotent, rollback-capable script:
      1. Registry-based Administrative Templates & Security Options (Registry.pol) - Sections 2.3, 9, 18, 19
      2. Group Policy Preferences (GPP) Registry.xml (Machine & User) in SYSVOL
      3. Microsoft Defender Exploit Guard Attack Surface Reduction (ASR) Rules (12 rules)
      4. Advanced Audit Policy Subcategories (audit.csv - 27 subcategories) - Section 17
      5. Security Template (GptTmpl.inf) for Password Policy, User Rights & Account Renames - Section 2.2 & 2.3.1
      6. Explicit RDP Safeguards: Excludes CIS 2.2.22 & 2.2.27 local account lockouts and adds TCP/UDP 3389 Firewall Allow rules
      7. AD Client-Side Extension (CSE) GUID registration & atomic version increments (gpt.ini + AD versionNumber)
      8. Full dry-run (-WhatIf) and complete rollback (-Action Disable) support

.PARAMETER Action
    'Enable' to apply all CIS remediations, or 'Disable' to roll back and revert to defaults.

.PARAMETER GPOName
    Name of the target Active Directory GPO. Defaults to 'CIS-WinServer2025-L1-Production'.

.PARAMETER DomainName
    Optional AD Domain FQDN. Defaults to the current domain.

.PARAMETER TargetOU
    Optional Distinguished Name (DN) of an OU to link/unlink the GPO (e.g., "OU=Servers,DC=corp,DC=local").

.PARAMETER NewAdminName
    New name for the built-in Administrator account (CIS 2.3.1.3). Defaults to 'SysAdmin_Local'.

.PARAMETER NewGuestName
    New name for the built-in Guest account (CIS 2.3.1.4). Defaults to 'Visitor_Disabled'.

.PARAMETER IncludeGPP
    Switch to also write GPP Registry.xml files and register the GPP Registry CSE.

.PARAMETER ExportBackupPath
    Optional local directory path to export backup copies of generated templates (GptTmpl.inf, audit.csv, Registry.xml).

.EXAMPLE
    .\Invoke-CISBenchmarkRemediation.ps1 -Action Enable -WhatIf
.EXAMPLE
    .\Invoke-CISBenchmarkRemediation.ps1 -Action Enable -GPOName "CIS-Win2025-L1-Prod" -TargetOU "OU=Servers,DC=corp,DC=local" -IncludeGPP
.EXAMPLE
    .\Invoke-CISBenchmarkRemediation.ps1 -Action Disable -GPOName "CIS-Win2025-L1-Prod" -TargetOU "OU=Servers,DC=corp,DC=local"
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param (
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet("Enable", "Disable")]
    [string]$Action,

    [Parameter(Mandatory = $false)]
    [string]$GPOName = "CIS-Benchmark-Remediation-L1_2025_V1",

    [Parameter(Mandatory = $false)]
    [string]$DomainName = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name,

    [Parameter(Mandatory = $false)]
    [string]$TargetOU,

    [Parameter(Mandatory = $false)]
    [string]$NewAdminName = "SysAdmin_Local",

    [Parameter(Mandatory = $false)]
    [string]$NewGuestName = "Visitor_Disabled",

    [Parameter(Mandatory = $false)]
    [switch]$IncludeGPP,

    [Parameter(Mandatory = $false)]
    [string]$ExportBackupPath
)

# ==============================================================================
# 0. MODULE VERIFICATION
# ==============================================================================
foreach ($Module in @("GroupPolicy", "ActiveDirectory")) {
    if (-not (Get-Module -ListAvailable -Name $Module)) {
        Write-Error "Required module '$Module' not found. Install RSAT tools before running."
        exit 1
    }
    Import-Module $Module -ErrorAction Stop
}

# ==============================================================================
# 1. MASTER DEDUPLICATED REGISTRY POLICIES (SECTIONS 2.3, 9, 18, 19)
# ==============================================================================
$CISRegistryPolicies = @(
    # --- Section 2.3: Security Options (Registry-Backed) ---
    @{ RuleID = "2.3.2.1";   Name = "Audit: Force audit policy subcategory override"; Key = "HKLM\System\CurrentControlSet\Control\Lsa"; ValueName = "SCENoApplyLegacyAuditPolicy"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.7.2";   Name = "Interactive logon: Don't display last signed-in"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"; ValueName = "DontDisplayLastUserName"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.7.3";   Name = "Interactive logon: Machine inactivity limit (900s)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"; ValueName = "InactivityTimeoutSecs"; Type = "DWord"; EnableVal = 900 },
    @{ RuleID = "2.3.7.4";   Name = "Interactive logon: Legal notice text"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"; ValueName = "LegalNoticeText"; Type = "String"; EnableVal = "Authorized users only. All activity may be monitored and reported." },
    @{ RuleID = "2.3.7.5";   Name = "Interactive logon: Legal notice caption"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"; ValueName = "LegalNoticeCaption"; Type = "String"; EnableVal = "Security Notice" },
    @{ RuleID = "2.3.7.8";   Name = "Interactive logon: Require DC auth to unlock"; Key = "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; ValueName = "ForceUnlockLogon"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.7.9";   Name = "Interactive logon: Smart card removal (Lock = 1)"; Key = "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; ValueName = "ScRemoveOption"; Type = "String"; EnableVal = "1" },
    @{ RuleID = "2.3.8.1";   Name = "MS network client: Digitally sign comms (always)"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "RequireSecuritySignature"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.9.2";   Name = "MS network server: Digitally sign comms (always)"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "RequireSecuritySignature"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.9.3";   Name = "MS network server: Digitally sign comms (if agrees)"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "EnableSecuritySignature"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.9.5";   Name = "MS network server: Server SPN target name validation"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "SmbServerNameHardeningLevel"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.10.3";  Name = "Network access: No anonymous SAM/share enum"; Key = "HKLM\System\CurrentControlSet\Control\Lsa"; ValueName = "RestrictAnonymous"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.10.11"; Name = "Network access: Restrict remote calls to SAM"; Key = "HKLM\System\CurrentControlSet\Control\Lsa"; ValueName = "RestrictRemoteSAM"; Type = "String"; EnableVal = "O:BAG:BAD:(A;;RC;;;BA)" },
    @{ RuleID = "2.3.11.1";  Name = "Network security: Local System computer identity NTLM"; Key = "HKLM\System\CurrentControlSet\Control\Lsa"; ValueName = "UseMachineId"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.11.2";  Name = "Network security: Allow LocalSystem NULL session fallback (Disabled)"; Key = "HKLM\System\CurrentControlSet\Control\Lsa"; ValueName = "AllowNullSessionFallback"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "2.3.11.3";  Name = "Network security: Allow PKU2U online identities (Disabled)"; Key = "HKLM\System\CurrentControlSet\Control\Lsa\pku2u"; ValueName = "AllowOnlineID"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "2.3.11.4";  Name = "Network security: Kerberos encryption types (AES/Future)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters"; ValueName = "SupportedEncryptionTypes"; Type = "DWord"; EnableVal = 2147483640 },
    @{ RuleID = "2.3.11.7";  Name = "Network security: LAN Manager auth level (NTLMv2 only = 5)"; Key = "HKLM\System\CurrentControlSet\Control\Lsa"; ValueName = "LmCompatibilityLevel"; Type = "DWord"; EnableVal = 5 },
    @{ RuleID = "2.3.11.10"; Name = "Network security: Min session security NTLM SSP clients"; Key = "HKLM\System\CurrentControlSet\Control\Lsa\MSV1_0"; ValueName = "NTLMMinClientSec"; Type = "DWord"; EnableVal = 537395200 },
    @{ RuleID = "2.3.11.11"; Name = "Network security: Min session security NTLM SSP servers"; Key = "HKLM\System\CurrentControlSet\Control\Lsa\MSV1_0"; ValueName = "NTLMMinServerSec"; Type = "DWord"; EnableVal = 537395200 },
    @{ RuleID = "2.3.11.12"; Name = "Network security: Audit Incoming NTLM Traffic"; Key = "HKLM\System\CurrentControlSet\Control\Lsa\MSV1_0"; ValueName = "AuditReceivingNTLMTraffic"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "2.3.11.14"; Name = "Network security: Audit Outgoing NTLM Traffic"; Key = "HKLM\System\CurrentControlSet\Control\Lsa\MSV1_0"; ValueName = "RestrictSendingNTLMTraffic"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.17.1";  Name = "UAC: Admin Approval Mode for Built-in Admin"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"; ValueName = "FilterAdministratorToken"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "2.3.17.2";  Name = "UAC: Elevation prompt for admins (Consent secure desktop = 2)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"; ValueName = "ConsentPromptBehaviorAdmin"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "2.3.17.3";  Name = "UAC: Elevation prompt for standard users (Deny = 0)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"; ValueName = "ConsentPromptBehaviorUser"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.1: Control Panel / Personalization & Speech ---
    @{ RuleID = "18.1.1.1"; Name = "Prevent enabling lock screen camera"; Key = "HKLM\Software\Policies\Microsoft\Windows\Personalization"; ValueName = "NoLockScreenCamera"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.1.1.2"; Name = "Prevent enabling lock screen slide show"; Key = "HKLM\Software\Policies\Microsoft\Windows\Personalization"; ValueName = "NoLockScreenSlideshow"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.1.2.2"; Name = "Disallow online speech recognition services"; Key = "HKLM\Software\Policies\Microsoft\InputPersonalization"; ValueName = "AllowInputPersonalization"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.4: Legacy Protocols & Driver Hardening ---
    @{ RuleID = "18.4.1"; Name = "Apply UAC restrictions to local accounts on network logons"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"; ValueName = "LocalAccountTokenFilterPolicy"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.4.2"; Name = "Configure SMB v1 client driver (Disable = 4)"; Key = "HKLM\System\CurrentControlSet\Services\mrxsmb10"; ValueName = "Start"; Type = "DWord"; EnableVal = 4 },
    @{ RuleID = "18.4.3"; Name = "Configure SMB v1 server (Disabled)"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "SMB1"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.4.6"; Name = "NetBT NodeType configuration (P-node = 2)"; Key = "HKLM\System\CurrentControlSet\Services\NetBT\Parameters"; ValueName = "NodeType"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.4.7"; Name = "WDigest Authentication (Disabled)"; Key = "HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest"; ValueName = "UseLogonCredential"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.5: MSS (Microsoft Security Solutions) ---
    @{ RuleID = "18.5.1";  Name = "MSS: Enable Automatic Logon (Disabled)"; Key = "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; ValueName = "AutoAdminLogon"; Type = "String"; EnableVal = "0" },
    @{ RuleID = "18.5.2";  Name = "MSS: DisableIPSourceRouting IPv6 (Highest = 2)"; Key = "HKLM\System\CurrentControlSet\Services\Tcpip6\Parameters"; ValueName = "DisableIPSourceRouting"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.5.3";  Name = "MSS: DisableIPSourceRouting IPv4 (Highest = 2)"; Key = "HKLM\System\CurrentControlSet\Services\Tcpip\Parameters"; ValueName = "DisableIPSourceRouting"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.5.4";  Name = "MSS: EnableICMPRedirect (Disabled)"; Key = "HKLM\System\CurrentControlSet\Services\Tcpip\Parameters"; ValueName = "EnableICMPRedirect"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.5.6";  Name = "MSS: NoNameReleaseOnDemand (Enabled)"; Key = "HKLM\System\CurrentControlSet\Services\NetBT\Parameters"; ValueName = "NoNameReleaseOnDemand"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.5.8";  Name = "MSS: SafeDllSearchMode (Enabled)"; Key = "HKLM\System\CurrentControlSet\Control\Session Manager"; ValueName = "SafeDllSearchMode"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.5.9";  Name = "MSS: ScreenSaverGracePeriod (5 seconds)"; Key = "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; ValueName = "ScreenSaverGracePeriod"; Type = "String"; EnableVal = "5" },
    @{ RuleID = "18.5.12"; Name = "MSS: Security event log WarningLevel (90%)"; Key = "HKLM\System\CurrentControlSet\Services\Eventlog\Security"; ValueName = "WarningLevel"; Type = "DWord"; EnableVal = 90 },

    # --- Section 18.6: Network, DNS & SMB Server/Client ---
    @{ RuleID = "18.6.4.1";  Name = "Configure mDNS protocol (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableMDNS"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.4.2";  Name = "Disable NetBIOS on public networks (2)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableNetbios"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.6.4.4";  Name = "Turn off LLMNR (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableMulticast"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.7.1";  Name = "Lanman Server: Audit client does not support encryption"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "AuditClientDoesNotSupportEncryption"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.7.2";  Name = "Lanman Server: Audit client does not support signing"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "AuditClientDoesNotSupportSigning"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.7.3";  Name = "Lanman Server: Audit insecure guest logon"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "AuditInsecureGuestLogon"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.7.4";  Name = "Lanman Server: Enable authentication rate limiter"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "EnableAuthRateLimiter"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.7.5";  Name = "Lanman Server: Disable remote mailslots"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "EnableMailslots"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.7.6";  Name = "Lanman Server: Min SMB version 3.1.1 (785)"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "MinSmb2Dialect"; Type = "DWord"; EnableVal = 785 },
    @{ RuleID = "18.6.7.7";  Name = "Lanman Server: Auth rate limiter delay (2000 ms)"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "AuthRateLimiterDelayInMs"; Type = "DWord"; EnableVal = 2000 },
    @{ RuleID = "18.6.8.1";  Name = "Lanman Workstation: Audit insecure guest logon"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "AuditInsecureGuestLogon"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.8.2";  Name = "Lanman Workstation: Audit server no encryption"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "AuditServerDoesNotSupportEncryption"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.8.3";  Name = "Lanman Workstation: Audit server no signing"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "AuditServerDoesNotSupportSigning"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.8.4";  Name = "Lanman Workstation: Disable insecure guest logons"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "AllowInsecureGuestAuth"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.8.5";  Name = "Lanman Workstation: Disable remote mailslots"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "EnableMailslots"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.8.6";  Name = "Lanman Workstation: Min SMB version 3.1.1 (785)"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "MinSmb2Dialect"; Type = "DWord"; EnableVal = 785 },
    @{ RuleID = "18.6.8.7";  Name = "Lanman Workstation: Require Encryption"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "RequireEncryption"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.11.2"; Name = "Prohibit Network Bridge"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_AllowNetBridge_NLA"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.11.3"; Name = "Prohibit Internet Connection Sharing"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_ShowSharedAccessUI"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.11.4"; Name = "Require elevation to set network location"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_StdDomainUserSetLocation"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.14.1"; Name = "Hardened UNC Paths (NETLOGON)"; Key = "HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"; ValueName = "\\*\NETLOGON"; Type = "String"; EnableVal = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1" },
    @{ RuleID = "18.6.14.1"; Name = "Hardened UNC Paths (SYSVOL)"; Key = "HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"; ValueName = "\\*\SYSVOL"; Type = "String"; EnableVal = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1" },
    @{ RuleID = "18.6.21.1"; Name = "Minimize simultaneous connections (3)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WcmSvc\GroupPolicy"; ValueName = "fMinimizeConnections"; Type = "DWord"; EnableVal = 3 },

    # --- Section 18.7: Printers & Print Spooler RPC ---
    @{ RuleID = "18.7.2";  Name = "Configure Redirection Guard (Print Spooler)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers"; ValueName = "RedirectionguardPolicy"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.7.3";  Name = "Outgoing Print RPC over TCP"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcUseNamedPipeProtocol"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.7.4";  Name = "Outgoing Print RPC authentication"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcAuthentication"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.7.5";  Name = "Incoming Print RPC over TCP"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcProtocols"; Type = "DWord"; EnableVal = 5 },
    @{ RuleID = "18.7.6";  Name = "Incoming Print RPC auth (Negotiate)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "ForceKerberosForRpc"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.7.7";  Name = "Print RPC over TCP port (Dynamic = 0)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcTcpPort"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.7.8";  Name = "Print Spooler RPC packet-level privacy"; Key = "HKLM\System\CurrentControlSet\Control\Print"; ValueName = "RpcAuthnLevelPrivacyEnabled"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.7.10"; Name = "Limit print driver install to Administrators"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; ValueName = "RestrictDriverInstallationToAdministrators"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.7.11"; Name = "Manage processing of Queue-specific files"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers"; ValueName = "CopyFilesPolicy"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.7.12"; Name = "Point and Print: New connection warning/elevation"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; ValueName = "NoWarningNoElevationOnInstall"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.7.13"; Name = "Point and Print: Update prompt settings"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; ValueName = "UpdatePromptSettings"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.9: System ---
    @{ RuleID = "18.9.3.1";    Name = "Include command line in process creation events"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit"; ValueName = "ProcessCreationIncludeCmdLine_Enabled"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.4.1";    Name = "Encryption Oracle Remediation (Force Updated = 0)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters"; ValueName = "AllowEncryptionOracle"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.4.2";    Name = "Allow delegation of non-exportable credentials"; Key = "HKLM\Software\Policies\Microsoft\Windows\CredentialsDelegation"; ValueName = "AllowProtectedCreds"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.7.2";    Name = "Prevent device metadata retrieval from Internet"; Key = "HKLM\Software\Policies\Microsoft\Windows\Device Metadata"; ValueName = "PreventDeviceMetadataFromNetwork"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.13.1";   Name = "Early Launch Antimalware DriverLoadPolicy"; Key = "HKLM\System\CurrentControlSet\Policies\EarlyLaunch"; ValueName = "DriverLoadPolicy"; Type = "DWord"; EnableVal = 3 },
    @{ RuleID = "18.9.19.2";   Name = "Registry policy background processing"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"; ValueName = "NoBackgroundPolicy"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.19.3";   Name = "Registry policy process unchanged GPOs"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"; ValueName = "NoGPOListChanges"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.19.4";   Name = "Security policy background processing"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"; ValueName = "NoBackgroundPolicy"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.19.5";   Name = "Security policy process unchanged GPOs"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"; ValueName = "NoGPOListChanges"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.19.6";   Name = "Continue experiences on this device (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "EnableCdp"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.20.1.1"; Name = "Turn off downloading of print drivers over HTTP"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers"; ValueName = "DisableWebPnPDownload"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.20.1.5"; Name = "Turn off Internet download for Web publishing wizards"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"; ValueName = "NoWebServices"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.24.1";   Name = "Kernel DMA Protection external device enum policy"; Key = "HKLM\Software\Policies\Microsoft\Windows\Kernel DMA Protection"; ValueName = "DeviceEnumerationPolicy"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.25.1";   Name = "LAPS: BackupDirectory (Active Directory = 2)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "BackupDirectory"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.9.25.2";   Name = "LAPS: Password expiration protection"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "ADPasswordExpirationProtectionEnabled"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.25.3";   Name = "LAPS: ADPasswordEncryptionEnabled"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "ADPasswordEncryptionEnabled"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.25.4";   Name = "LAPS: PasswordComplexity (4)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "PasswordComplexity"; Type = "DWord"; EnableVal = 4 },
    @{ RuleID = "18.9.25.5";   Name = "LAPS: PasswordLength (15)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "PasswordLength"; Type = "DWord"; EnableVal = 15 },
    @{ RuleID = "18.9.25.6";   Name = "LAPS: PasswordAgeDays (30)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "PasswordAgeDays"; Type = "DWord"; EnableVal = 30 },
    @{ RuleID = "18.9.25.7";   Name = "LAPS: PostAuthenticationResetDelay (8h)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "PostAuthenticationResetDelay"; Type = "DWord"; EnableVal = 8 },
    @{ RuleID = "18.9.25.8";   Name = "LAPS: PostAuthenticationActions (3)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "PostAuthenticationActions"; Type = "DWord"; EnableVal = 3 },
    @{ RuleID = "18.9.26.1";   Name = "Block custom SSPs/APs in LSASS"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "AllowCustomSSPsAPs"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.28.1";   Name = "Logon: Block showing account details on sign-in"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "BlockUserFromShowingAccountDetailsOnSignin"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.28.2";   Name = "Logon: Don't display network selection UI"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "DontDisplayNetworkSelectionUI"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.28.3";   Name = "Logon: Don't enumerate connected users on domain"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "DontEnumerateConnectedUsers"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.28.4";   Name = "Logon: Enumerate local users on domain (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "EnumerateLocalUsers"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.28.5";   Name = "Logon: Disable lock screen app notifications"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "DisableLockScreenAppNotifications"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.28.6";   Name = "Logon: Block domain picture password"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "BlockDomainPicturePassword"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.28.7";   Name = "Logon: Turn off convenience PIN sign-in"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "AllowDomainPINLogon"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.30.1.1"; Name = "Netlogon: Block NetBIOS-based DC discovery"; Key = "HKLM\Software\Policies\Microsoft\Netlogon\Parameters"; ValueName = "BlockNetbiosDiscovery"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.33.6.3"; Name = "Power: Require password on wake (battery)"; Key = "HKLM\Software\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51"; ValueName = "DCSettingIndex"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.33.6.4"; Name = "Power: Require password on wake (plugged in)"; Key = "HKLM\Software\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51"; ValueName = "ACSettingIndex"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.35.1";   Name = "Remote Assistance: Offer (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "fAllowUnsolicited"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.35.2";   Name = "Remote Assistance: Solicited (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "fAllowToGetHelp"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.36.1";   Name = "RPC Endpoint Mapper Client Authentication"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Rpc"; ValueName = "EnableAuthEpResolution"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.39.3";   Name = "SAM: Block change password RPC methods"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\SAM"; ValueName = "SamChangePasswordRpcMethods"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.51.1.1"; Name = "Windows NTP Client (Enabled)"; Key = "HKLM\Software\Policies\Microsoft\W32Time\TimeProviders\NtpClient"; ValueName = "Enabled"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.51.1.2"; Name = "Windows NTP Server (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\W32Time\TimeProviders\NtpServer"; ValueName = "Enabled"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.10: Windows Components ---
    @{ RuleID = "18.10.4.2";  Name = "Block per-user unsigned app packages"; Key = "HKLM\Software\Policies\Microsoft\Windows\Appx"; ValueName = "BlockNonAdminUserInstall"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.6.1";  Name = "Block Microsoft Accounts (MSAOptional)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"; ValueName = "MSAOptional"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.8.1";  Name = "Disallow Autoplay for non-volume devices"; Key = "HKLM\Software\Policies\Microsoft\Windows\Explorer"; ValueName = "NoAutoplayfornonVolume"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.8.2";  Name = "AutoRun: Do not execute any autorun commands"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"; ValueName = "NoAutorun"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.8.3";  Name = "Turn off Autoplay on all drives (255)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"; ValueName = "NoDriveTypeAutoRun"; Type = "DWord"; EnableVal = 255 },
    @{ RuleID = "18.10.9.1.1";Name = "Facial Features: Enhanced Anti-Spoofing"; Key = "HKLM\Software\Policies\Microsoft\Biometrics\FacialFeatures"; ValueName = "EnhancedAntiSpoofing"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.13.1"; Name = "Turn off cloud consumer account state content"; Key = "HKLM\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableConsumerAccountStateContent"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.13.3"; Name = "Turn off Microsoft consumer experiences"; Key = "HKLM\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableWindowsConsumerFeatures"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.14.1"; Name = "Connect: Require PIN for pairing"; Key = "HKLM\Software\Policies\Microsoft\Windows\Connect"; ValueName = "RequirePinForPairing"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.15.1"; Name = "CredUI: Disable password reveal button"; Key = "HKLM\Software\Policies\Microsoft\Windows\CredUI"; ValueName = "DisablePasswordReveal"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.15.2"; Name = "CredUI: Enumerate administrators on elevation (Disabled)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\CredUI"; ValueName = "EnumerateAdministrators"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.16.1"; Name = "Allow Diagnostic Data (Required = 1)"; Key = "HKLM\Software\Policies\Microsoft\Windows\DataCollection"; ValueName = "AllowTelemetry"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.16.3"; Name = "Disable OneSettings Downloads"; Key = "HKLM\Software\Policies\Microsoft\Windows\DataCollection"; ValueName = "DisableOneSettingsDownloads"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.16.4"; Name = "Do not show feedback notifications"; Key = "HKLM\Software\Policies\Microsoft\Windows\DataCollection"; ValueName = "DoNotShowFeedbackNotifications"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.16.5"; Name = "Enable OneSettings Auditing"; Key = "HKLM\Software\Policies\Microsoft\Windows\DataCollection"; ValueName = "EnableOneSettingsAuditing"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.16.6"; Name = "Limit Diagnostic Log Collection"; Key = "HKLM\Software\Policies\Microsoft\Windows\DataCollection"; ValueName = "LimitDiagnosticLogCollection"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.16.7"; Name = "Limit Dump Collection"; Key = "HKLM\Software\Policies\Microsoft\Windows\DataCollection"; ValueName = "LimitDumpCollection"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.18.2"; Name = "App Installer: Experimental features (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableExperimentalFeatures"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.18.3"; Name = "App Installer: Hash override (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableHashOverride"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.18.4"; Name = "App Installer: Local archive malware scan override (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableLocalArchiveMalwareScanOverride"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.18.5"; Name = "App Installer: MS AppInstaller protocol (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableMSAppInstallerProtocol"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.18.6"; Name = "App Installer: Store cert bypass (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableBypassCertificatePinningForMicrosoftStore"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.26.1.1"; Name = "Event Log App: Control event log behavior (0)"; Key = "HKLM\Software\Policies\Microsoft\Windows\EventLog\Application"; ValueName = "Retention"; Type = "String"; EnableVal = "0" },
    @{ RuleID = "18.10.26.1.2"; Name = "Event Log App: MaxSize (32768 KB)"; Key = "HKLM\Software\Policies\Microsoft\Windows\EventLog\Application"; ValueName = "MaxSize"; Type = "DWord"; EnableVal = 32768 },
    @{ RuleID = "18.10.26.2.1"; Name = "Event Log Sec: Control event log behavior (0)"; Key = "HKLM\Software\Policies\Microsoft\Windows\EventLog\Security"; ValueName = "Retention"; Type = "String"; EnableVal = "0" },
    @{ RuleID = "18.10.26.2.2"; Name = "Event Log Sec: MaxSize (196608 KB)"; Key = "HKLM\Software\Policies\Microsoft\Windows\EventLog\Security"; ValueName = "MaxSize"; Type = "DWord"; EnableVal = 196608 },
    @{ RuleID = "18.10.26.3.1"; Name = "Event Log Setup: Control event log behavior (0)"; Key = "HKLM\Software\Policies\Microsoft\Windows\EventLog\Setup"; ValueName = "Retention"; Type = "String"; EnableVal = "0" },
    @{ RuleID = "18.10.26.3.2"; Name = "Event Log Setup: MaxSize (32768 KB)"; Key = "HKLM\Software\Policies\Microsoft\Windows\EventLog\Setup"; ValueName = "MaxSize"; Type = "DWord"; EnableVal = 32768 },
    @{ RuleID = "18.10.26.4.1"; Name = "Event Log Sys: Control event log behavior (0)"; Key = "HKLM\Software\Policies\Microsoft\Windows\EventLog\System"; ValueName = "Retention"; Type = "String"; EnableVal = "0" },
    @{ RuleID = "18.10.26.4.2"; Name = "Event Log Sys: MaxSize (32768 KB)"; Key = "HKLM\Software\Policies\Microsoft\Windows\EventLog\System"; ValueName = "MaxSize"; Type = "DWord"; EnableVal = 32768 },
    @{ RuleID = "18.10.29.2"; Name = "Explorer: Apply Mark of the Web (Disabled override)"; Key = "HKLM\Software\Policies\Microsoft\Windows\Explorer"; ValueName = "DisableMotwOnInsecurePathCopy"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.29.3"; Name = "Explorer: Turn off DEP (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\Explorer"; ValueName = "NoDataExecutionPrevention"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.29.4"; Name = "Explorer: Turn off heap termination (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\Explorer"; ValueName = "NoHeapTerminationOnCorruption"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.29.5"; Name = "Explorer: Turn off shell protocol protected mode (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\Explorer"; ValueName = "PreXPSP2ShellProtocolBehavior"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.42.1"; Name = "Block consumer Microsoft account user auth"; Key = "HKLM\Software\Policies\Microsoft\MicrosoftAccount"; ValueName = "DisableUserAuth"; Type = "DWord"; EnableVal = 1 },

    # --- Section 18.10.43: Microsoft Defender Antivirus ---
    @{ RuleID = "18.10.43.4.1";    Name = "Defender: Enable EDR in block mode"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Features"; ValueName = "PassiveRemediation"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.6.1.1";  Name = "Defender: Configure ASR rules (Enabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR"; ValueName = "ExploitGuard_ASR_Rules"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.7.1";    Name = "Defender: Enable file hash computation"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\MpEngine"; ValueName = "EnableFileHashComputation"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.10.1";   Name = "Defender: RTP & Updates during OOBE"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection"; ValueName = "OOBEEnableRtpAndSigUpdate"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.10.2";   Name = "Defender: Scan all downloaded files/attachments"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection"; ValueName = "DisableIOAVProtection"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.43.10.3";   Name = "Defender: Real-time protection (Enabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection"; ValueName = "DisableRealtimeMonitoring"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.43.10.4";   Name = "Defender: Behavior monitoring (Enabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection"; ValueName = "DisableBehaviorMonitoring"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.43.10.5";   Name = "Defender: Script scanning (Enabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection"; ValueName = "DisableScriptScanning"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.43.11.1.1.2"; Name = "Defender: Brute-Force Protection (Audit = 2)"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\Brute-Force Protection"; ValueName = "BruteForceProtectionAggressiveness"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.10.43.13.1";   Name = "Defender: Scan excluded dirs in quick scan"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "ScanExcludedDirectoriesDuringQuickScan"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.13.2";   Name = "Defender: Scan packed executables"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "DisablePackedExeScanning"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.43.13.3";   Name = "Defender: Scan removable drives"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "DisableRemovableDriveScanning"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.43.13.4";   Name = "Defender: Catchup quick scan after 7 days"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "DaysUntilAggressiveCatchupQuickScan"; Type = "DWord"; EnableVal = 7 },
    @{ RuleID = "18.10.43.13.5";   Name = "Defender: E-mail scanning"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "DisableEmailScanning"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.43.16";     Name = "Defender: PUA Protection (Block = 1)"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender"; ValueName = "PUAProtection"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.17";     Name = "Defender: Hide exclusions from local users"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender"; ValueName = "HideExclusionsFromLocalUsers"; Type = "DWord"; EnableVal = 1 },

    # --- Section 18.10.51 - 18.10.92: OneDrive, RDS, Feeds, Search, SmartScreen, Installer, WinRM ---
    @{ RuleID = "18.10.51.1";   Name = "OneDrive: Prevent file storage"; Key = "HKLM\Software\Policies\Microsoft\Windows\OneDrive"; ValueName = "DisableFileSyncNGSC"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.2.2"; Name = "RDS: Do not allow passwords to be saved"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "DisablePasswordSaving"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.3.3"; Name = "RDS: Do not allow drive redirection"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "fDisableCdm"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.9.1"; Name = "RDS: Always prompt for password on connection"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "fPromptForPassword"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.9.2"; Name = "RDS: Require secure RPC communication"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "fEncryptRPCTraffic"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.9.3"; Name = "RDS: Security layer SSL/TLS (2)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "SecurityLayer"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.10.57.3.9.4"; Name = "RDS: Require NLA"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "UserAuthentication"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.9.5"; Name = "RDS: Encryption level High (3)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "MinEncryptionLevel"; Type = "DWord"; EnableVal = 3 },
    @{ RuleID = "18.10.57.3.11.1"; Name = "RDS: Delete temp folders on exit"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "DeleteTempDirsOnExit"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.11.2"; Name = "RDS: Use temp folders per session"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "PerSessionTempDir"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.58.1";   Name = "RSS Feeds: Disable enclosure download"; Key = "HKLM\Software\Policies\Microsoft\Internet Explorer\Feeds"; ValueName = "DisableEnclosureDownload"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.58.2";   Name = "RSS Feeds: Disallow basic auth in clear"; Key = "HKLM\Software\Policies\Microsoft\Internet Explorer\Feeds"; ValueName = "AllowBasicAuthInClear"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.59.3";   Name = "Search: Disallow indexing encrypted items"; Key = "HKLM\Software\Policies\Microsoft\Windows\Windows Search"; ValueName = "AllowIndexingEncryptedStoresOrItems"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.76.2.1"; Name = "SmartScreen: Enable SmartScreen"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "EnableSmartScreen"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.76.2.1"; Name = "SmartScreen: ShellSmartScreenLevel (Block)"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "ShellSmartScreenLevel"; Type = "String"; EnableVal = "Block" },
    @{ RuleID = "18.10.80.2";   Name = "Windows Ink Workspace (On, disallow above lock = 1)"; Key = "HKLM\Software\Policies\Microsoft\WindowsInkWorkspace"; ValueName = "AllowWindowsInkWorkspace"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.81.1";   Name = "Installer: Allow user control over installs (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\Installer"; ValueName = "EnableUserControl"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.81.2";   Name = "Installer: Always install with elevated (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\Installer"; ValueName = "AlwaysInstallElevated"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.82.1";   Name = "Winlogon: Enable MPR notifications (Disabled)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"; ValueName = "EnableMPRNotifications"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.89.1.1"; Name = "WinRM Client: Allow Basic auth (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WinRM\Client"; ValueName = "AllowBasic"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.89.1.2"; Name = "WinRM Client: Allow unencrypted traffic (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WinRM\Client"; ValueName = "AllowUnencryptedTraffic"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.89.1.3"; Name = "WinRM Client: Disallow Digest authentication"; Key = "HKLM\Software\Policies\Microsoft\Windows\WinRM\Client"; ValueName = "AllowDigest"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.89.2.1"; Name = "WinRM Service: Allow Basic auth (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WinRM\Service"; ValueName = "AllowBasic"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.89.2.3"; Name = "WinRM Service: Allow unencrypted traffic (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WinRM\Service"; ValueName = "AllowUnencryptedTraffic"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.89.2.4"; Name = "WinRM Service: Disable RunAs credential storage"; Key = "HKLM\Software\Policies\Microsoft\Windows\WinRM\Service"; ValueName = "DisableRunAs"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.92.2.1"; Name = "Security Center: Disallow Exploit Protection override"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender Security Center\App and Browser protection"; ValueName = "DisallowExploitProtectionOverride"; Type = "DWord"; EnableVal = 1 },

    # --- Section 18.10.93: Windows Update ---
    @{ RuleID = "18.10.93.1.1"; Name = "WU: No auto-restart with logged on users (0)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU"; ValueName = "NoAutoRebootWithLoggedOnUsers"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.93.2.1"; Name = "WU: Configure Automatic Updates (Enabled = 0)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU"; ValueName = "NoAutoUpdate"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.93.2.1"; Name = "WU: AUOptions (Auto download & schedule = 4)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU"; ValueName = "AUOptions"; Type = "DWord"; EnableVal = 4 },
    @{ RuleID = "18.10.93.2.2"; Name = "WU: ScheduledInstallDay (Every day = 0)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU"; ValueName = "ScheduledInstallDay"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.93.4.1"; Name = "WU: ManagePreviewBuilds (Enabled = 1)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuilds"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.93.4.1"; Name = "WU: ManagePreviewBuildsPolicyValue (Disabled = 0)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuildsPolicyValue"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.93.4.2"; Name = "WU: DeferFeatureUpdates (Enabled = 1)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferFeatureUpdates"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.93.4.2"; Name = "WU: DeferFeatureUpdatesPeriodInDays (180)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferFeatureUpdatesPeriodInDays"; Type = "DWord"; EnableVal = 180 },
    @{ RuleID = "18.10.93.4.3"; Name = "WU: DeferQualityUpdates (Enabled = 1)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferQualityUpdates"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.93.4.3"; Name = "WU: DeferQualityUpdatesPeriodInDays (0)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferQualityUpdatesPeriodInDays"; Type = "DWord"; EnableVal = 0 },

    # --- Section 19: User Configuration ---
    @{ RuleID = "19.5.1.1";  Name = "User: Turn off lock screen toast notifications"; Key = "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications"; ValueName = "NoToastApplicationNotificationOnLockScreen"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "19.7.5.1";  Name = "User: Preserve zone info in attachments (2)"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "SaveZoneInformation"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "19.7.5.2";  Name = "User: Notify AV on opening attachments (3)"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "ScanWithAntiVirus"; Type = "DWord"; EnableVal = 3 },
    @{ RuleID = "19.7.8.1";  Name = "User: Disable Windows Spotlight on lock screen"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "ConfigureWindowsSpotlight"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "19.7.8.2";  Name = "User: Disable third-party Spotlight suggestions"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableThirdPartySuggestions"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "19.7.8.5";  Name = "User: Turn off Spotlight collection on Desktop"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableSpotlightCollectionOnDesktop"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "19.7.26.1"; Name = "User: Prevent profile file sharing"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"; ValueName = "NoInplaceSharing"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "19.7.44.1"; Name = "User: Always install with elevated (Disabled)"; Key = "HKCU\Software\Policies\Microsoft\Windows\Installer"; ValueName = "AlwaysInstallElevated"; Type = "DWord"; EnableVal = 0 },

    # --- Section 9: Windows Defender Firewall Profiles & Logging ---
    @{ RuleID = "9.1.1"; Name = "Domain Firewall: State (On)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile"; ValueName = "EnableFirewall"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.1.2"; Name = "Domain Firewall: Inbound Block"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile"; ValueName = "DefaultInboundAction"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.1.3"; Name = "Domain Firewall: Disable Notifications"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile"; ValueName = "DisableNotifications"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.1.4"; Name = "Domain Firewall: LogFilePath"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\domainfw.log" },
    @{ RuleID = "9.1.5"; Name = "Domain Firewall: LogFileSize (16384)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
    @{ RuleID = "9.1.6"; Name = "Domain Firewall: LogDroppedPackets"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.1.7"; Name = "Domain Firewall: LogSuccessfulConnections"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },

    @{ RuleID = "9.2.1"; Name = "Private Firewall: State (On)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile"; ValueName = "EnableFirewall"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.2.2"; Name = "Private Firewall: Inbound Block"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile"; ValueName = "DefaultInboundAction"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.2.3"; Name = "Private Firewall: Disable Notifications"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile"; ValueName = "DisableNotifications"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.2.4"; Name = "Private Firewall: LogFilePath"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\privatefw.log" },
    @{ RuleID = "9.2.5"; Name = "Private Firewall: LogFileSize (16384)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
    @{ RuleID = "9.2.6"; Name = "Private Firewall: LogDroppedPackets"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.2.7"; Name = "Private Firewall: LogSuccessfulConnections"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },

    @{ RuleID = "9.3.1"; Name = "Public Firewall: State (On)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "EnableFirewall"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.3.2"; Name = "Public Firewall: Inbound Block"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "DefaultInboundAction"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.3.3"; Name = "Public Firewall: Disable Notifications"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "DisableNotifications"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.3.4"; Name = "Public Firewall: Disallow Local Policy Merge"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "AllowLocalPolicyMerge"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "9.3.5"; Name = "Public Firewall: Disallow Local IPsec Merge"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "AllowLocalIPsecPolicyMerge"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "9.3.6"; Name = "Public Firewall: LogFilePath"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\publicfw.log" },
    @{ RuleID = "9.3.7"; Name = "Public Firewall: LogFileSize (16384)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
    @{ RuleID = "9.3.8"; Name = "Public Firewall: LogDroppedPackets"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.3.9"; Name = "Public Firewall: LogSuccessfulConnections"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },

    # --- Explicit RDP Safeguard Firewall Rules (Prevents lockout on port 3389) ---
    @{ RuleID = "RDP-SAFEGUARD"; Name = "Allow Inbound RDP TCP 3389"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules"; ValueName = "CIS-Safeguard-RDP-TCP"; Type = "String"; EnableVal = "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=CIS Safeguard Allow RDP TCP|" },
    @{ RuleID = "RDP-SAFEGUARD"; Name = "Allow Inbound RDP UDP 3389"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules"; ValueName = "CIS-Safeguard-RDP-UDP"; Type = "String"; EnableVal = "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=3389|Name=CIS Safeguard Allow RDP UDP|" }
)

# 12 CIS Attack Surface Reduction (ASR) Rules (Block = 1)
$AsrRules = @(
    "56a863a9-113f-425a-ab2b-232607937903", # Block abuse of exploited vulnerable signed drivers
    "76743d55-2d32-47dc-86b3-d4447547cb7d", # Block Adobe Reader from creating child processes
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a", # Block Office apps from creating child processes
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", # Block credential stealing from LSASS
    "be9ba2d9-53ea-44a7-9161-ab4c4fceea57", # Block executable content from email/webmail
    "01443614-cd74-433a-b99e-2ecdc07bfc25", # Block executable files unless criteria met
    "5beb7efe-427c-4028-b999-4477211bf74b", # Block obfuscated scripts
    "d3e037e1-3eb8-44c8-a917-57927947596d", # Block JS/VBScript launching downloaded exec
    "3b576469-a4a6-4443-8c76-80927b1a53e8", # Block Office apps from creating executable content
    "756346d0-4783-49d4-ad7b-4189233857e8", # Block Office apps from injecting code
    "26190899-773f-4764-bb10-739dec4197e3", # Block Office comm apps from creating child processes
    "b2b0f4d1-016e-4770-a7a1-d57429b6d08c"  # Block untrusted/unsigned USB processes
)
$AsrKey = "HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules"

# ==============================================================================
# 2. HELPER FUNCTIONS
# ==============================================================================
function Set-GpoClientSideExtensions {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$GPOGuid,
        [Parameter(Mandatory = $true)][bool]$FullExtensions,
        [Parameter(Mandatory = $false)][bool]$WithGPP = $false
    )

    $DomainObj = Get-ADDomain -Server $DomainName
    $GPODN = "CN={$GPOGuid},CN=Policies,CN=System,$($DomainObj.DistinguishedName)"

    $RegPolCSE   = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
    $SecEditCSE  = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
    $FirewallCSE = "[{B087BE9D-ED37-454F-AF9C-04291E351182}{BEE07A6A-EC9F-4659-B8C9-0B1937907C83}]"
    $AuditCSE    = "[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]"
    $GppRegCSE   = "[{CAB54552-DEEA-4691-817E-ED4A4D3FED80}{A3CCFC41-20E2-46EC-B0F6-76963EC47D12}]"

    if ($FullExtensions) {
        $MachineCSE = "$RegPolCSE$SecEditCSE$FirewallCSE$AuditCSE"
        $UserCSE    = "$RegPolCSE"
        if ($WithGPP) {
            $MachineCSE += $GppRegCSE
            $UserCSE    += $GppRegCSE
        }
    } else {
        $MachineCSE = $RegPolCSE
        $UserCSE    = $RegPolCSE
    }

    if ($PSCmdlet.ShouldProcess($GPODN, "Update AD CSE extension attributes")) {
        Set-ADObject -Identity $GPODN -Server $DomainName -Replace @{
            gPCMachineExtensionNames = $MachineCSE
            gPCUserExtensionNames    = $UserCSE
        }
        Write-Host "  [+] Registered Client-Side Extensions in AD." -ForegroundColor Green
    }
}

function Update-GpoVersionNumber {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$GptIniPath,
        [Parameter(Mandatory = $true)][string]$GPODN,
        [Parameter(Mandatory = $true)][string]$DisplayName
    )

    [int]$CurrentVersion = 0
    if (Test-Path $GptIniPath) {
        foreach ($Line in (Get-Content -Path $GptIniPath -ErrorAction SilentlyContinue)) {
            if ($Line -match "^\s*Version\s*=\s*(\d+)") {
                $CurrentVersion = [int]$Matches[1]
                break
            }
        }
    }

    # Increment both Machine (high 16 bits) and User (low 16 bits): +65537 (0x00010001)
    $NewVersion = $CurrentVersion + 65537
    $GptIniContent = @"
[General]
Version=$NewVersion
displayName=$DisplayName
"@

    if ($PSCmdlet.ShouldProcess($GptIniPath, "Increment GPO version to $NewVersion")) {
        [System.IO.File]::WriteAllText($GptIniPath, $GptIniContent, [System.Text.Encoding]::ASCII)
        Set-ADObject -Identity $GPODN -Server $DomainName -Replace @{ versionNumber = $NewVersion }
        Write-Host "  [+] GPO Version updated: $CurrentVersion -> $NewVersion (gpt.ini & AD)." -ForegroundColor Green
    }
}

# ==============================================================================
# 3. ENABLE (REMEDIATION) WORKFLOW
# ==============================================================================
function Invoke-EnableRemediation {
    Write-Host "`n==================================================================" -ForegroundColor Cyan
    Write-Host " CIS Level 1 Benchmark Remediation (ENABLE) | GPO: $GPOName" -ForegroundColor Cyan
    Write-Host " Domain: $DomainName | RDP Safeguards: ACTIVE" -ForegroundColor Cyan
    Write-Host "==================================================================`n" -ForegroundColor Cyan

    $GPO = Get-GPO -Name $GPOName -Domain $DomainName -ErrorAction SilentlyContinue
    if (-not $GPO) {
        if ($PSCmdlet.ShouldProcess($GPOName, "Create new GPO in '$DomainName'")) {
            $GPO = New-GPO -Name $GPOName -Domain $DomainName -Comment "Consolidated CIS Windows Server 2025/2022 L1 Baseline (RDP-Safe)"
            Write-Host "[+] Created GPO: $GPOName" -ForegroundColor Green
        } else {
            return
        }
    } else {
        Write-Host "[*] Updating existing GPO: $GPOName" -ForegroundColor Yellow
    }

    $DomainObj      = Get-ADDomain -Server $DomainName
    $GpoGuid        = $GPO.Id.ToString().ToUpper()
    $GPODN          = "CN={$GpoGuid},CN=Policies,CN=System,$($DomainObj.DistinguishedName)"
    $SysvolBasePath = "\\$DomainName\SYSVOL\$DomainName\Policies\{$GpoGuid}"
    $SysvolAuditDir = "$SysvolBasePath\Machine\Microsoft\Windows NT\Audit"
    $SysvolSecDir   = "$SysvolBasePath\Machine\Microsoft\Windows NT\SecEdit"
    $MachGppRegDir  = "$SysvolBasePath\Machine\Preferences\Registry"
    $UserGppRegDir  = "$SysvolBasePath\User\Preferences\Registry"
    $GptIniPath     = "$SysvolBasePath\gpt.ini"

    # A. Apply Registry Policies (Registry.pol)
    Write-Host "`n--- [1/5] Applying Administrative Template & Security Option Registry Policies ---" -ForegroundColor Cyan
    $Ok = 0; $Fail = 0
    foreach ($Policy in $CISRegistryPolicies) {
        if ($PSCmdlet.ShouldProcess("$($Policy.RuleID) - $($Policy.Name)", "Set-GPRegistryValue")) {
            try {
                Set-GPRegistryValue -Name $GPOName -Domain $DomainName -Key $Policy.Key -ValueName $Policy.ValueName -Type $Policy.Type -Value $Policy.EnableVal -ErrorAction Stop | Out-Null
                $Ok++
            } catch {
                Write-Warning "  [FAIL] CIS $($Policy.RuleID) ($($Policy.ValueName)): $_"
                $Fail++
            }
        }
    }
    Write-Host "  [+] Registry Policies: $Ok applied, $Fail failed." -ForegroundColor Green

    # B. Apply 12 Defender ASR Rules
    Write-Host "`n--- [2/5] Applying Microsoft Defender ASR Rules (Block = 1) ---" -ForegroundColor Cyan
    foreach ($RuleId in $AsrRules) {
        if ($PSCmdlet.ShouldProcess("ASR $RuleId", "Set-GPRegistryValue")) {
            Set-GPRegistryValue -Name $GPOName -Domain $DomainName -Key $AsrKey -ValueName $RuleId -Type String -Value "1" -ErrorAction SilentlyContinue | Out-Null
        }
    }
    Write-Host "  [+] Configured $($AsrRules.Count) ASR rules." -ForegroundColor Green

    # C. Deploy Section 17 Advanced Audit Policy (audit.csv)
    Write-Host "`n--- [3/5] Deploying Section 17 Advanced Audit Policy (audit.csv) ---" -ForegroundColor Cyan
    $AuditCsvContent = @"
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
    if ($PSCmdlet.ShouldProcess("$SysvolAuditDir\audit.csv", "Write audit.csv to SYSVOL")) {
        if (-not (Test-Path $SysvolAuditDir)) { New-Item -Path $SysvolAuditDir -ItemType Directory -Force | Out-Null }
        [System.IO.File]::WriteAllText("$SysvolAuditDir\audit.csv", $AuditCsvContent, [System.Text.Encoding]::UTF8)
        Write-Host "  [+] audit.csv deployed (27 subcategories)." -ForegroundColor Green
    }

    # D. Deploy Security Template (GptTmpl.inf) - Password Policy, User Rights & Account Renames
    # RDP SAFEGUARD: Explicitly excludes S-1-5-113 (Local Account) from SeDenyNetworkLogonRight & SeDenyRemoteInteractiveLogonRight
    Write-Host "`n--- [4/5] Deploying Security Template (GptTmpl.inf) [RDP-Safe] ---" -ForegroundColor Cyan
    $GptTmplContent = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
MinimumPasswordLength = 14
PasswordComplexity = 1
PasswordHistorySize = 24
MaximumPasswordAge = 365
MinimumPasswordAge = 1
LockoutBadCount = 5
ResetLockoutCount = 15
LockoutDuration = 15
NewAdministratorName = "$NewAdminName"
NewGuestName = "$NewGuestName"
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11
SeInteractiveLogonRight = *S-1-5-32-544
SeBackupPrivilege = *S-1-5-32-544
SeDenyNetworkLogonRight = *S-1-5-32-546
SeDenyBatchLogonRight = *S-1-5-32-546
SeDenyServiceLogonRight = *S-1-5-32-546
SeDenyInteractiveLogonRight = *S-1-5-32-546
SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546
SeAuditPrivilege = *S-1-5-19,*S-1-5-20
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
SeRestorePrivilege = *S-1-5-32-544
SeShutdownPrivilege = *S-1-5-32-544
SeDebugPrivilege = *S-1-5-32-544
"@
    if ($PSCmdlet.ShouldProcess("$SysvolSecDir\GptTmpl.inf", "Write GptTmpl.inf to SYSVOL")) {
        if (-not (Test-Path $SysvolSecDir)) { New-Item -Path $SysvolSecDir -ItemType Directory -Force | Out-Null }
        [System.IO.File]::WriteAllText("$SysvolSecDir\GptTmpl.inf", $GptTmplContent, [System.Text.Encoding]::Unicode)
        Write-Host "  [+] GptTmpl.inf deployed (Admin='$NewAdminName', Guest='$NewGuestName')." -ForegroundColor Green
    }

    # E. Optional: Deploy GPP Registry.xml
    if ($IncludeGPP) {
        Write-Host "`n--- [5/5] Deploying Optional GPP Registry.xml ---" -ForegroundColor Cyan
        $MachGppXml = @'
<?xml version="1.0" encoding="utf-8"?>
<RegistrySettings clsid="{A3CCFC41-20E2-46ec-B0F6-76963EC47D12}">
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.1.4 - Domain Profile LogFilePath" status="CIS 9.1.4 - Domain Profile LogFilePath" image="11" changed="2026-12-18 12:00:00" uid="{D1B00001-0001-0000-0000-000000000001}">
    <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging" name="LogFilePath" type="REG_EXPAND_SZ" value="%SystemRoot%\System32\logfiles\firewall\domainfw.log"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.2.4 - Private Profile LogFilePath" status="CIS 9.2.4 - Private Profile LogFilePath" image="11" changed="2026-12-18 12:00:00" uid="{D1B00001-0002-0000-0000-000000000001}">
    <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging" name="LogFilePath" type="REG_EXPAND_SZ" value="%SystemRoot%\System32\logfiles\firewall\privatefw.log"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.3.6 - Public Profile LogFilePath" status="CIS 9.3.6 - Public Profile LogFilePath" image="11" changed="2026-12-18 12:00:00" uid="{D1B00001-0003-0000-0000-000000000001}">
    <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging" name="LogFilePath" type="REG_EXPAND_SZ" value="%SystemRoot%\System32\logfiles\firewall\publicfw.log"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 2.3.2.1 - SCENoApplyLegacyAuditPolicy" status="CIS 2.3.2.1 - SCENoApplyLegacyAuditPolicy" image="12" changed="2026-12-18 12:00:00" uid="{D1B00001-0004-0000-0000-000000000010}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="System\CurrentControlSet\Control\Lsa" name="SCENoApplyLegacyAuditPolicy" type="REG_DWORD" value="1"/>
  </Registry>
</RegistrySettings>
'@
        $UserGppXml = @'
<?xml version="1.0" encoding="utf-8"?>
<RegistrySettings clsid="{A3CCFC41-20E2-46ec-B0F6-76963EC47D12}">
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 19.5.1.1 - NoToastApplicationNotificationOnLockScreen" status="CIS 19.5.1.1 - NoToastApplicationNotificationOnLockScreen" image="12" changed="2026-12-18 12:00:00" uid="{D1B00002-0001-0000-0000-000000000001}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_CURRENT_USER" key="Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications" name="NoToastApplicationNotificationOnLockScreen" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 19.7.44.1 - AlwaysInstallElevated (Disabled)" status="CIS 19.7.44.1 - AlwaysInstallElevated (Disabled)" image="12" changed="2026-12-18 12:00:00" uid="{D1B00002-0001-0000-0000-000000000003}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_CURRENT_USER" key="Software\Policies\Microsoft\Windows\Installer" name="AlwaysInstallElevated" type="REG_DWORD" value="0"/>
  </Registry>
</RegistrySettings>
'@
        if ($PSCmdlet.ShouldProcess("$MachGppRegDir\Registry.xml", "Write Machine GPP Registry.xml")) {
            if (-not (Test-Path $MachGppRegDir)) { New-Item -Path $MachGppRegDir -ItemType Directory -Force | Out-Null }
            [System.IO.File]::WriteAllText("$MachGppRegDir\Registry.xml", $MachGppXml, [System.Text.Encoding]::UTF8)
        }
        if ($PSCmdlet.ShouldProcess("$UserGppRegDir\Registry.xml", "Write User GPP Registry.xml")) {
            if (-not (Test-Path $UserGppRegDir)) { New-Item -Path $UserGppRegDir -ItemType Directory -Force | Out-Null }
            [System.IO.File]::WriteAllText("$UserGppRegDir\Registry.xml", $UserGppXml, [System.Text.Encoding]::UTF8)
        }
        Write-Host "  [+] GPP Registry.xml files deployed." -ForegroundColor Green
    }

    # Optional local backup export
    if ($ExportBackupPath -and $PSCmdlet.ShouldProcess($ExportBackupPath, "Export template backups")) {
        if (-not (Test-Path $ExportBackupPath)) { New-Item -Path $ExportBackupPath -ItemType Directory -Force | Out-Null }
        [System.IO.File]::WriteAllText((Join-Path $ExportBackupPath "audit.csv"), $AuditCsvContent, [System.Text.Encoding]::UTF8)
        [System.IO.File]::WriteAllText((Join-Path $ExportBackupPath "GptTmpl.inf"), $GptTmplContent, [System.Text.Encoding]::Unicode)
        Write-Host "  [+] Backup templates saved to: $ExportBackupPath" -ForegroundColor Cyan
    }

    # F. Register CSEs & Increment GPO Version
    Set-GpoClientSideExtensions -GPOGuid $GpoGuid -FullExtensions $true -WithGPP:$IncludeGPP.IsPresent
    Update-GpoVersionNumber -GptIniPath $GptIniPath -GPODN $GPODN -DisplayName $GPOName

    # G. Link to Target OU if specified
    if ($TargetOU) {
        $ExistingLink = (Get-GPInheritance -Target $TargetOU -Domain $DomainName -ErrorAction SilentlyContinue).GpoLinks |
                        Where-Object { $_.DisplayName -eq $GPOName }
        if (-not $ExistingLink) {
            if ($PSCmdlet.ShouldProcess($TargetOU, "Link GPO '$GPOName'")) {
                New-GPLink -Name $GPOName -Target $TargetOU -Domain $DomainName -LinkEnabled Yes | Out-Null
                Write-Host "  [+] Linked GPO '$GPOName' to '$TargetOU'" -ForegroundColor Cyan
            }
        } else {
            Write-Host "  [*] GPO is already linked to '$TargetOU'" -ForegroundColor Yellow
        }
    }

    Write-Host "`n==================================================================" -ForegroundColor Green
    Write-Host " COMPLETE: Run 'gpupdate /force' on target servers to apply." -ForegroundColor Green
    Write-Host "==================================================================`n" -ForegroundColor Green
}

# ==============================================================================
# 4. DISABLE (ROLLBACK) WORKFLOW
# ==============================================================================
function Invoke-DisableRollback {
    Write-Host "`n==================================================================" -ForegroundColor Yellow
    Write-Host " CIS Level 1 Benchmark Rollback (DISABLE) | GPO: $GPOName" -ForegroundColor Yellow
    Write-Host "==================================================================`n" -ForegroundColor Yellow

    $GPO = Get-GPO -Name $GPOName -Domain $DomainName -ErrorAction SilentlyContinue
    if (-not $GPO) {
        Write-Warning "GPO '$GPOName' not found in '$DomainName'. Nothing to roll back."
        return
    }

    $DomainObj       = Get-ADDomain -Server $DomainName
    $GpoGuid         = $GPO.Id.ToString().ToUpper()
    $GPODN           = "CN={$GpoGuid},CN=Policies,CN=System,$($DomainObj.DistinguishedName)"
    $SysvolBasePath  = "\\$DomainName\SYSVOL\$DomainName\Policies\{$GpoGuid}"
    $SysvolAuditFile = "$SysvolBasePath\Machine\Microsoft\Windows NT\Audit\audit.csv"
    $SysvolSecFile   = "$SysvolBasePath\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    $MachGppRegDir   = "$SysvolBasePath\Machine\Preferences\Registry"
    $UserGppRegDir   = "$SysvolBasePath\User\Preferences\Registry"
    $GptIniPath      = "$SysvolBasePath\gpt.ini"

    # A. Remove Registry Policies & ASR Rules
    foreach ($Policy in $CISRegistryPolicies) {
        if ($PSCmdlet.ShouldProcess("$($Policy.RuleID)", "Remove-GPRegistryValue")) {
            Remove-GPRegistryValue -Name $GPOName -Domain $DomainName -Key $Policy.Key -ValueName $Policy.ValueName -ErrorAction SilentlyContinue | Out-Null
        }
    }
    foreach ($RuleId in $AsrRules) {
        if ($PSCmdlet.ShouldProcess("ASR $RuleId", "Remove-GPRegistryValue")) {
            Remove-GPRegistryValue -Name $GPOName -Domain $DomainName -Key $AsrKey -ValueName $RuleId -ErrorAction SilentlyContinue | Out-Null
        }
    }
    Write-Host "  [-] Removed Registry policies and ASR rules." -ForegroundColor Yellow

    # B. Remove GPP Registry.xml files if present
    foreach ($XmlDir in @($MachGppRegDir, $UserGppRegDir)) {
        $XmlFile = Join-Path $XmlDir "Registry.xml"
        if ((Test-Path $XmlFile) -and $PSCmdlet.ShouldProcess($XmlFile, "Delete Registry.xml")) {
            Remove-Item -Path $XmlFile -Force
        }
        if ((Test-Path $XmlDir) -and (Get-ChildItem -Path $XmlDir -ErrorAction SilentlyContinue).Count -eq 0) {
            Remove-Item -Path $XmlDir -Force -Recurse -ErrorAction SilentlyContinue
        }
    }

    # C. Remove audit.csv
    if ((Test-Path $SysvolAuditFile) -and $PSCmdlet.ShouldProcess($SysvolAuditFile, "Delete audit.csv")) {
        Remove-Item -Path $SysvolAuditFile -Force
        Write-Host "  [-] Removed audit.csv from SYSVOL." -ForegroundColor Yellow
    }

    # D. Reset GptTmpl.inf to OS defaults
    if (Test-Path $SysvolSecFile) {
        $RollbackInf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
NewAdministratorName = "Administrator"
NewGuestName = "Guest"
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11,*S-1-5-32-545,*S-1-5-32-551
SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545,*S-1-5-32-551
SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551
SeDenyNetworkLogonRight =
SeDenyBatchLogonRight =
SeDenyServiceLogonRight =
SeDenyInteractiveLogonRight =
SeDenyRemoteInteractiveLogonRight =
SeAuditPrivilege = *S-1-5-19,*S-1-5-20
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
SeRestorePrivilege = *S-1-5-32-544,*S-1-5-32-551
SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-551
"@
        if ($PSCmdlet.ShouldProcess($SysvolSecFile, "Reset GptTmpl.inf to OS defaults")) {
            [System.IO.File]::WriteAllText($SysvolSecFile, $RollbackInf, [System.Text.Encoding]::Unicode)
            Write-Host "  [-] Reset GptTmpl.inf to OS default account names and user rights." -ForegroundColor Yellow
        }
    }

    # E. Reset CSEs & Increment Version
    Set-GpoClientSideExtensions -GPOGuid $GpoGuid -FullExtensions $false
    Update-GpoVersionNumber -GptIniPath $GptIniPath -GPODN $GPODN -DisplayName $GPOName

    # F. Unlink GPO from TargetOU if specified
    if ($TargetOU -and $PSCmdlet.ShouldProcess($TargetOU, "Unlink GPO '$GPOName'")) {
        Remove-GPLink -Name $GPOName -Target $TargetOU -Domain $DomainName -ErrorAction SilentlyContinue | Out-Null
        Write-Host "  [-] Unlinked GPO from '$TargetOU'." -ForegroundColor Yellow
    }

    Write-Host "`n==================================================================" -ForegroundColor Yellow
    Write-Host " ROLLBACK COMPLETE: Run 'gpupdate /force' on target servers." -ForegroundColor Yellow
    Write-Host "==================================================================`n" -ForegroundColor Yellow
}

# ==============================================================================
# 5. DISPATCHER
# ==============================================================================
switch ($Action) {
    "Enable"  { Invoke-EnableRemediation }
    "Disable" { Invoke-DisableRollback }
}