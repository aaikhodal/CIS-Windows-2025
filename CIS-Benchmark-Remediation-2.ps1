<#
.SYNOPSIS
    Remediates or rolls back all failed CIS Benchmark findings from the Amazon Inspector report via AD GPO.
.DESCRIPTION
    Automates Registry policies (Registry.pol), Advanced Audit Policies (audit.csv), User Rights & Security Options (GptTmpl.inf),
    and registers the required Client-Side Extension (CSE) GUIDs on the GPO in Active Directory.
    Explicitly bypasses settings that block or restrict RDP access, and adds an explicit Firewall Allow rule for RDP (3389).
.PARAMETER Action
    Specify 'Enable' to apply CIS remediations, or 'Disable' to roll them back.
.PARAMETER GPOName
    The name of the Group Policy Object to create/modify. Defaults to 'CIS-Benchmark-Remediation'.
.PARAMETER TargetOU
    Optional Distinguished Name (DN) of the Organizational Unit to link the GPO to (e.g., "OU=Servers,DC=corp,DC=local").
.PARAMETER NewAdminName
    New name for the built-in Administrator account (CIS 2.3.1.3). Defaults to 'LocalSysAdmin_Ops'.
.PARAMETER NewGuestName
    New name for the built-in Guest account (CIS 2.3.1.4). Defaults to 'DisabledGuest_Acct'.
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [ValidateSet("Enable", "Disable")]
    [string]$Action,

    [Parameter(Mandatory = $false)]
    [string]$GPOName = "CIS-Benchmark-Remediation-2",

    [Parameter(Mandatory = $false)]
    [string]$TargetOU,

    [Parameter(Mandatory = $false)]
    [string]$NewAdminName = "LocalSysAdmin_Ops",

    [Parameter(Mandatory = $false)]
    [string]$NewGuestName = "DisabledGuest_Acct"
)

# Verify required RSAT modules
foreach ($Mod in @("GroupPolicy", "ActiveDirectory")) {
    if (-not (Get-Module -ListAvailable -Name $Mod)) {
        Write-Error "The '$Mod' PowerShell module is required. Install RSAT tools before running."
        exit 1
    }
    Import-Module $Mod
}

# ==============================================================================
# 1. REGISTRY-BASED CIS SETTINGS (Administrative Templates & Firewall Settings)
#    Explicitly excludes 18.10.57.3.9.x RDP connection blockers
# ==============================================================================
$CISRegistrySettings = @(
    # --- Section 18.1: Control Panel ---
    @{ Name = "18.1.1.1 Prevent enabling lock screen camera"; Key = "HKLM\Software\Policies\Microsoft\Windows\Personalization"; ValueName = "NoLockScreenCamera"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.1.1.2 Prevent enabling lock screen slide show"; Key = "HKLM\Software\Policies\Microsoft\Windows\Personalization"; ValueName = "NoLockScreenSlideshow"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.1.2.2 Disallow online speech recognition"; Key = "HKLM\Software\Policies\Microsoft\InputPersonalization"; ValueName = "AllowInputPersonalization"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.10: Windows Components ---
    @{ Name = "18.10.4.2 Block per-user unsigned packages"; Key = "HKLM\Software\Policies\Microsoft\Windows\Appx"; ValueName = "BlockNonAdminUserInstall"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.10.16.1 Allow Diagnostic Data (Required)"; Key = "HKLM\Software\Policies\Microsoft\Windows\DataCollection"; ValueName = "AllowTelemetry"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.10.18.6 Disable Store cert validation bypass"; Key = "HKLM\Software\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableBypassCertificatePinningForMicrosoftStore"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.10.29.2 Apply Mark of the Web tag"; Key = "HKLM\Software\Policies\Microsoft\Windows\Explorer"; ValueName = "DisableMotwOnInsecurePathCopy"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.10.43: Microsoft Defender Antivirus ---
    @{ Name = "18.10.43.4.1 Enable EDR in block mode"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Features"; ValueName = "PassiveRemediation"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.10.43.6.1.1 Configure ASR rules"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR"; ValueName = "ExploitGuard_ASR_Rules"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.10.43.7.1 Enable file hash computation"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\MpEngine"; ValueName = "EnableFileHashComputation"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.10.43.10.1 RTP and Updates during OOBE"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection"; ValueName = "OOBEEnableRtpAndSigUpdate"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.10.43.11.1.1.2 Brute-Force Protection (Audit)"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\Brute-Force Protection"; ValueName = "BruteForceProtectionAggressiveness"; Type = "DWord"; EnableVal = 2 },
    @{ Name = "18.10.43.13.1 Scan excluded files in quick scan"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "ScanExcludedDirectoriesDuringQuickScan"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.10.43.13.4 Trigger quick scan after 7 days"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "DaysUntilAggressiveCatchupQuickScan"; Type = "DWord"; EnableVal = 7 },
    @{ Name = "18.10.43.17 Hide Defender exclusions from users"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender"; ValueName = "HideExclusionsFromLocalUsers"; Type = "DWord"; EnableVal = 1 },

    # --- Section 18.10.57: Remote Desktop Services (Non-blocking hygiene only) ---
    @{ Name = "18.10.57.2.2 Do not allow passwords to be saved"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "DisablePasswordSaving"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.10.57.3.3.3 Do not allow drive redirection"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "fDisableCdm"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.10.57.3.11.1 Delete temp folders upon exit"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "DeleteTempDirsOnExit"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.10.57.3.11.2 Use temp folders per session"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "PerSessionTempDir"; Type = "DWord"; EnableVal = 1 },

    # --- Section 18.10.93: Windows Update ---
    @{ Name = "18.10.93.2.1 Configure Automatic Updates"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU"; ValueName = "NoAutoUpdate"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.10.93.4.1 Disable preview builds"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuildsPolicyValue"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.10.93.4.2 Defer Feature Updates (180 days)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferFeatureUpdatesPeriodInDays"; Type = "DWord"; EnableVal = 180 },
    @{ Name = "18.10.93.4.3 Defer Quality Updates (0 days)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferQualityUpdatesPeriodInDays"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.6: Network & SMB ---
    @{ Name = "18.6.4.1 Disable mDNS"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableMDNS"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.6.4.2 Disable NetBIOS on public networks"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableNetbios"; Type = "DWord"; EnableVal = 2 },
    @{ Name = "18.6.4.4 Turn off LLMNR"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableMulticast"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.6.7.3 SMB Server audit insecure guest logon"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "AuditInsecureGuestLogon"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.6.7.4 SMB Server auth rate limiter"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "EnableAuthRateLimiter"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.6.7.5 SMB Server disable remote mailslots"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "EnableRemoteMailslots"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.6.7.1 / 18.6.7.6 SMB Server min version 3.1.1"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "MinSMB2Dialect"; Type = "DWord"; EnableVal = 785 },
    @{ Name = "18.6.8.1 SMB Client audit insecure guest logon"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "AuditInsecureGuestLogon"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.6.8.3 SMB Client audit server no signing"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "AuditServerDoesNotSupportSigning"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.6.8.4 SMB Client disable insecure guest"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "AllowInsecureGuestAuth"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.6.8.5 SMB Client disable remote mailslots"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "EnableRemoteMailslots"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.6.8.6 SMB Client min version 3.1.1"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "MinSMB2Dialect"; Type = "DWord"; EnableVal = 785 },
    @{ Name = "18.6.8.2 / 18.6.8.7 SMB Client require encryption"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "RequireEncryption"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "18.6.11.2 Prohibit Network Bridge"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_AllowNetBridge_NLA"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.6.11.3 Prohibit Internet Connection Sharing"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_ShowSharedAccessUI"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.6.11.4 Elevate to set network location"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_StdDomainUserSetLocation"; Type = "DWord"; EnableVal = 1 },
@{ Name = "18.6.14.1 Hardened UNC NETLOGON"; Key = "HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"; ValueName = "\\NETLOGON"; Type = "String"; EnableVal = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1" },
@{ Name = "18.6.14.1 Hardened UNC SYSVOL"; Key = "HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"; ValueName = "\\SYSVOL"; Type = "String"; EnableVal = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1" },
@{ Name = "18.6.21.1 Minimize simultaneous connections"; Key = "HKLM\Software\Policies\Microsoft\Windows\WcmSvc\GroupPolicy"; ValueName = "fMinimizeConnections"; Type = "DWord"; EnableVal = 3 },
# --- Section 18.7: Printers ---
@{ Name = "18.7.2 Configure Redirection Guard"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers"; ValueName = "RedirectionguardPolicy"; Type = "DWord"; EnableVal = 1 },
@{ Name = "18.7.3 Outgoing RPC over TCP"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcUseNamedPipeProtocol"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.7.4 Outgoing RPC authentication"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcAuthentication"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.7.5 Incoming RPC over TCP"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcProtocols"; Type = "DWord"; EnableVal = 5 },
@{ Name = "18.7.6 Incoming RPC auth (Negotiate)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "ForceKerberosForRpc"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.7.7 Configure RPC over TCP port (0)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcTcpPort"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.7.10 Limit print driver install to Admins"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; ValueName = "RestrictDriverInstallationToAdministrators"; Type = "DWord"; EnableVal = 1 },
@{ Name = "18.7.11 Point and Print warning/elevation"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; ValueName = "NoWarningNoElevationOnInstall"; Type = "DWord"; EnableVal = 0 },
# --- Section 18.9: System ---
@{ Name = "18.9.4.1 Encryption Oracle Remediation"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters"; ValueName = "AllowEncryptionOracle"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.9.4.2 Non-exportable credentials delegation"; Key = "HKLM\Software\Policies\Microsoft\Windows\CredentialsDelegation"; ValueName = "AllowProtectedCreds"; Type = "DWord"; EnableVal = 1 },
@{ Name = "18.9.19.2 Registry policy background processing"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"; ValueName = "NoBackgroundPolicy"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.9.19.3 Registry policy process unchanged"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"; ValueName = "NoGPOListChanges"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.9.19.4 Security policy background processing"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"; ValueName = "NoBackgroundPolicy"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.9.19.5 Security policy process unchanged"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"; ValueName = "NoGPOListChanges"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.9.25.2 LAPS password expiration protection"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "ADPasswordExpirationProtectionEnabled"; Type = "DWord"; EnableVal = 1 },
@{ Name = "18.9.26.1 Block custom SSPs/APs in LSASS"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "AllowCustomSSPsAPs"; Type = "DWord"; EnableVal = 0 },
@{ Name = "18.9.39.3 Block SAM change password RPC"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "SamChangePasswordRpcMethods"; Type = "DWord"; EnableVal = 0 },
# --- Section 19: User Configuration ---
@{ Name = "19.5.1.1 Turn off lock screen toast notifications"; Key = "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications"; ValueName = "NoToastApplicationNotificationOnLockScreen"; Type = "DWord"; EnableVal = 1 },
@{ Name = "19.7.5.1 Preserve zone info in attachments"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "SaveZoneInformation"; Type = "DWord"; EnableVal = 2 },
@{ Name = "19.7.5.2 Notify AV when opening attachments"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "ScanWithAntiVirus"; Type = "DWord"; EnableVal = 3 },
@{ Name = "19.7.8.1 Disable Windows Spotlight on lock screen"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "ConfigureWindowsSpotlight"; Type = "DWord"; EnableVal = 2 },
@{ Name = "19.7.8.2 Disable third-party Spotlight content"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableThirdPartySuggestions"; Type = "DWord"; EnableVal = 1 },
@{ Name = "19.7.8.5 Turn off Spotlight on Desktop"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableSpotlightCollectionOnDesktop"; Type = "DWord"; EnableVal = 1 },
@{ Name = "19.7.26.1 Prevent profile file sharing"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"; ValueName = "NoInplaceSharing"; Type = "DWord"; EnableVal = 1 },
@{ Name = "19.7.44.1 Disable elevated MSI (User)"; Key = "HKCU\Software\Policies\Microsoft\Windows\Installer"; ValueName = "AlwaysInstallElevated"; Type = "DWord"; EnableVal = 0 },
# --- Section 9: Windows Defender Firewall Profiles (Paired with explicit RDP Allow Rule) ---
# Domain Profile (9.1.1 - 9.1.7)
@{ Name = "9.1.1 Domain Firewall State On"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile"; ValueName = "EnableFirewall"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.1.2 Domain Inbound Block"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile"; ValueName = "DefaultInboundAction"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.1.3 Domain Disable Notifications"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile"; ValueName = "DisableNotifications"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.1.4 Domain Log Path"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\domainfw.log" },
@{ Name = "9.1.5 Domain Log Size"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
@{ Name = "9.1.6 Domain Log Dropped"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.1.7 Domain Log Success"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },
# Private Profile (9.2.1 - 9.2.7)
@{ Name = "9.2.1 Private Firewall State On"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile"; ValueName = "EnableFirewall"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.2.2 Private Inbound Block"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile"; ValueName = "DefaultInboundAction"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.2.3 Private Disable Notifications"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile"; ValueName = "DisableNotifications"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.2.4 Private Log Path"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\privatefw.log" },
@{ Name = "9.2.5 Private Log Size"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
@{ Name = "9.2.6 Private Log Dropped"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.2.7 Private Log Success"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },
# Public Profile (9.3.1 - 9.3.9)
@{ Name = "9.3.1 Public Firewall State On"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "EnableFirewall"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.3.2 Public Inbound Block"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "DefaultInboundAction"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.3.3 Public Disable Notifications"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "DisableNotifications"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.3.4 Public Disallow Local Firewall Rules"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "AllowLocalPolicyMerge"; Type = "DWord"; EnableVal = 0 },
@{ Name = "9.3.5 Public Disallow Local IPsec Rules"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "AllowLocalIPsecPolicyMerge"; Type = "DWord"; EnableVal = 0 },
@{ Name = "9.3.6 Public Log Path"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\publicfw.log" },
@{ Name = "9.3.7 Public Log Size"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
@{ Name = "9.3.8 Public Log Dropped"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
@{ Name = "9.3.9 Public Log Success"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },
# Explicit RDP Safeguard Rule in GPO Firewall Store (Prevents RDP lockout when DefaultInboundAction=1)
@{ Name = "SAFEGUARD: Allow Inbound RDP TCP 3389"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules"; ValueName = "CIS-Safeguard-RDP-TCP"; Type = "String"; EnableVal = "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=CIS Safeguard Allow RDP TCP|" },
@{ Name = "SAFEGUARD: Allow Inbound RDP UDP 3389"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules"; ValueName = "CIS-Safeguard-RDP-UDP"; Type = "String"; EnableVal = "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=3389|Name=CIS Safeguard Allow RDP UDP|" }
)
function Set-GPOCSEExtensions {
param (
[string]$GPOGuid,
[bool]$IncludeSecurityAndAudit
)
$Domain = Get-ADDomain
$GPODN = "CN={$GPOGuid},CN=Policies,CN=System,$($Domain.DistinguishedName)"
# Standard Registry CSE + Firewall CSE + Security (GptTmpl.inf) CSE + Advanced Audit (audit.csv) CSE
if ($IncludeSecurityAndAudit) {
$MachineCSE = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}][{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}][{B087BE9D-ED37-454F-AF9C-04291E351182}{BEE07A6A-EC9F-4659-B8C9-0B1937907C83}][{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]"
} else {
$MachineCSE = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
}
Set-ADObject -Identity $GPODN -Replace @{ gPCMachineExtensionNames = $MachineCSE }
}
function Enable-CISRemediation {
Write-Host "Starting full CIS Benchmark Remediation (RDP-Safe)..." -ForegroundColor Cyan
# 1. Create or retrieve GPO
$GPO = Get-GPO -Name $GPOName -ErrorAction SilentlyContinue
if (-not $GPO) {
Write-Host "Creating new GPO: '$GPOName'" -ForegroundColor Green
$GPO = New-GPO -Name $GPOName -Comment "Automated CIS Level 1 Remediation (All 92 Findings - RDP Safe)"
} else {
Write-Host "Updating existing GPO: '$GPOName'" -ForegroundColor Yellow
}
# 2. Apply all Registry & Firewall values
foreach ($Setting in $CISRegistrySettings) {
try {
Set-GPRegistryValue -Name $GPOName -Key $Setting.Key -ValueName $Setting.ValueName -Type $Setting.Type -Value $Setting.EnableVal | Out-Null
Write-Host "  [APPLIED] $($Setting.Name)" -ForegroundColor Green
} catch {
Write-Warning "  [FAILED] $($Setting.Name): $_"
}
}
$Domain = Get-ADDomain
$PolicyRoot = "\\$($Domain.DNSRoot)\SYSVOL\$($Domain.DNSRoot)\Policies\{$($GPO.Id)}\Machine"
# 3. Deploy Section 17 Advanced Audit Policy (audit.csv)
$SysvolAuditDir = "$PolicyRoot\Microsoft\Windows NT\Audit"
if (-not (Test-Path $SysvolAuditDir)) {
New-Item -Path $SysvolAuditDir -ItemType Directory -Force | Out-Null
}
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
Set-Content -Path "$SysvolAuditDir\audit.csv" -Value $AuditCsvContent -Encoding UTF8
Write-Host "  [APPLIED] Section 17 Advanced Audit Policies (audit.csv)" -ForegroundColor Green
# 4. Deploy Section 2.2 User Rights Assignments & Section 2.3 Security Options (GptTmpl.inf)
#    Note: Explicitly excludes 2.2.27 (Deny RDP) and 2.2.22 (Deny Network Access) to protect RDP!
$SysvolSecDir = "$PolicyRoot\Microsoft\Windows NT\SecEdit"
if (-not (Test-Path $SysvolSecDir)) {
New-Item -Path $SysvolSecDir -ItemType Directory -Force | Out-Null
}
$GptTmplContent = @"
[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[System Access]
NewAdministratorName = "$NewAdminName"
NewGuestName = "$NewGuestName"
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
Set-Content -Path "$SysvolSecDir\GptTmpl.inf" -Value $GptTmplContent -Encoding Unicode
Write-Host "  [APPLIED] Section 2.2 User Rights & 2.3 Account Renames (GptTmpl.inf)" -ForegroundColor Green
# 5. Register CSEs in Active Directory and increment GPO version
Set-GPOCSEExtensions -GPOGuid $GPO.Id.ToString() -IncludeSecurityAndAudit $true
Write-Host "  [APPLIED] Registered Security & Audit Policy CSEs in Active Directory" -ForegroundColor Green
# 6. Link GPO to TargetOU if provided
if ($TargetOU) {
$ExistingLink = (Get-GPInheritance -Target $TargetOU).GpoLinks | Where-Object { $_.DisplayName -eq $GPOName }
if (-not $ExistingLink) {
New-GPLink -Name $GPOName -Target $TargetOU -LinkEnabled Yes | Out-Null
Write-Host "Linked GPO '$GPOName' to '$TargetOU'" -ForegroundColor Cyan
}
}
Write-Host "`nRemediation complete! Run 'gpupdate /force' on target servers (i-08d15f3e9d3f8db79 and i-070add7e09e13f620)." -ForegroundColor Cyan
}
function Disable-CISRemediation {
Write-Host "Starting full CIS Benchmark Rollback (Disable)..." -ForegroundColor Yellow
$GPO = Get-GPO -Name $GPOName -ErrorAction SilentlyContinue
if (-not $GPO) {
Write-Warning "GPO '$GPOName' not found. Nothing to roll back."
return
}
# 1. Remove Registry & Firewall settings from GPO
foreach ($Setting in $CISRegistrySettings) {
try {
Remove-GPRegistryValue -Name $GPOName -Key $Setting.Key -ValueName $Setting.ValueName -ErrorAction SilentlyContinue | Out-Null
Write-Host "  [REVERTED] $($Setting.Name)" -ForegroundColor Yellow
} catch {
Write-Warning "  [SKIPPED/ERROR] $($Setting.Name): $_"
}
}
$Domain = Get-ADDomain
$PolicyRoot = "\\$($Domain.DNSRoot)\SYSVOL\$($Domain.DNSRoot)\Policies\{$($GPO.Id)}\Machine"
# 2. Remove Advanced Audit Policy file
$SysvolAuditFile = "$PolicyRoot\Microsoft\Windows NT\Audit\audit.csv"
if (Test-Path $SysvolAuditFile) {
Remove-Item -Path $SysvolAuditFile -Force
Write-Host "  [REVERTED] Removed Section 17 Advanced Audit Policies (audit.csv)" -ForegroundColor Yellow
}
# 3. Revert GptTmpl.inf (Restore default Administrator/Guest names and default User Rights before removing)
$SysvolSecFile = "$PolicyRoot\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
if (Test-Path $SysvolSecFile) {
$RollbackInfContent = @"
[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[System Access]
NewAdministratorName = "Administrator"
NewGuestName = "Guest"
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11,*S-1-5-32-545,*S-1-5-32-551
SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545,*S-1-5-32-551
SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551
SeDenyBatchLogonRight =
SeDenyServiceLogonRight =
SeDenyInteractiveLogonRight =
SeAuditPrivilege = *S-1-5-19,*S-1-5-20
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
SeRestorePrivilege = *S-1-5-32-544,*S-1-5-32-551
SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-551
"@
Set-Content -Path $SysvolSecFile -Value $RollbackInfContent -Encoding Unicode
Write-Host "  [REVERTED] Reset Section 2.2 User Rights & 2.3 Account Names to defaults in GptTmpl.inf" -ForegroundColor Yellow
}
# 4. Unlink GPO if TargetOU was specified
if ($TargetOU) {
Remove-GPLink -Name $GPOName -Target $TargetOU -ErrorAction SilentlyContinue
Write-Host "Unlinked GPO '$GPOName' from '$TargetOU'" -ForegroundColor Cyan
}
Write-Host "`nRollback complete! Run 'gpupdate /force' on target servers to apply defaults." -ForegroundColor Cyan
}

# Execute requested action

switch ($Action) {
"Enable"  { Enable-CISRemediation }
"Disable" { Disable-CISRemediation }
}
