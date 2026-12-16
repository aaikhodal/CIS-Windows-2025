<#
.SYNOPSIS
    Remediates or rolls back failed CIS Benchmark settings from the Amazon Inspector report via AD GPO.
.DESCRIPTION
    Creates/updates a GPO with Registry-based CIS Level 1 settings for Windows Server 2022 and 2025.
    Explicitly bypasses settings that restrict or block RDP access.
.PARAMETER Action
    Specify 'Enable' to apply CIS remediations, or 'Disable' to roll them back (remove from GPO).
.PARAMETER GPOName
    The name of the Group Policy Object to create/modify. Defaults to 'CIS-Benchmark-Remediation'.
.PARAMETER TargetOU
    Optional Distinguished Name (DN) of the Organizational Unit to link the GPO to (e.g., "OU=Servers,DC=domain,DC=com").
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [ValidateSet("Enable", "Disable")]
    [string]$Action,

    [Parameter(Mandatory = $false)]
    [string]$GPOName = "CIS-Benchmark-Remediation-1",

    [Parameter(Mandatory = $false)]
    [string]$TargetOU
)

# Ensure GroupPolicy module is available
if (-not (Get-Module -ListAvailable -Name GroupPolicy)) {
    Write-Error "The GroupPolicy PowerShell module is required. Please install RSAT-GP-Tools."
    exit 1
}
Import-Module GroupPolicy

# Define Registry-based CIS Benchmark Remediations (Failed items from report, excluding RDP blockers)
$CISRegistrySettings = @(
    # 18.1.1.1 - Prevent enabling lock screen camera
    @{ Name = "18.1.1.1 Lock Screen Camera"; Key = "HKLM\Software\Policies\Microsoft\Windows\Personalization"; ValueName = "NoLockScreenCamera"; Type = "DWord"; EnableVal = 1 },
    # 18.1.1.2 - Prevent enabling lock screen slide show
    @{ Name = "18.1.1.2 Lock Screen Slideshow"; Key = "HKLM\Software\Policies\Microsoft\Windows\Personalization"; ValueName = "NoLockScreenSlideshow"; Type = "DWord"; EnableVal = 1 },
    # 18.1.2.2 - Allow users to enable online speech recognition services (Disabled)
    @{ Name = "18.1.2.2 Online Speech Recognition"; Key = "HKLM\Software\Policies\Microsoft\InputPersonalization"; ValueName = "AllowInputPersonalization"; Type = "DWord"; EnableVal = 0 },
    # 18.10.4.2 - Not allow per-user unsigned packages to install by default
    @{ Name = "18.10.4.2 Block Unsigned App Packages"; Key = "HKLM\Software\Policies\Microsoft\Windows\Appx"; ValueName = "BlockNonAdminUserInstall"; Type = "DWord"; EnableVal = 1 },
    # 18.10.16.1 - Allow Diagnostic Data (1 = Required diagnostic data)
    @{ Name = "18.10.16.1 Allow Diagnostic Data"; Key = "HKLM\Software\Policies\Microsoft\Windows\DataCollection"; ValueName = "AllowTelemetry"; Type = "DWord"; EnableVal = 1 },
    # 18.10.18.6 - Enable App Installer Microsoft Store Source Certificate Validation Bypass (Disabled)
    @{ Name = "18.10.18.6 App Installer Cert Bypass"; Key = "HKLM\Software\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableBypassCertificatePinningForMicrosoftStore"; Type = "DWord"; EnableVal = 0 },
    # 18.10.29.2 - Do not apply the Mark of the Web tag to files copied from insecure sources (Disabled)
    @{ Name = "18.10.29.2 Mark of the Web"; Key = "HKLM\Software\Policies\Microsoft\Windows\Explorer"; ValueName = "DisableMotwOnInsecurePathCopy"; Type = "DWord"; EnableVal = 0 },
    # 18.10.43.4.1 - Enable EDR in block mode
    @{ Name = "18.10.43.4.1 Defender EDR Block Mode"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Features"; ValueName = "PassiveRemediation"; Type = "DWord"; EnableVal = 1 },
    # 18.10.43.6.1.1 - Configure Attack Surface Reduction rules (Enabled)
    @{ Name = "18.10.43.6.1.1 Defender ASR Rules"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR"; ValueName = "ExploitGuard_ASR_Rules"; Type = "DWord"; EnableVal = 1 },
    # 18.10.43.7.1 - Enable file hash computation feature
    @{ Name = "18.10.43.7.1 Defender File Hash Computation"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\MpEngine"; ValueName = "EnableFileHashComputation"; Type = "DWord"; EnableVal = 1 },
    # 18.10.43.10.1 - Configure real-time protection and Security Intelligence Updates during OOBE
    @{ Name = "18.10.43.10.1 Defender OOBE Updates"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection"; ValueName = "OOBEEnableRtpAndSigUpdate"; Type = "DWord"; EnableVal = 1 },
    # 18.10.43.11.1.1.2 - Configure Remote Encryption Protection / Brute-Force Protection Mode (2 = Audit)
    @{ Name = "18.10.43.11.1.1.2 Brute-Force Protection"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\Brute-Force Protection"; ValueName = "BruteForceProtectionAggressiveness"; Type = "DWord"; EnableVal = 2 },
    # 18.10.43.13.1 - Scan excluded files and directories during quick scans
    @{ Name = "18.10.43.13.1 Scan Excluded Quick Scan"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "ScanExcludedDirectoriesDuringQuickScan"; Type = "DWord"; EnableVal = 1 },
    # 18.10.43.13.4 - Trigger a quick scan after X days without any scans (7 days)
    @{ Name = "18.10.43.13.4 Catchup Quick Scan"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "DaysUntilAggressiveCatchupQuickScan"; Type = "DWord"; EnableVal = 7 },
    # 18.10.43.17 - Control whether exclusions are visible to local users
    @{ Name = "18.10.43.17 Hide Defender Exclusions"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender"; ValueName = "HideExclusionsFromLocalUsers"; Type = "DWord"; EnableVal = 1 },
    # 18.10.57.2.2 - Do not allow passwords to be saved (RDP Client side only - does not block incoming RDP)
    @{ Name = "18.10.57.2.2 Disallow Saved RDP Passwords"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "DisablePasswordSaving"; Type = "DWord"; EnableVal = 1 },
    # 18.10.57.3.3.3 - Do not allow drive redirection (Session Host - keeps RDP session active, disables drive mapping)
    @{ Name = "18.10.57.3.3.3 Disallow RDP Drive Redirection"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "fDisableCdm"; Type = "DWord"; EnableVal = 1 },
    # 18.10.57.3.11.1 - Do not delete temp folders upon exit (Disabled)
    @{ Name = "18.10.57.3.11.1 Delete RDP Temp Folders"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "DeleteTempDirsOnExit"; Type = "DWord"; EnableVal = 1 },
    # 18.10.57.3.11.2 - Do not use temporary folders per session (Disabled)
    @{ Name = "18.10.57.3.11.2 Use Temp Folders Per Session"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "PerSessionTempDir"; Type = "DWord"; EnableVal = 1 },
    # 18.10.93.2.1 - Configure Automatic Updates (Enabled)
    @{ Name = "18.10.93.2.1 Configure Automatic Updates"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU"; ValueName = "NoAutoUpdate"; Type = "DWord"; EnableVal = 0 },
    # 18.10.93.4.1 - Manage preview builds (Disabled)
    @{ Name = "18.10.93.4.1 Manage Preview Builds"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuildsPolicyValue"; Type = "DWord"; EnableVal = 0 },
    # 18.10.93.4.2 - Select when Preview Builds and Feature Updates are received (180 days)
    @{ Name = "18.10.93.4.2 Defer Feature Updates"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferFeatureUpdatesPeriodInDays"; Type = "DWord"; EnableVal = 180 },
    # 18.10.93.4.3 - Select when Quality Updates are received (0 days)
    @{ Name = "18.10.93.4.3 Defer Quality Updates"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferQualityUpdatesPeriodInDays"; Type = "DWord"; EnableVal = 0 },
    # 18.6.4.1 - Configure multicast DNS (mDNS) protocol (Disabled)
    @{ Name = "18.6.4.1 Disable mDNS"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableMDNS"; Type = "DWord"; EnableVal = 0 },
    # 18.6.4.2 - Configure NetBIOS settings (2 = Disable NetBIOS on public networks)
    @{ Name = "18.6.4.2 Disable NetBIOS Public"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableNetbios"; Type = "DWord"; EnableVal = 2 },
    # 18.6.4.4 - Turn off multicast name resolution (LLMNR)
    @{ Name = "18.6.4.4 Disable LLMNR"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableMulticast"; Type = "DWord"; EnableVal = 0 },
    # 18.6.7.1 / 18.6.7.6 - Mandate minimum version of SMB (Server) = 3.1.1 (0x0311 = 785)
    @{ Name = "18.6.7.6 SMB Server Min Version 3.1.1"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "MinSMB2Dialect"; Type = "DWord"; EnableVal = 785 },
    # 18.6.7.3 - Audit insecure guest logon (SMB Server)
    @{ Name = "18.6.7.3 SMB Server Audit Insecure Guest"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "AuditInsecureGuestLogon"; Type = "DWord"; EnableVal = 1 },
    # 18.6.7.4 - Enable authentication rate limiter (SMB Server)
    @{ Name = "18.6.7.4 SMB Server Auth Rate Limiter"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "EnableAuthRateLimiter"; Type = "DWord"; EnableVal = 1 },
    # 18.6.7.5 - Enable remote mailslots (SMB Server - Disabled)
    @{ Name = "18.6.7.5 SMB Server Disable Remote Mailslots"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "EnableRemoteMailslots"; Type = "DWord"; EnableVal = 0 },
    # 18.6.8.1 - Audit insecure guest logon (SMB Client)
    @{ Name = "18.6.8.1 SMB Client Audit Insecure Guest"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "AuditInsecureGuestLogon"; Type = "DWord"; EnableVal = 1 },
    # 18.6.8.3 - Audit server does not support signing (SMB Client)
    @{ Name = "18.6.8.3 SMB Client Audit No Signing"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "AuditServerDoesNotSupportSigning"; Type = "DWord"; EnableVal = 1 },
    # 18.6.8.4 - Enable insecure guest logons (SMB Client - Disabled)
    @{ Name = "18.6.8.4 SMB Client Disable Insecure Guest"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "AllowInsecureGuestAuth"; Type = "DWord"; EnableVal = 0 },
    # 18.6.8.5 - Enable remote mailslots (SMB Client - Disabled)
    @{ Name = "18.6.8.5 SMB Client Disable Remote Mailslots"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "EnableRemoteMailslots"; Type = "DWord"; EnableVal = 0 },
    # 18.6.8.6 - Mandate minimum version of SMB (Client) = 3.1.1 (0x0311 = 785)
    @{ Name = "18.6.8.6 SMB Client Min Version 3.1.1"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "MinSMB2Dialect"; Type = "DWord"; EnableVal = 785 },
    # 18.6.8.2 / 18.6.8.7 - Require Encryption (SMB Client)
    @{ Name = "18.6.8.7 SMB Client Require Encryption"; Key = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"; ValueName = "RequireEncryption"; Type = "DWord"; EnableVal = 1 },
    # 18.6.11.2 - Prohibit installation and configuration of Network Bridge
    @{ Name = "18.6.11.2 Prohibit Network Bridge"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_AllowNetBridge_NLA"; Type = "DWord"; EnableVal = 0 },
    # 18.6.11.3 - Prohibit use of Internet Connection Sharing
    @{ Name = "18.6.11.3 Prohibit ICS"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_ShowSharedAccessUI"; Type = "DWord"; EnableVal = 0 },
    # 18.6.11.4 - Require domain users to elevate when setting a network's location
    @{ Name = "18.6.11.4 Elevate Network Location"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_StdDomainUserSetLocation"; Type = "DWord"; EnableVal = 1 },
    # 18.6.14.1 - Hardened UNC Paths (NETLOGON & SYSVOL)
    @{ Name = "18.6.14.1 Hardened UNC NETLOGON"; Key = "HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"; ValueName = "\\NETLOGON"; Type = "String"; EnableVal = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1" },
    @{ Name = "18.6.14.1 Hardened UNC SYSVOL"; Key = "HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"; ValueName = "\\SYSVOL"; Type = "String"; EnableVal = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1" },
    # 18.6.21.1 - Minimize simultaneous connections (3 = Prevent Wi-Fi when on Ethernet)
    @{ Name = "18.6.21.1 Minimize Simultaneous Connections"; Key = "HKLM\Software\Policies\Microsoft\Windows\WcmSvc\GroupPolicy"; ValueName = "fMinimizeConnections"; Type = "DWord"; EnableVal = 3 },
    # 18.7.2 - Configure Redirection Guard (Print Spooler)
    @{ Name = "18.7.2 Print Spooler Redirection Guard"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers"; ValueName = "RedirectionguardPolicy"; Type = "DWord"; EnableVal = 1 },
    # 18.7.3 & 18.7.4 - Configure RPC connection settings (Outgoing RPC over TCP & Authenticated)
    @{ Name = "18.7.3 Outgoing Print RPC Protocol"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcUseNamedPipeProtocol"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.7.4 Outgoing Print RPC Auth"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcAuthentication"; Type = "DWord"; EnableVal = 0 },
    # 18.7.5 & 18.7.6 - Configure RPC listener settings (Incoming RPC over TCP & Negotiate)
    @{ Name = "18.7.5 Incoming Print RPC Protocol"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcProtocols"; Type = "DWord"; EnableVal = 5 },
    @{ Name = "18.7.6 Incoming Print RPC Auth"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "ForceKerberosForRpc"; Type = "DWord"; EnableVal = 0 },
    # 18.7.7 - Configure RPC over TCP port (0 = Dynamic)
    @{ Name = "18.7.7 Print RPC TCP Port"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcTcpPort"; Type = "DWord"; EnableVal = 0 },
    # 18.7.10 - Limits print driver installation to Administrators
    @{ Name = "18.7.10 Limit Print Driver Install"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; ValueName = "RestrictDriverInstallationToAdministrators"; Type = "DWord"; EnableVal = 1 },
    # 18.7.11 - Point and Print Restrictions: New connection (Show warning and elevation prompt)
    @{ Name = "18.7.11 Point and Print New Connection"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; ValueName = "NoWarningNoElevationOnInstall"; Type = "DWord"; EnableVal = 0 },
    # 18.9.4.1 - Encryption Oracle Remediation (0 = Force Updated Clients)
    @{ Name = "18.9.4.1 Encryption Oracle Remediation"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters"; ValueName = "AllowEncryptionOracle"; Type = "DWord"; EnableVal = 0 },
    # 18.9.4.2 - Remote host allows delegation of non-exportable credentials
    @{ Name = "18.9.4.2 Non-Exportable Credentials"; Key = "HKLM\Software\Policies\Microsoft\Windows\CredentialsDelegation"; ValueName = "AllowProtectedCreds"; Type = "DWord"; EnableVal = 1 },
    # 18.9.19.2 & 18.9.19.3 - Configure registry policy processing
    @{ Name = "18.9.19.2 Registry Policy Background"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"; ValueName = "NoBackgroundPolicy"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.9.19.3 Registry Policy Unchanged"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"; ValueName = "NoGPOListChanges"; Type = "DWord"; EnableVal = 0 },
    # 18.9.19.4 & 18.9.19.5 - Configure security policy processing
    @{ Name = "18.9.19.4 Security Policy Background"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"; ValueName = "NoBackgroundPolicy"; Type = "DWord"; EnableVal = 0 },
    @{ Name = "18.9.19.5 Security Policy Unchanged"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"; ValueName = "NoGPOListChanges"; Type = "DWord"; EnableVal = 0 },
    # 18.9.25.2 - LAPS: Do not allow password expiration time longer than required by policy
    @{ Name = "18.9.25.2 LAPS Password Expiration"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "ADPasswordExpirationProtectionEnabled"; Type = "DWord"; EnableVal = 1 },
    # 18.9.26.1 - Allow Custom SSPs and APs to be loaded into LSASS (Disabled)
    @{ Name = "18.9.26.1 Block Custom SSPs in LSASS"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "AllowCustomSSPsAPs"; Type = "DWord"; EnableVal = 0 },
    # 18.9.39.3 - Configure SAM change password RPC methods policy (Disabled/Block)
    @{ Name = "18.9.39.3 Block SAM Change Password RPC"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "SamChangePasswordRpcMethods"; Type = "DWord"; EnableVal = 0 },
    # 19.5.1.1 - Turn off toast notifications on the lock screen (User Configuration)
    @{ Name = "19.5.1.1 Disable Lock Screen Toast"; Key = "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications"; ValueName = "NoToastApplicationNotificationOnLockScreen"; Type = "DWord"; EnableVal = 1 },
    # 19.7.5.1 - Do not preserve zone information in file attachments (Disabled = Preserve)
    @{ Name = "19.7.5.1 Preserve Zone Info"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "SaveZoneInformation"; Type = "DWord"; EnableVal = 2 },
    # 19.7.5.2 - Notify antivirus programs when opening attachments
    @{ Name = "19.7.5.2 Notify AV on Attachments"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "ScanWithAntiVirus"; Type = "DWord"; EnableVal = 3 },
    # 19.7.8.1, 19.7.8.2, 19.7.8.5 - Windows Spotlight & Desktop Collection
    @{ Name = "19.7.8.1 Disable Windows Spotlight"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "ConfigureWindowsSpotlight"; Type = "DWord"; EnableVal = 2 },
    @{ Name = "19.7.8.2 No Third-Party Spotlight"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableThirdPartySuggestions"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "19.7.8.5 Turn off Spotlight Desktop"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableSpotlightCollectionOnDesktop"; Type = "DWord"; EnableVal = 1 },
    # 19.7.26.1 - Prevent users from sharing files within their profile
    @{ Name = "19.7.26.1 Prevent Profile File Sharing"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"; ValueName = "NoInplaceSharing"; Type = "DWord"; EnableVal = 1 },
    # 19.7.44.1 - Always install with elevated privileges (User Configuration - Disabled)
    @{ Name = "19.7.44.1 Disable Elevated MSI User"; Key = "HKCU\Software\Policies\Microsoft\Windows\Installer"; ValueName = "AlwaysInstallElevated"; Type = "DWord"; EnableVal = 0 },
    # 9.1.4, 9.2.4, 9.3.6 - Windows Firewall Logging File Paths (Safe to apply without blocking RDP)
    @{ Name = "9.1.4 Domain Firewall Log Path"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\domainfw.log" },
    @{ Name = "9.2.4 Private Firewall Log Path"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\privatefw.log" },
    @{ Name = "9.3.6 Public Firewall Log Path"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\publicfw.log" },
    # 9.1.5-9.1.7, 9.2.5-9.2.7, 9.3.7-9.3.9 - Firewall Log Size & Dropped/Successful Packet Logging
    @{ Name = "9.1.5 Domain Firewall Log Size"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
    @{ Name = "9.1.6 Domain Firewall Log Dropped"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "9.1.7 Domain Firewall Log Success"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "9.2.5 Private Firewall Log Size"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
    @{ Name = "9.2.6 Private Firewall Log Dropped"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "9.2.7 Private Firewall Log Success"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "9.3.7 Public Firewall Log Size"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
    @{ Name = "9.3.8 Public Firewall Log Dropped"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
    @{ Name = "9.3.9 Public Firewall Log Success"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 }
)
function Enable-CISRemediation {
Write-Host "Starting CIS Benchmark Remediation..." -ForegroundColor Cyan
# 1. Create or retrieve the GPO
$GPO = Get-GPO -Name $GPOName -ErrorAction SilentlyContinue
if (-not $GPO) {
Write-Host "Creating new GPO: '$GPOName'" -ForegroundColor Green
$GPO = New-GPO -Name $GPOName -Comment "Automated CIS Level 1 Benchmark Remediation (RDP-Safe)"
} else {
Write-Host "Using existing GPO: '$GPOName'" -ForegroundColor Yellow
}
# 2. Apply all Registry-based settings
foreach ($Setting in $CISRegistrySettings) {
try {
Set-GPRegistryValue -Name $GPOName -Key $Setting.Key -ValueName $Setting.ValueName -Type $Setting.Type -Value $Setting.EnableVal | Out-Null
Write-Host "  [APPLIED] $($Setting.Name)" -ForegroundColor Green
} catch {
Write-Warning "  [FAILED] $($Setting.Name): $_"
}
}
# 3. Deploy Advanced Audit Policy CSV (Section 17 Findings) into GPO SYSVOL
$Domain = Get-ADDomain
$SysvolAuditDir = "\\$($Domain.DNSRoot)\SYSVOL\$($Domain.DNSRoot)\Policies\{$($GPO.Id)}\Machine\Microsoft\Windows NT\Audit"
if (-not (Test-Path $SysvolAuditDir)) {
New-Item -Path $SysvolAuditDir -ItemType Directory -Force | Out-Null
}
# Standard Windows Audit.csv format for Section 17 failed findings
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
Write-Host "  [APPLIED] Section 17 Advanced Audit Policies (audit.csv written to SYSVOL)" -ForegroundColor Green
# 4. Link GPO to TargetOU if provided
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
Write-Host "Starting CIS Benchmark Rollback (Disable)..." -ForegroundColor Yellow
$GPO = Get-GPO -Name $GPOName -ErrorAction SilentlyContinue
if (-not $GPO) {
Write-Warning "GPO '$GPOName' not found. Nothing to roll back."
return
}
# 1. Remove Registry values from the GPO (returns target machines to Not Configured / OS Default)
foreach ($Setting in $CISRegistrySettings) {
try {
Remove-GPRegistryValue -Name $GPOName -Key $Setting.Key -ValueName $Setting.ValueName -ErrorAction SilentlyContinue | Out-Null
Write-Host "  [REVERTED] $($Setting.Name)" -ForegroundColor Yellow
} catch {
Write-Warning "  [SKIPPED/ERROR] $($Setting.Name): $_"
}
}
# 2. Remove Advanced Audit Policy file from SYSVOL
$Domain = Get-ADDomain
$SysvolAuditFile = "\\$($Domain.DNSRoot)\SYSVOL\$($Domain.DNSRoot)\Policies\{$($GPO.Id)}\Machine\Microsoft\Windows NT\Audit\audit.csv"
if (Test-Path $SysvolAuditFile) {
Remove-Item -Path $SysvolAuditFile -Force
Write-Host "  [REVERTED] Removed Section 17 Advanced Audit Policies (audit.csv)" -ForegroundColor Yellow
}
# 3. Unlink GPO if TargetOU was specified
if ($TargetOU) {
Remove-GPLink -Name $GPOName -Target $TargetOU -ErrorAction SilentlyContinue
Write-Host "Unlinked GPO '$GPOName' from '$TargetOU'" -ForegroundColor Cyan
}
Write-Host "`nRollback complete! Run 'gpupdate /force' on target servers to revert settings." -ForegroundColor Cyan
}
