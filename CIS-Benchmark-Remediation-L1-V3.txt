<#
.SYNOPSIS
    Production-ready consolidated remediation, audit, and rollback script for CIS Windows Server 2022/2025 (Level 1).

.DESCRIPTION
    Unifies CIS Level 1 Benchmark remediation with Group Policy Preferences (GPP) Registry.xml
    schema generation and properly ordered Active Directory CSE registration (aligned with
    CIS-Benchmark-Remediation-7-V / Manage-GpoRegistryXml.ps1):
      1. Supports both Active Directory GPO deployment ('GPO') and standalone server execution ('Local')
         with automatic detection ('Auto').
      2. Deduplicates and applies Computer/User Administrative Template policies, Security Options,
         Windows LAPS, Event Log sizes, Defender RTP/Scan/Network Protection/Brute-Force Protection,
         12 ASR rules, WinRM, Windows Update, SMB/Mailslots/NetBIOS/mDNS/LLMNR, Print Spooler RPC,
         and Windows Firewall profiles/logging.
      3. Remediates all 22 unique failed CIS Level 1 benchmark findings from the Amazon Inspector
         daily scan (note: rules 1.2.3 and 2.3.11.6 are skipped/MS-only in the report):
         - Added missing CIS 2.3.13.1 (shutdownwithoutlogon = 0).
         - Reconciled canonical & reference registry paths/values for 18.10.43.11.1.1.2,
           18.10.43.13.1, 18.6.7.5, 18.6.8.5, 18.9.25.2, and 18.9.39.3.
         - Fixed CIS 2.2.27 SID to *S-1-5-113 (Local account) instead of *S-1-5-114 when
           -IncludeStrictLocalAdminDeny is enabled.
         - Deployed all 8 Section 19 User Configuration rules via User\Preferences\Registry\Registry.xml
           and User Registry.pol with User GPP CSE registration.
      4. Deploys GPP Machine and User Registry.xml using the official RegistrySettings XML schema
         (clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}") and registers/removes CSEs via
         Update-GpoExtensionList (strips bad legacy entry, deduplicates, sorts ordinally by CSE GUID).
      5. Deploys Section 17 Advanced Audit Policy (27 subcategories with canonical GUIDs)
         via SYSVOL audit.csv (GPO mode) or auditpol.exe (Local mode).
      6. Deploys Section 1.1 Password/Lockout Policy, Section 2.2 User Rights, and Section 2.3 Account Renames
         via SYSVOL GptTmpl.inf (GPO mode).
      7. Explicit RDP Safeguards:
         - Excludes *S-1-5-114 (CIS 2.2.22) and *S-1-5-113 (CIS 2.2.27) from SeDenyNetworkLogonRight
           and SeDenyRemoteInteractiveLogonRight unless -IncludeStrictLocalAdminDeny is explicitly specified.
         - Injects explicit Inbound RDP TCP/UDP 3389 Allow firewall rules.
      8. Includes retry logic for SYSVOL file locks, optional GPO/template/XML backups, structured logging,
         -WhatIf dry-run support, post-deployment XML & CSE health checks, and non-zero exit codes on failures.

.PARAMETER Action
    'Enable'  : Apply CIS Level 1 remediations (Registry.pol + GPP Registry.xml + CSEs + audit.csv + GptTmpl.inf).
    'Disable' : Roll back GPO/template changes (remove registry policies, delete GPP Registry.xml,
                remove audit.csv, reset GptTmpl.inf, clean up CSEs, unlink OU).
    'Audit'   : Read-only compliance check reporting current vs expected values (no modifications made).

.PARAMETER ExecutionMode
    'Auto' (default) : Uses GPO mode if domain-joined and GroupPolicy+ActiveDirectory modules are present; otherwise Local.
    'GPO'            : Forces Active Directory GPO deployment (requires GroupPolicy & ActiveDirectory RSAT modules).
    'Local'          : Forces direct local registry / auditpol / firewall configuration on the current host.

.PARAMETER GPOName
    Target GPO name for GPO mode. Defaults to 'CIS-Benchmark-Remediation-L1-V2'.

.PARAMETER DomainName
    Active Directory DNS root FQDN. Defaults to the current domain when in GPO mode.

.PARAMETER TargetOU
    Optional OU Distinguished Name to link (Enable) or unlink (Disable) the GPO (e.g. 'OU=Servers,DC=corp,DC=local').

.PARAMETER NewAdminName
    New name for the built-in Administrator account (CIS 2.3.1.3). Defaults to 'SysAdmin_Local'.

.PARAMETER NewGuestName
    New name for the built-in Guest account (CIS 2.3.1.4). Defaults to 'Visitor_Disabled'.

.PARAMETER BackupPath
    Optional directory to store GPO backups (Backup-GPO) and generated template/XML copies.

.PARAMETER GpoReportPath
    Optional HTML output path for Get-GPOReport after deployment.

.PARAMETER LogPath
    Optional log file path. Defaults to '.\CIS-Win2025-Remediation-<timestamp>.log'.

.PARAMETER IncludePasswordPolicy
    Include CIS Section 1.1 Password & Account Lockout policy in GptTmpl.inf (GPO mode) or net accounts (Local mode).

.PARAMETER IncludeAsrRules
    Include the 12 Microsoft Defender Attack Surface Reduction (ASR) rules (CIS 18.10.43.6.1.2, Block mode = '1').

.PARAMETER IncludeStrictLocalAdminDeny
    WARNING: Enables CIS 2.2.22 (*S-1-5-114 in SeDenyNetworkLogonRight) and CIS 2.2.27 (*S-1-5-113 in
    SeDenyRemoteInteractiveLogonRight). Disabled by default to prevent accidental RDP/WinRM lockout of local admins.

.PARAMETER IncludeStrictRdpPrompt
    WARNING: Enables CIS 18.10.57.3.9.1 (fPromptForPassword = 1) and CIS 18.10.57.2.2 (DisablePasswordSaving = 1).
    Disabled by default to preserve RDP Single Sign-On (SSO), Kerberos credential pass-through, and jump-host login flows.

.PARAMETER AsrAuditOnly
    When combined with -IncludeAsrRules, sets ASR rules to Audit ('2') instead of Block ('1') for safe rollout.

.PARAMETER SkipFirewallProfiles
    Skips setting Firewall profile EnableFirewall/DefaultInboundAction rules while still configuring Firewall logging.

.PARAMETER SkipAccountRename
    Skips renaming built-in Administrator/Guest accounts in GptTmpl.inf.

.EXAMPLE
    .\CIS-Benchmark-Remediation-L1-V2.ps1 -Action Enable -WhatIf
    Dry-run showing all planned GPO, GPP Registry.xml, CSE, audit, and security template actions.

.EXAMPLE
    .\CIS-Benchmark-Remediation-L1-V2.ps1 -Action Enable -GPOName "CIS-Benchmark-Remediation-L1-V2" -TargetOU "OU=Servers,DC=corp,DC=local" -BackupPath "C:\CISBackups" -IncludeAsrRules -AsrAuditOnly
    Creates/backs up GPO, deploys Registry.pol + GPP Registry.xml + sorted CSEs, sets ASR to Audit mode, and links to OU.

.EXAMPLE
    .\CIS-Benchmark-Remediation-L1-V2.ps1 -Action Enable -ExecutionMode Local -IncludePasswordPolicy -IncludeAsrRules
    Applies CIS L1 settings directly on a standalone Windows Server instance.

.EXAMPLE
    .\CIS-Benchmark-Remediation-L1-V2.ps1 -Action Disable -GPOName "CIS-Benchmark-Remediation-L1-V2" -TargetOU "OU=Servers,DC=corp,DC=local"
    Rolls back GPO registry values, deletes GPP Registry.xml, removes audit.csv, resets GptTmpl.inf, cleans CSEs, and unlinks OU.
#>

#Requires -RunAsAdministrator
#Requires -Version 5.1

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param (
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('Enable', 'Disable', 'Audit')]
    [string]$Action,

    [Parameter(Mandatory = $false)]
    [ValidateSet('Auto', 'GPO', 'Local')]
    [string]$ExecutionMode = 'Auto',

    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$GPOName = 'CIS-Benchmark-Remediation-L1-V2',

    [Parameter(Mandatory = $false)]
    [string]$DomainName,

    [Parameter(Mandatory = $false)]
    [string]$TargetOU,

    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$NewAdminName = 'SysAdmin_Local',

    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$NewGuestName = 'Visitor_Disabled',

    [Parameter(Mandatory = $false)]
    [string]$BackupPath,

    [Parameter(Mandatory = $false)]
    [string]$GpoReportPath,

    [Parameter(Mandatory = $false)]
    [string]$LogPath = (Join-Path -Path (Get-Location).Path -ChildPath ("CIS-Win2025-Remediation-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))),

    [switch]$IncludePasswordPolicy,
    [switch]$IncludeAsrRules,
    [switch]$AsrAuditOnly,
    [switch]$IncludeStrictLocalAdminDeny,
    [switch]$IncludeStrictRdpPrompt,
    [switch]$SkipFirewallProfiles,
    [switch]$SkipAccountRename
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# GPP / CSE CONSTANTS (Aligned with CIS-Benchmark-Remediation-7-V)
# ==============================================================================
$script:GppRegistryEntries = @(
    '[{00000000-0000-0000-0000-000000000000}{BEE07A6A-EC9F-4659-B8C9-0B1937907C83}]',
    '[{B087BE9D-ED37-454F-AF9C-04291E351182}{BEE07A6A-EC9F-4659-B8C9-0B1937907C83}]'
)
$script:BadLegacyCseEntry = '[{CAB54552-DEEA-4691-817E-ED4A4D3FED80}{A3CCFC41-20E2-46EC-B0F6-76963EC47D12}]'
$script:RegPolCseEntry    = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]'
$script:SecEditCseEntry   = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
$script:AuditCseEntry     = '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'

# ==============================================================================
# LOGGING & COUNTERS
# ==============================================================================
$script:Stats = @{
    Applied      = 0
    Reverted     = 0
    Compliant    = 0
    NonCompliant = 0
    Skipped      = 0
    Failed       = 0
}

function Write-Log {
    param (
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'SKIP')][string]$Level = 'INFO'
    )
    $Timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $Line = "[$Timestamp] [$Level] $Message"

    switch ($Level) {
        'INFO'  { Write-Host $Line -ForegroundColor Cyan }
        'OK'    { Write-Host $Line -ForegroundColor Green }
        'WARN'  { Write-Host $Line -ForegroundColor Yellow }
        'ERROR' { Write-Host $Line -ForegroundColor Red }
        'SKIP'  { Write-Host $Line -ForegroundColor DarkGray }
    }

    if ($LogPath) {
        $LogDir = Split-Path -Path $LogPath -Parent
        if ($LogDir -and -not (Test-Path -LiteralPath $LogDir)) {
            New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
        }
        Add-Content -Path $LogPath -Value $Line -Encoding UTF8 -ErrorAction SilentlyContinue
    }
}

# ==============================================================================
# EXECUTION MODE RESOLUTION
# ==============================================================================
$IsDomainJoined = $false
try {
    $IsDomainJoined = [bool](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
} catch {
    $IsDomainJoined = $false
}

$HasGpModule = [bool](Get-Module -ListAvailable -Name GroupPolicy)
$HasAdModule = [bool](Get-Module -ListAvailable -Name ActiveDirectory)

$ResolvedMode = $ExecutionMode
if ($ExecutionMode -eq 'Auto') {
    if ($IsDomainJoined -and $HasGpModule -and $HasAdModule) {
        $ResolvedMode = 'GPO'
    } else {
        $ResolvedMode = 'Local'
    }
}

if ($ResolvedMode -eq 'GPO') {
    foreach ($Mod in @('GroupPolicy', 'ActiveDirectory')) {
        if (-not (Get-Module -ListAvailable -Name $Mod)) {
            Write-Log "Required RSAT module '$Mod' is missing for GPO mode. Install RSAT or run with -ExecutionMode Local." -Level ERROR
            exit 1
        }
        Import-Module -Name $Mod -ErrorAction Stop
    }
    if ([string]::IsNullOrWhiteSpace($DomainName)) {
        $DomainName = (Get-ADDomain -ErrorAction Stop).DNSRoot
    }
}

Write-Log "======================================================================" -Level INFO
Write-Log "CIS Windows Server 2022/2025 Level 1 Consolidated Remediation (GPP XML)" -Level INFO
Write-Log "Action: $Action | ExecutionMode: $ResolvedMode | Log: $LogPath" -Level INFO
if ($ResolvedMode -eq 'GPO') {
    Write-Log "Target GPO: $GPOName | Domain: $DomainName | TargetOU: $(if ($TargetOU) { $TargetOU } else { '<none>' })" -Level INFO
}
if ($IncludeStrictLocalAdminDeny) {
    Write-Log "WARNING: -IncludeStrictLocalAdminDeny is enabled (CIS 2.2.22 *S-1-5-114 & CIS 2.2.27 *S-1-5-113). Verify domain admin RDP access first!" -Level WARN
}
if ($IncludeStrictRdpPrompt) {
    Write-Log "WARNING: -IncludeStrictRdpPrompt is enabled (fPromptForPassword=1, DisablePasswordSaving=1). This can break RDP SSO pass-through!" -Level WARN
} else {
    Write-Log "RDP/SSO Safeguards Active: fDenyTSConnections untouched | 2.2.22/2.2.27 local deny excluded | 18.10.57.3.9.1 (fPromptForPassword) & 18.10.57.2.2 (DisablePasswordSaving) excluded for SSO | Inbound RDP TCP/UDP 3389 allowed." -Level OK
}
Write-Log "======================================================================" -Level INFO

# ==============================================================================
# MASTER DEDUPLICATED CIS REGISTRY POLICIES (Canonical + Reference Paths)
# ==============================================================================
$CISRegistryPolicies = @(
    # --- Section 1.1: Password Length Limits (Registry) ---
    @{ RuleID = '1.1.6'; Name = 'Relax minimum password length limits (Enabled)'; Key = 'HKLM\System\CurrentControlSet\Control\SAM'; ValueName = 'RelaxMinimumPasswordLengthLimits'; Type = 'DWord'; EnableVal = 1 },

    # --- Section 2.3: Security Options (Registry-Backed) ---
    @{ RuleID = '2.3.2.1';   Name = 'Force audit policy subcategory settings to override category settings'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa'; ValueName = 'SCENoApplyLegacyAuditPolicy'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.7.2';   Name = 'Interactive logon: Do not display last signed-in'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'DontDisplayLastUserName'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.7.3';   Name = 'Interactive logon: Machine inactivity limit (900 seconds)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'InactivityTimeoutSecs'; Type = 'DWord'; EnableVal = 900 },
    @{ RuleID = '2.3.7.4';   Name = 'Interactive logon: Message text for users attempting to log on'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'LegalNoticeText'; Type = 'String'; EnableVal = 'Authorized users only. All activity may be monitored and reported.' },
    @{ RuleID = '2.3.7.5';   Name = 'Interactive logon: Message title for users attempting to log on'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'LegalNoticeCaption'; Type = 'String'; EnableVal = 'Security Notice' },
    @{ RuleID = '2.3.7.8';   Name = 'Interactive logon: Require Domain Controller authentication to unlock'; Key = 'HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'; ValueName = 'ForceUnlockLogon'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.7.9';   Name = 'Interactive logon: Smart card removal behavior (Lock Workstation = 1)'; Key = 'HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'; ValueName = 'ScRemoveOption'; Type = 'String'; EnableVal = '1' },
    @{ RuleID = '2.3.8.1';   Name = 'Microsoft network client: Digitally sign communications (always)'; Key = 'HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters'; ValueName = 'RequireSecuritySignature'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.9.2';   Name = 'Microsoft network server: Digitally sign communications (always)'; Key = 'HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters'; ValueName = 'RequireSecuritySignature'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.9.3';   Name = 'Microsoft network server: Digitally sign communications (if client agrees)'; Key = 'HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters'; ValueName = 'EnableSecuritySignature'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.9.5';   Name = 'Microsoft network server: Server SPN target name validation level'; Key = 'HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters'; ValueName = 'SmbServerNameHardeningLevel'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.10.3';  Name = 'Network access: Do not allow anonymous enumeration of SAM accounts and shares'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa'; ValueName = 'RestrictAnonymous'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.10.11'; Name = 'Network access: Restrict clients allowed to make remote calls to SAM'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa'; ValueName = 'RestrictRemoteSAM'; Type = 'String'; EnableVal = 'O:BAG:BAD:(A;;RC;;;BA)' },
    @{ RuleID = '2.3.11.1';  Name = 'Network security: Allow Local System to use computer identity for NTLM'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa'; ValueName = 'UseMachineId'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.11.2';  Name = 'Network security: Allow LocalSystem NULL session fallback (Disabled)'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa\MSV1_0'; ValueName = 'AllowNullSessionFallback'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '2.3.11.3';  Name = 'Network security: Allow PKU2U authentication requests online (Disabled)'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa\pku2u'; ValueName = 'AllowOnlineID'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '2.3.11.4';  Name = 'Network security: Configure encryption types allowed for Kerberos (AES/Future)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'; ValueName = 'SupportedEncryptionTypes'; Type = 'DWord'; EnableVal = 2147483640 },
    @{ RuleID = '2.3.11.7';  Name = 'Network security: LAN Manager authentication level (NTLMv2 only, refuse LM/NTLM)'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa'; ValueName = 'LmCompatibilityLevel'; Type = 'DWord'; EnableVal = 5 },
    @{ RuleID = '2.3.11.10'; Name = 'Network security: Minimum session security for NTLM SSP clients'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa\MSV1_0'; ValueName = 'NTLMMinClientSec'; Type = 'DWord'; EnableVal = 537395200 },
    @{ RuleID = '2.3.11.11'; Name = 'Network security: Minimum session security for NTLM SSP servers'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa\MSV1_0'; ValueName = 'NTLMMinServerSec'; Type = 'DWord'; EnableVal = 537395200 },
    @{ RuleID = '2.3.11.12'; Name = 'Network security: Audit Incoming NTLM Traffic (All accounts = 2)'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa\MSV1_0'; ValueName = 'AuditReceivingNTLMTraffic'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '2.3.11.14'; Name = 'Network security: Outgoing NTLM traffic to remote servers (Audit all = 1)'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa\MSV1_0'; ValueName = 'RestrictSendingNTLMTraffic'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.13.1';  Name = 'Shutdown: Allow system to be shut down without having to log on (Disabled)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'shutdownwithoutlogon'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '2.3.17.1';  Name = 'UAC: Admin Approval Mode for Built-in Administrator'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'FilterAdministratorToken'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '2.3.17.2';  Name = 'UAC: Behavior of elevation prompt for administrators (Consent on secure desktop)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'ConsentPromptBehaviorAdmin'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '2.3.17.3';  Name = 'UAC: Behavior of elevation prompt for standard users (Auto deny)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'ConsentPromptBehaviorUser'; Type = 'DWord'; EnableVal = 0 },

    # --- Section 18.1: Control Panel / Personalization & Speech ---
    @{ RuleID = '18.1.1.1'; Name = 'Prevent enabling lock screen camera'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Personalization'; ValueName = 'NoLockScreenCamera'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.1.1.2'; Name = 'Prevent enabling lock screen slide show'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Personalization'; ValueName = 'NoLockScreenSlideshow'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.1.2.2'; Name = 'Allow users to enable online speech recognition (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\InputPersonalization'; ValueName = 'AllowInputPersonalization'; Type = 'DWord'; EnableVal = 0 },

    # --- Section 18.4: MS Security Guide ---
    @{ RuleID = '18.4.1'; Name = 'Apply UAC restrictions to local accounts on network logons'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'LocalAccountTokenFilterPolicy'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.4.2'; Name = 'Configure SMB v1 client driver (Disable driver = 4)'; Key = 'HKLM\System\CurrentControlSet\Services\mrxsmb10'; ValueName = 'Start'; Type = 'DWord'; EnableVal = 4 },
    @{ RuleID = '18.4.3'; Name = 'Configure SMB v1 server (Disabled)'; Key = 'HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters'; ValueName = 'SMB1'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.4.6'; Name = 'NetBT NodeType configuration (P-node = 2)'; Key = 'HKLM\System\CurrentControlSet\Services\NetBT\Parameters'; ValueName = 'NodeType'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '18.4.7'; Name = 'WDigest Authentication (Disabled)'; Key = 'HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest'; ValueName = 'UseLogonCredential'; Type = 'DWord'; EnableVal = 0 },

    # --- Section 18.5: MSS (Legacy) ---
    @{ RuleID = '18.5.1';  Name = 'MSS: AutoAdminLogon (Disabled)'; Key = 'HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'; ValueName = 'AutoAdminLogon'; Type = 'String'; EnableVal = '0' },
    @{ RuleID = '18.5.2';  Name = 'MSS: DisableIPSourceRouting IPv6 (Highest protection = 2)'; Key = 'HKLM\System\CurrentControlSet\Services\Tcpip6\Parameters'; ValueName = 'DisableIPSourceRouting'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '18.5.3';  Name = 'MSS: DisableIPSourceRouting IPv4 (Highest protection = 2)'; Key = 'HKLM\System\CurrentControlSet\Services\Tcpip\Parameters'; ValueName = 'DisableIPSourceRouting'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '18.5.4';  Name = 'MSS: EnableICMPRedirect (Disabled)'; Key = 'HKLM\System\CurrentControlSet\Services\Tcpip\Parameters'; ValueName = 'EnableICMPRedirect'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.5.6';  Name = 'MSS: NoNameReleaseOnDemand (Enabled)'; Key = 'HKLM\System\CurrentControlSet\Services\NetBT\Parameters'; ValueName = 'NoNameReleaseOnDemand'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.5.8';  Name = 'MSS: SafeDllSearchMode (Enabled)'; Key = 'HKLM\System\CurrentControlSet\Control\Session Manager'; ValueName = 'SafeDllSearchMode'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.5.9';  Name = 'MSS: ScreenSaverGracePeriod (5 seconds)'; Key = 'HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'; ValueName = 'ScreenSaverGracePeriod'; Type = 'String'; EnableVal = '5' },
    @{ RuleID = '18.5.12'; Name = 'MSS: Security event log WarningLevel threshold (90%)'; Key = 'HKLM\System\CurrentControlSet\Services\Eventlog\Security'; ValueName = 'WarningLevel'; Type = 'DWord'; EnableVal = 90 },

    # --- Section 18.6: Network, DNS Client, SMB Server & Workstation ---
    @{ RuleID = '18.6.4.1';  Name = 'Configure multicast DNS (mDNS) protocol (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient'; ValueName = 'EnableMDNS'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.6.4.2';  Name = 'Configure NetBIOS settings (Disable on public networks = 2)'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient'; ValueName = 'EnableNetbios'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '18.6.4.4';  Name = 'Turn off multicast name resolution (LLMNR)'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient'; ValueName = 'EnableMulticast'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.6.7.1';  Name = 'Lanman Server: Audit client does not support encryption'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanServer'; ValueName = 'AuditClientDoesNotSupportEncryption'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.6.7.1';  Name = 'Lanman Server: MinSMBVersion (3.1.1 = 0x311 / 785)'; Key = 'HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters'; ValueName = 'MinSMBVersion'; Type = 'DWord'; EnableVal = 785 },
    @{ RuleID = '18.6.7.2';  Name = 'Lanman Server: Audit client does not support signing'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanServer'; ValueName = 'AuditClientDoesNotSupportSigning'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.6.7.3';  Name = 'Lanman Server: Audit insecure guest logon'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanServer'; ValueName = 'AuditInsecureGuestLogon'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.6.7.4';  Name = 'Lanman Server: Enable authentication rate limiter'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanServer'; ValueName = 'EnableAuthRateLimiter'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.6.7.5';  Name = 'Lanman Server: Disable remote mailslots (Policy)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanServer'; ValueName = 'EnableMailslots'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.6.7.5';  Name = 'Lanman Server: Disable remote mailslots (Parameters)'; Key = 'HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters'; ValueName = 'EnableMailslots'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.6.7.6';  Name = 'Lanman Server: Mandate minimum SMB version (3.1.1 = 785)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanServer'; ValueName = 'MinSmb2Dialect'; Type = 'DWord'; EnableVal = 785 },
    @{ RuleID = '18.6.7.7';  Name = 'Lanman Server: Authentication rate limiter delay (2000 ms)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanServer'; ValueName = 'AuthRateLimiterDelayInMs'; Type = 'DWord'; EnableVal = 2000 },
    @{ RuleID = '18.6.8.1';  Name = 'Lanman Workstation: Audit insecure guest logon'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation'; ValueName = 'AuditInsecureGuestLogon'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.6.8.2';  Name = 'Lanman Workstation: Audit server does not support encryption'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation'; ValueName = 'AuditServerDoesNotSupportEncryption'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.6.8.3';  Name = 'Lanman Workstation: Audit server does not support signing'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation'; ValueName = 'AuditServerDoesNotSupportSigning'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.6.8.4';  Name = 'Lanman Workstation: Disable insecure guest logons'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation'; ValueName = 'AllowInsecureGuestAuth'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.6.8.5';  Name = 'Lanman Workstation: Disable remote mailslots (Policy)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation'; ValueName = 'EnableMailslots'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.6.8.5';  Name = 'Lanman Workstation: Disable remote mailslots (Parameters)'; Key = 'HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters'; ValueName = 'EnableMailslots'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.6.8.6';  Name = 'Lanman Workstation: Mandate minimum SMB version (3.1.1 = 785)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation'; ValueName = 'MinSmb2Dialect'; Type = 'DWord'; EnableVal = 785 },
    @{ RuleID = '18.6.8.7';  Name = 'Lanman Workstation: Require encryption'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation'; ValueName = 'RequireEncryption'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.6.11.2'; Name = 'Prohibit installation and configuration of Network Bridge'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Network Connections'; ValueName = 'NC_AllowNetBridge_NLA'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.6.11.3'; Name = 'Prohibit use of Internet Connection Sharing'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Network Connections'; ValueName = 'NC_ShowSharedAccessUI'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.6.11.4'; Name = 'Require domain users to elevate when setting network location'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Network Connections'; ValueName = 'NC_StdDomainUserSetLocation'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.6.14.1'; Name = 'Hardened UNC Paths (\\*\NETLOGON)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'; ValueName = '\\*\NETLOGON'; Type = 'String'; EnableVal = 'RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1' },
    @{ RuleID = '18.6.14.1'; Name = 'Hardened UNC Paths (\\*\SYSVOL)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'; ValueName = '\\*\SYSVOL'; Type = 'String'; EnableVal = 'RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1' },
    @{ RuleID = '18.6.21.1'; Name = 'Minimize simultaneous connections (Prevent Wi-Fi when on Ethernet = 3)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WcmSvc\GroupPolicy'; ValueName = 'fMinimizeConnections'; Type = 'DWord'; EnableVal = 3 },

    # --- Section 18.7: Printers & Print Spooler RPC ---
    @{ RuleID = '18.7.2';  Name = 'Configure Redirection Guard (Print Spooler)'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers'; ValueName = 'RedirectionguardPolicy'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.7.3';  Name = 'Configure RPC connection: Outgoing RPC over TCP'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC'; ValueName = 'RpcUseNamedPipeProtocol'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.7.4';  Name = 'Configure RPC connection: Outgoing RPC authentication'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC'; ValueName = 'RpcAuthentication'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.7.5';  Name = 'Configure RPC listener: Incoming RPC over TCP'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC'; ValueName = 'RpcProtocols'; Type = 'DWord'; EnableVal = 5 },
    @{ RuleID = '18.7.6';  Name = 'Configure RPC listener: Incoming RPC Negotiate auth'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC'; ValueName = 'ForceKerberosForRpc'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.7.7';  Name = 'Configure RPC over TCP port (Dynamic = 0)'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC'; ValueName = 'RpcTcpPort'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.7.8';  Name = 'Print Spooler RPC packet-level privacy enabled'; Key = 'HKLM\System\CurrentControlSet\Control\Print'; ValueName = 'RpcAuthnLevelPrivacyEnabled'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.7.10'; Name = 'Limits print driver installation to Administrators'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint'; ValueName = 'RestrictDriverInstallationToAdministrators'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.7.11'; Name = 'Manage processing of Queue-specific files'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers'; ValueName = 'CopyFilesPolicy'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.7.12'; Name = 'Point and Print: Show warning and elevation prompt on install'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint'; ValueName = 'NoWarningNoElevationOnInstall'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.7.13'; Name = 'Point and Print: Show warning and elevation prompt on update'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint'; ValueName = 'UpdatePromptSettings'; Type = 'DWord'; EnableVal = 0 },

    # --- Section 18.9: System ---
    @{ RuleID = '18.9.3.1';    Name = 'Include command line in process creation events'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; ValueName = 'ProcessCreationIncludeCmdLine_Enabled'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.4.1';    Name = 'Encryption Oracle Remediation (Force Updated Clients = 0)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters'; ValueName = 'AllowEncryptionOracle'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.4.2';    Name = 'Remote host allows delegation of non-exportable credentials'; Key = 'HKLM\Software\Policies\Microsoft\Windows\CredentialsDelegation'; ValueName = 'AllowProtectedCreds'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.7.2';    Name = 'Prevent device metadata retrieval from the Internet'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Device Metadata'; ValueName = 'PreventDeviceMetadataFromNetwork'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.13.1';   Name = 'Early Launch Antimalware: Boot-Start Driver Initialization Policy'; Key = 'HKLM\System\CurrentControlSet\Policies\EarlyLaunch'; ValueName = 'DriverLoadPolicy'; Type = 'DWord'; EnableVal = 3 },
    @{ RuleID = '18.9.19.2';   Name = 'Registry policy processing: Apply during background processing'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'; ValueName = 'NoBackgroundPolicy'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.19.3';   Name = 'Registry policy processing: Process even if GPOs have not changed'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'; ValueName = 'NoGPOListChanges'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.19.4';   Name = 'Security policy processing: Apply during background processing'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}'; ValueName = 'NoBackgroundPolicy'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.19.5';   Name = 'Security policy processing: Process even if GPOs have not changed'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}'; ValueName = 'NoGPOListChanges'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.19.6';   Name = 'Continue experiences on this device (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'EnableCdp'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.20.1.1'; Name = 'Turn off printing over HTTP / Web PnP download'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Printers'; ValueName = 'DisableWebPnPDownload'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.20.1.5'; Name = 'Turn off Internet download for Web publishing wizards'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; ValueName = 'NoWebServices'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.24.1';   Name = 'Kernel DMA Protection: External devices enumeration policy (Block all)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Kernel DMA Protection'; ValueName = 'DeviceEnumerationPolicy'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.25.1';   Name = 'LAPS: Backup directory (Active Directory = 2)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'BackupDirectory'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '18.9.25.2';   Name = 'LAPS: Do not allow password expiration longer than policy (ADPasswordExpirationProtectionEnabled)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'ADPasswordExpirationProtectionEnabled'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.25.2';   Name = 'LAPS: Do not allow password expiration longer than policy (PasswordExpirationProtectionEnabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\LAPS'; ValueName = 'PasswordExpirationProtectionEnabled'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.25.3';   Name = 'LAPS: Enable password encryption'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'ADPasswordEncryptionEnabled'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.25.4';   Name = 'LAPS: Password complexity (4 = Upper+Lower+Digits+Specials)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'PasswordComplexity'; Type = 'DWord'; EnableVal = 4 },
    @{ RuleID = '18.9.25.5';   Name = 'LAPS: Password length (15 characters)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'PasswordLength'; Type = 'DWord'; EnableVal = 15 },
    @{ RuleID = '18.9.25.6';   Name = 'LAPS: Password age (30 days)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'PasswordAgeDays'; Type = 'DWord'; EnableVal = 30 },
    @{ RuleID = '18.9.25.7';   Name = 'LAPS: Post-authentication reset delay (8 hours)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'PostAuthenticationResetDelay'; Type = 'DWord'; EnableVal = 8 },
    @{ RuleID = '18.9.25.8';   Name = 'LAPS: Post-authentication actions (Reset + Logoff = 3)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'PostAuthenticationActions'; Type = 'DWord'; EnableVal = 3 },
    @{ RuleID = '18.9.26.1';   Name = 'Allow custom SSPs and APs in LSASS (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'AllowCustomSSPsAPs'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.28.1';   Name = 'Block user from showing account details on sign-in'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'BlockUserFromShowingAccountDetailsOnSignin'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.28.2';   Name = 'Do not display network selection UI'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'DontDisplayNetworkSelectionUI'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.28.3';   Name = 'Do not enumerate connected users on domain-joined computers'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'DontEnumerateConnectedUsers'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.28.4';   Name = 'Enumerate local users on domain-joined computers (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'EnumerateLocalUsers'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.28.5';   Name = 'Turn off app notifications on the lock screen'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'DisableLockScreenAppNotifications'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.28.6';   Name = 'Turn off convenience PIN sign-in / picture password'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'BlockDomainPicturePassword'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.28.7';   Name = 'Turn on convenience PIN sign-in (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'AllowDomainPINLogon'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.30.1.1'; Name = 'Block NetBIOS-based discovery for DC location'; Key = 'HKLM\Software\Policies\Microsoft\Netlogon\Parameters'; ValueName = 'BlockNetbiosDiscovery'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.33.6.3'; Name = 'Require password when computer wakes (on battery)'; Key = 'HKLM\Software\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51'; ValueName = 'DCSettingIndex'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.33.6.4'; Name = 'Require password when computer wakes (plugged in)'; Key = 'HKLM\Software\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51'; ValueName = 'ACSettingIndex'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.35.1';   Name = 'Configure Offer Remote Assistance (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'fAllowUnsolicited'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.35.2';   Name = 'Configure Solicited Remote Assistance (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'fAllowToGetHelp'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.9.36.1';   Name = 'Enable RPC Endpoint Mapper Client Authentication'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Rpc'; ValueName = 'EnableAuthEpResolution'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.39.3';   Name = 'SAM change password RPC methods policy (SamChangePasswordRpcMethods = 1)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\SAM'; ValueName = 'SamChangePasswordRpcMethods'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.39.3';   Name = 'SAM change password RPC methods policy (SamChangePasswordMethod = 2, Block all)'; Key = 'HKLM\System\CurrentControlSet\Control\Lsa'; ValueName = 'SamChangePasswordMethod'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '18.9.51.1.1'; Name = 'Enable Windows NTP Client'; Key = 'HKLM\Software\Policies\Microsoft\W32Time\TimeProviders\NtpClient'; ValueName = 'Enabled'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.9.51.1.2'; Name = 'Enable Windows NTP Server (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\W32Time\TimeProviders\NtpServer'; ValueName = 'Enabled'; Type = 'DWord'; EnableVal = 0 },

    # --- Section 18.10: Windows Components ---
    @{ RuleID = '18.10.4.2';    Name = 'Block non-admin user installation of packaged apps'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Appx'; ValueName = 'BlockNonAdminUserInstall'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.6.1';    Name = 'Allow optional Microsoft Account (MSAOptional)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'MSAOptional'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.8.1';    Name = 'Disallow Autoplay for non-volume devices'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Explorer'; ValueName = 'NoAutoplayfornonVolume'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.8.2';    Name = 'Default behavior for AutoRun (Do not execute commands)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; ValueName = 'NoAutorun'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.8.3';    Name = 'Turn off Autoplay on all drives'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; ValueName = 'NoDriveTypeAutoRun'; Type = 'DWord'; EnableVal = 255 },
    @{ RuleID = '18.10.9.1.1';  Name = 'Biometrics: Configure enhanced anti-spoofing'; Key = 'HKLM\Software\Policies\Microsoft\Biometrics\FacialFeatures'; ValueName = 'EnhancedAntiSpoofing'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.13.1';   Name = 'Turn off cloud consumer account state content'; Key = 'HKLM\Software\Policies\Microsoft\Windows\CloudContent'; ValueName = 'DisableConsumerAccountStateContent'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.13.3';   Name = 'Turn off Microsoft consumer experiences'; Key = 'HKLM\Software\Policies\Microsoft\Windows\CloudContent'; ValueName = 'DisableWindowsConsumerFeatures'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.14.1';   Name = 'Require pin for pairing (Connect)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Connect'; ValueName = 'RequirePinForPairing'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.15.1';   Name = 'Do not display the password reveal button'; Key = 'HKLM\Software\Policies\Microsoft\Windows\CredUI'; ValueName = 'DisablePasswordReveal'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.15.2';   Name = 'Enumerate administrator accounts on elevation (Disabled)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\CredUI'; ValueName = 'EnumerateAdministrators'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.16.1';   Name = 'Allow Diagnostic Data (Required = 1)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\DataCollection'; ValueName = 'AllowTelemetry'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.16.3';   Name = 'Disable OneSettings Downloads'; Key = 'HKLM\Software\Policies\Microsoft\Windows\DataCollection'; ValueName = 'DisableOneSettingsDownloads'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.16.4';   Name = 'Do not show feedback notifications'; Key = 'HKLM\Software\Policies\Microsoft\Windows\DataCollection'; ValueName = 'DoNotShowFeedbackNotifications'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.16.5';   Name = 'Enable OneSettings auditing'; Key = 'HKLM\Software\Policies\Microsoft\Windows\DataCollection'; ValueName = 'EnableOneSettingsAuditing'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.16.6';   Name = 'Limit Diagnostic Log Collection'; Key = 'HKLM\Software\Policies\Microsoft\Windows\DataCollection'; ValueName = 'LimitDiagnosticLogCollection'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.16.7';   Name = 'Limit Dump Collection'; Key = 'HKLM\Software\Policies\Microsoft\Windows\DataCollection'; ValueName = 'LimitDumpCollection'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.18.2';   Name = 'App Installer: Enable Experimental Features (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\AppInstaller'; ValueName = 'EnableExperimentalFeatures'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.18.3';   Name = 'App Installer: Enable Hash Override (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\AppInstaller'; ValueName = 'EnableHashOverride'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.18.4';   Name = 'App Installer: Enable Local Archive Malware Scan Override (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\AppInstaller'; ValueName = 'EnableLocalArchiveMalwareScanOverride'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.18.5';   Name = 'App Installer: Enable ms-appinstaller Protocol (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\AppInstaller'; ValueName = 'EnableMSAppInstallerProtocol'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.18.6';   Name = 'App Installer: Store cert validation bypass (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\AppInstaller'; ValueName = 'EnableBypassCertificatePinningForMicrosoftStore'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.26.1.1'; Name = 'Event Log (Application): Control Event Log behavior when full'; Key = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\Application'; ValueName = 'Retention'; Type = 'String'; EnableVal = '0' },
    @{ RuleID = '18.10.26.1.2'; Name = 'Event Log (Application): Maximum log file size (32 MB)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\Application'; ValueName = 'MaxSize'; Type = 'DWord'; EnableVal = 32768 },
    @{ RuleID = '18.10.26.2.1'; Name = 'Event Log (Security): Control Event Log behavior when full'; Key = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\Security'; ValueName = 'Retention'; Type = 'String'; EnableVal = '0' },
    @{ RuleID = '18.10.26.2.2'; Name = 'Event Log (Security): Maximum log file size (192 MB)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\Security'; ValueName = 'MaxSize'; Type = 'DWord'; EnableVal = 196608 },
    @{ RuleID = '18.10.26.3.1'; Name = 'Event Log (Setup): Control Event Log behavior when full'; Key = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\Setup'; ValueName = 'Retention'; Type = 'String'; EnableVal = '0' },
    @{ RuleID = '18.10.26.3.2'; Name = 'Event Log (Setup): Maximum log file size (32 MB)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\Setup'; ValueName = 'MaxSize'; Type = 'DWord'; EnableVal = 32768 },
    @{ RuleID = '18.10.26.4.1'; Name = 'Event Log (System): Control Event Log behavior when full'; Key = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\System'; ValueName = 'Retention'; Type = 'String'; EnableVal = '0' },
    @{ RuleID = '18.10.26.4.2'; Name = 'Event Log (System): Maximum log file size (32 MB)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\System'; ValueName = 'MaxSize'; Type = 'DWord'; EnableVal = 32768 },
    @{ RuleID = '18.10.29.2';   Name = 'File Explorer: Apply MOTW on insecure path copy'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Explorer'; ValueName = 'DisableMotwOnInsecurePathCopy'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.29.3';   Name = 'File Explorer: Turn off Data Execution Prevention (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Explorer'; ValueName = 'NoDataExecutionPrevention'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.29.4';   Name = 'File Explorer: Turn off heap termination on corruption (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Explorer'; ValueName = 'NoHeapTerminationOnCorruption'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.29.5';   Name = 'File Explorer: Turn off shell protocol protected mode (Disabled)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; ValueName = 'PreXPSP2ShellProtocolBehavior'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.42.1';   Name = 'Block all consumer Microsoft account user authentication'; Key = 'HKLM\Software\Policies\Microsoft\MicrosoftAccount'; ValueName = 'DisableUserAuth'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.51.1';   Name = 'Prevent the usage of OneDrive for file storage'; Key = 'HKLM\Software\Policies\Microsoft\Windows\OneDrive'; ValueName = 'DisableFileSyncNGSC'; Type = 'DWord'; EnableVal = 1 },

    # --- Section 18.10.43: Microsoft Defender Antivirus ---
    @{ RuleID = '18.10.43.4.1';     Name = 'Defender: Enable EDR in block mode'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Features'; ValueName = 'PassiveRemediation'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.43.5.1';     Name = 'Defender: Configure local override for MAPS reporting (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Spynet'; ValueName = 'LocalSettingOverrideSpynetReporting'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.43.6.1.1';   Name = 'Defender: Configure Attack Surface Reduction rules (Enabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR'; ValueName = 'ExploitGuard_ASR_Rules'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.43.6.3.1';   Name = 'Defender: Network Protection (Block mode = 1)'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection'; ValueName = 'EnableNetworkProtection'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.43.7.1';     Name = 'Defender: Enable file hash computation feature'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\MpEngine'; ValueName = 'EnableFileHashComputation'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.43.10.1';    Name = 'Defender: RTP and intelligence updates during OOBE'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection'; ValueName = 'OOBEEnableRtpAndSigUpdate'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.43.10.2';    Name = 'Defender: Scan all downloaded files and attachments'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection'; ValueName = 'DisableIOAVProtection'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.43.10.3';    Name = 'Defender: Turn off real-time protection (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection'; ValueName = 'DisableRealtimeMonitoring'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.43.10.4';    Name = 'Defender: Turn on behavior monitoring'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection'; ValueName = 'DisableBehaviorMonitoring'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.43.10.5';    Name = 'Defender: Turn on script scanning'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection'; ValueName = 'DisableScriptScanning'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.43.11.1.1.2'; Name = 'Defender: Brute-Force Protection Aggressiveness (Audit = 2)'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\Brute-Force Protection'; ValueName = 'BruteForceProtectionAggressiveness'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '18.10.43.11.1.1.2'; Name = 'Defender: Remote Encryption Protection Mode (Enabled = 1)'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\Brute-Force Protection'; ValueName = 'RemoteEncryptionProtection'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.43.13.1';    Name = 'Defender: Scan excluded files and directories during quick scans (ScanExcludedDirectoriesDuringQuickScan)'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Scan'; ValueName = 'ScanExcludedDirectoriesDuringQuickScan'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.43.13.1';    Name = 'Defender: Scan excluded files and directories during quick scans (QuickScanIncludeExclusions)'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Scan'; ValueName = 'QuickScanIncludeExclusions'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.43.13.2';    Name = 'Defender: Scan packed executables'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Scan'; ValueName = 'DisablePackedExeScanning'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.43.13.3';    Name = 'Defender: Scan removable drives'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Scan'; ValueName = 'DisableRemovableDriveScanning'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.43.13.4';    Name = 'Defender: Trigger quick scan after 7 days without scans'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Scan'; ValueName = 'DaysUntilAggressiveCatchupQuickScan'; Type = 'DWord'; EnableVal = 7 },
    @{ RuleID = '18.10.43.13.5';    Name = 'Defender: Turn on e-mail scanning'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender\Scan'; ValueName = 'DisableEmailScanning'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.43.16';      Name = 'Defender: Potentially unwanted application (PUA) protection'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender'; ValueName = 'PUAProtection'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.43.17';      Name = 'Defender: Hide exclusions from local users'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender'; ValueName = 'HideExclusionsFromLocalUsers'; Type = 'DWord'; EnableVal = 1 },

    # --- Section 18.10.57: Remote Desktop Services (RDP & SSO-safe defaults) ---
    # Note: 18.10.57.2.2 (DisablePasswordSaving) and 18.10.57.3.9.1 (fPromptForPassword) are moved to
    # $RdpSsoRestrictivePolicies and only applied when -IncludeStrictRdpPrompt is explicitly specified.
    @{ RuleID = '18.10.57.3.3.3';  Name = 'RDS: Do not allow drive redirection'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'fDisableCdm'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.57.3.9.2';  Name = 'RDS: Require secure RPC communication'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'fEncryptRPCTraffic'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.57.3.9.3';  Name = 'RDS: Require SSL/TLS security layer (2 = TLS)'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'SecurityLayer'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '18.10.57.3.9.4';  Name = 'RDS: Require Network Level Authentication (NLA)'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'UserAuthentication'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.57.3.9.5';  Name = 'RDS: Set client connection encryption level (High = 3)'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'MinEncryptionLevel'; Type = 'DWord'; EnableVal = 3 },
    @{ RuleID = '18.10.57.3.11.1'; Name = 'RDS: Delete temporary folders upon exit'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'DeleteTempDirsOnExit'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.57.3.11.2'; Name = 'RDS: Use temporary folders per session'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'PerSessionTempDir'; Type = 'DWord'; EnableVal = 1 },

    # --- Section 18.10.58 - 18.10.92: RSS, Search, SmartScreen, Ink, Installer, Winlogon, WinRM, Defender SC ---
    @{ RuleID = '18.10.58.1';   Name = 'RSS Feeds: Prevent downloading of enclosures'; Key = 'HKLM\Software\Policies\Microsoft\Internet Explorer\Feeds'; ValueName = 'DisableEnclosureDownload'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.58.2';   Name = 'RSS Feeds: Turn on Basic authentication (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Internet Explorer\Feeds'; ValueName = 'AllowBasicAuthInClear'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.59.3';   Name = 'Search: Allow indexing of encrypted files (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Windows Search'; ValueName = 'AllowIndexingEncryptedStoresOrItems'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.76.2.1'; Name = 'Configure Windows Defender SmartScreen (Enabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'EnableSmartScreen'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.76.2.1'; Name = 'Configure Windows Defender SmartScreen level (Block)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\System'; ValueName = 'ShellSmartScreenLevel'; Type = 'String'; EnableVal = 'Block' },
    @{ RuleID = '18.10.80.2';   Name = 'Allow Windows Ink Workspace (On, disallow above lock = 1)'; Key = 'HKLM\Software\Policies\Microsoft\WindowsInkWorkspace'; ValueName = 'AllowWindowsInkWorkspace'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.81.1';   Name = 'Windows Installer: Allow user control over installs (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Installer'; ValueName = 'EnableUserControl'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.81.2';   Name = 'Windows Installer: Always install with elevated privileges (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\Installer'; ValueName = 'AlwaysInstallElevated'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.82.1';   Name = 'Sign-in: MPR notifications for the system (Disabled)'; Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; ValueName = 'EnableMPRNotifications'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.89.1.1'; Name = 'WinRM Client: Allow Basic authentication (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WinRM\Client'; ValueName = 'AllowBasic'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.89.1.2'; Name = 'WinRM Client: Allow unencrypted traffic (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WinRM\Client'; ValueName = 'AllowUnencryptedTraffic'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.89.1.3'; Name = 'WinRM Client: Disallow Digest authentication'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WinRM\Client'; ValueName = 'AllowDigest'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.89.2.1'; Name = 'WinRM Service: Allow Basic authentication (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WinRM\Service'; ValueName = 'AllowBasic'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.89.2.3'; Name = 'WinRM Service: Allow unencrypted traffic (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WinRM\Service'; ValueName = 'AllowUnencryptedTraffic'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.89.2.4'; Name = 'WinRM Service: Disallow WinRM from storing RunAs credentials'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WinRM\Service'; ValueName = 'DisableRunAs'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.92.2.1'; Name = 'Defender Security Center: Prevent users from modifying Exploit Protection'; Key = 'HKLM\Software\Policies\Microsoft\Windows Defender Security Center\App and Browser protection'; ValueName = 'DisallowExploitProtectionOverride'; Type = 'DWord'; EnableVal = 1 },

    # --- Section 18.10.93: Windows Update ---
    @{ RuleID = '18.10.93.1.1'; Name = 'Windows Update: No auto-restart with logged on users (Disabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU'; ValueName = 'NoAutoRebootWithLoggedOnUsers'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.93.2.1'; Name = 'Windows Update: Configure Automatic Updates (Enabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU'; ValueName = 'NoAutoUpdate'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.93.2.1'; Name = 'Windows Update: Auto-download and schedule install (4)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU'; ValueName = 'AUOptions'; Type = 'DWord'; EnableVal = 4 },
    @{ RuleID = '18.10.93.2.2'; Name = 'Windows Update: Scheduled install day (Every day = 0)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU'; ValueName = 'ScheduledInstallDay'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.93.4.1'; Name = 'Windows Update: Manage preview builds (Enabled policy)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate'; ValueName = 'ManagePreviewBuilds'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.93.4.1'; Name = 'Windows Update: Disable preview builds (0)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate'; ValueName = 'ManagePreviewBuildsPolicyValue'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '18.10.93.4.2'; Name = 'Windows Update: Defer Feature Updates (Enabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate'; ValueName = 'DeferFeatureUpdates'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.93.4.2'; Name = 'Windows Update: Defer Feature Updates period (180 days)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate'; ValueName = 'DeferFeatureUpdatesPeriodInDays'; Type = 'DWord'; EnableVal = 180 },
    @{ RuleID = '18.10.93.4.3'; Name = 'Windows Update: Defer Quality Updates (Enabled)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate'; ValueName = 'DeferQualityUpdates'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.93.4.3'; Name = 'Windows Update: Defer Quality Updates period (0 days)'; Key = 'HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate'; ValueName = 'DeferQualityUpdatesPeriodInDays'; Type = 'DWord'; EnableVal = 0 },

    # --- Section 19: User Configuration (8 Failed CIS L1 Checks) ---
    @{ RuleID = '19.5.1.1';  Name = 'User: Turn off toast notifications on lock screen'; Key = 'HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications'; ValueName = 'NoToastApplicationNotificationOnLockScreen'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '19.7.5.1';  Name = 'User: Preserve zone information in file attachments'; Key = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments'; ValueName = 'SaveZoneInformation'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '19.7.5.2';  Name = 'User: Notify antivirus programs when opening attachments'; Key = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments'; ValueName = 'ScanWithAntiVirus'; Type = 'DWord'; EnableVal = 3 },
    @{ RuleID = '19.7.8.1';  Name = 'User: Configure Windows spotlight on lock screen (Disabled = 2)'; Key = 'HKCU\Software\Policies\Microsoft\Windows\CloudContent'; ValueName = 'ConfigureWindowsSpotlight'; Type = 'DWord'; EnableVal = 2 },
    @{ RuleID = '19.7.8.2';  Name = 'User: Do not suggest third-party content in Windows spotlight'; Key = 'HKCU\Software\Policies\Microsoft\Windows\CloudContent'; ValueName = 'DisableThirdPartySuggestions'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '19.7.8.5';  Name = 'User: Turn off Spotlight collection on Desktop'; Key = 'HKCU\Software\Policies\Microsoft\Windows\CloudContent'; ValueName = 'DisableSpotlightCollectionOnDesktop'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '19.7.26.1'; Name = 'User: Prevent users from sharing files within their profile'; Key = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; ValueName = 'NoInplaceSharing'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '19.7.44.1'; Name = 'User: Always install with elevated privileges (Disabled)'; Key = 'HKCU\Software\Policies\Microsoft\Windows\Installer'; ValueName = 'AlwaysInstallElevated'; Type = 'DWord'; EnableVal = 0 }
)

# Section 9: Windows Firewall Logging & Optional Profile Enforcement + RDP Safeguards
$FirewallLoggingPolicies = @(
    @{ RuleID = '9.1.4'; Name = 'Domain Firewall: Log File Path'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'; ValueName = 'LogFilePath'; Type = 'ExpandString'; EnableVal = '%SystemRoot%\System32\logfiles\firewall\domainfw.log' },
    @{ RuleID = '9.1.5'; Name = 'Domain Firewall: Log File Size (16 MB)'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'; ValueName = 'LogFileSize'; Type = 'DWord'; EnableVal = 16384 },
    @{ RuleID = '9.1.6'; Name = 'Domain Firewall: Log Dropped Packets'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'; ValueName = 'LogDroppedPackets'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '9.1.7'; Name = 'Domain Firewall: Log Successful Connections'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'; ValueName = 'LogSuccessfulConnections'; Type = 'DWord'; EnableVal = 1 },

    @{ RuleID = '9.2.4'; Name = 'Private Firewall: Log File Path'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging'; ValueName = 'LogFilePath'; Type = 'ExpandString'; EnableVal = '%SystemRoot%\System32\logfiles\firewall\privatefw.log' },
    @{ RuleID = '9.2.5'; Name = 'Private Firewall: Log File Size (16 MB)'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging'; ValueName = 'LogFileSize'; Type = 'DWord'; EnableVal = 16384 },
    @{ RuleID = '9.2.6'; Name = 'Private Firewall: Log Dropped Packets'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging'; ValueName = 'LogDroppedPackets'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '9.2.7'; Name = 'Private Firewall: Log Successful Connections'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging'; ValueName = 'LogSuccessfulConnections'; Type = 'DWord'; EnableVal = 1 },

    @{ RuleID = '9.3.6'; Name = 'Public Firewall: Log File Path'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging'; ValueName = 'LogFilePath'; Type = 'ExpandString'; EnableVal = '%SystemRoot%\System32\logfiles\firewall\publicfw.log' },
    @{ RuleID = '9.3.7'; Name = 'Public Firewall: Log File Size (16 MB)'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging'; ValueName = 'LogFileSize'; Type = 'DWord'; EnableVal = 16384 },
    @{ RuleID = '9.3.8'; Name = 'Public Firewall: Log Dropped Packets'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging'; ValueName = 'LogDroppedPackets'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '9.3.9'; Name = 'Public Firewall: Log Successful Connections'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging'; ValueName = 'LogSuccessfulConnections'; Type = 'DWord'; EnableVal = 1 }
)

$FirewallProfilePolicies = @(
    @{ RuleID = '9.1.1'; Name = 'Domain Firewall: State (On)'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile'; ValueName = 'EnableFirewall'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '9.1.2'; Name = 'Domain Firewall: Default Inbound Action (Block)'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile'; ValueName = 'DefaultInboundAction'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '9.1.3'; Name = 'Domain Firewall: Disable Notifications'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile'; ValueName = 'DisableNotifications'; Type = 'DWord'; EnableVal = 1 },

    @{ RuleID = '9.2.1'; Name = 'Private Firewall: State (On)'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile'; ValueName = 'EnableFirewall'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '9.2.2'; Name = 'Private Firewall: Default Inbound Action (Block)'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile'; ValueName = 'DefaultInboundAction'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '9.2.3'; Name = 'Private Firewall: Disable Notifications'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile'; ValueName = 'DisableNotifications'; Type = 'DWord'; EnableVal = 1 },

    @{ RuleID = '9.3.1'; Name = 'Public Firewall: State (On)'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile'; ValueName = 'EnableFirewall'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '9.3.2'; Name = 'Public Firewall: Default Inbound Action (Block)'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile'; ValueName = 'DefaultInboundAction'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '9.3.3'; Name = 'Public Firewall: Disable Notifications'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile'; ValueName = 'DisableNotifications'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '9.3.4'; Name = 'Public Firewall: Disallow Local Firewall Rules'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile'; ValueName = 'AllowLocalPolicyMerge'; Type = 'DWord'; EnableVal = 0 },
    @{ RuleID = '9.3.5'; Name = 'Public Firewall: Disallow Local IPsec Rules'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile'; ValueName = 'AllowLocalIPsecPolicyMerge'; Type = 'DWord'; EnableVal = 0 },

    # Explicit Inbound RDP Allow Rules to prevent lockout when DefaultInboundAction=1
    @{ RuleID = 'RDP-SAFEGUARD'; Name = 'RDP Safeguard: Allow Inbound TCP 3389'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules'; ValueName = 'CIS-Safeguard-RDP-TCP'; Type = 'String'; EnableVal = 'v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=CIS Safeguard Allow RDP TCP|' },
    @{ RuleID = 'RDP-SAFEGUARD'; Name = 'RDP Safeguard: Allow Inbound UDP 3389'; Key = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules'; ValueName = 'CIS-Safeguard-RDP-UDP'; Type = 'String'; EnableVal = 'v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=3389|Name=CIS Safeguard Allow RDP UDP|' }
)

# Optional Microsoft Defender ASR Rules (CIS 18.10.43.6.1.2 — 12 Canonical GUIDs)
$AsrState = if ($AsrAuditOnly) { '2' } else { '1' }
$AsrRules = @(
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block executable content from email client and webmail'; GUID = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block all Office applications from creating child processes'; GUID = 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block Office applications from creating executable content'; GUID = '3B576869-A4EC-4529-8536-B80A7769E899' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block Office applications from injecting code into other processes'; GUID = '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block JS/VBS from launching downloaded executable content'; GUID = 'D3E037E1-3EB8-44C8-A917-57927947596D' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block execution of potentially obfuscated scripts'; GUID = '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block credential stealing from Windows LSASS'; GUID = '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block untrusted and unsigned processes that run from USB'; GUID = 'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block Office communication app from creating child processes'; GUID = '26190899-1602-49E8-8B27-EB1D0A1CE869' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block Adobe Reader from creating child processes'; GUID = '7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block persistence through WMI event subscription'; GUID = 'E6DB77E5-3DF2-4CF1-B95A-636979351E5B' },
    @{ RuleID = '18.10.43.6.1.2'; Name = 'ASR: Block abuse of exploited vulnerable signed drivers'; GUID = '56A863A9-875E-4185-98A7-B882C64B5CE5' }
)

# Canonical Section 17 Advanced Audit Policy Subcategories (27 CIS rules)
$AuditSubcategories = @(
    @{ RuleID = '17.1.1'; Name = 'Audit Credential Validation';        Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.2.1'; Name = 'Audit Application Group Management'; Guid = '{0CCE9239-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.2.5'; Name = 'Audit Security Group Management';    Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.2.6'; Name = 'Audit User Account Management';      Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.3.1'; Name = 'Audit PNP Activity';                 Guid = '{0CCE9248-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.3.2'; Name = 'Audit Process Creation';             Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.5.1'; Name = 'Audit Account Lockout';              Guid = '{0CCE9217-69AE-11D9-BED3-505054503030}'; Inclusion = 'Failure';             Value = 2; S = 'disable'; F = 'enable' },
    @{ RuleID = '17.5.2'; Name = 'Audit Group Membership';             Guid = '{0CCE9249-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.5.3'; Name = 'Audit Logoff';                       Guid = '{0CCE9216-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.5.4'; Name = 'Audit Logon';                        Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.5.5'; Name = 'Audit Other Logon/Logoff Events';    Guid = '{0CCE921C-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.5.6'; Name = 'Audit Special Logon';                Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.6.1'; Name = 'Audit Detailed File Share';          Guid = '{0CCE9244-69AE-11D9-BED3-505054503030}'; Inclusion = 'Failure';             Value = 2; S = 'disable'; F = 'enable' },
    @{ RuleID = '17.6.2'; Name = 'Audit File Share';                   Guid = '{0CCE9224-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.6.3'; Name = 'Audit Other Object Access Events';   Guid = '{0CCE9227-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.6.4'; Name = 'Audit Removable Storage';            Guid = '{0CCE9245-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.7.1'; Name = 'Audit Audit Policy Change';          Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.7.2'; Name = 'Audit Authentication Policy Change'; Guid = '{0CCE9230-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.7.3'; Name = 'Audit Authorization Policy Change';  Guid = '{0CCE9231-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.7.4'; Name = 'Audit MPSSVC Rule-Level Policy';     Guid = '{0CCE9232-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.7.5'; Name = 'Audit Other Policy Change Events';   Guid = '{0CCE9234-69AE-11D9-BED3-505054503030}'; Inclusion = 'Failure';             Value = 2; S = 'disable'; F = 'enable' },
    @{ RuleID = '17.8.1'; Name = 'Audit Sensitive Privilege Use';      Guid = '{0CCE9228-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.9.1'; Name = 'Audit IPsec Driver';                 Guid = '{0CCE9213-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.9.2'; Name = 'Audit Other System Events';          Guid = '{0CCE9214-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' },
    @{ RuleID = '17.9.3'; Name = 'Audit Security State Change';        Guid = '{0CCE9210-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.9.4'; Name = 'Audit Security System Extension';    Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             Value = 1; S = 'enable';  F = 'disable' },
    @{ RuleID = '17.9.5'; Name = 'Audit System Integrity';             Guid = '{0CCE9212-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; Value = 3; S = 'enable';  F = 'enable' }
)

# Optional strict RDP prompt policies (excluded by default to preserve RDP SSO & pass-through)
$RdpSsoRestrictivePolicies = @(
    @{ RuleID = '18.10.57.2.2';   Name = 'RDS: Do not allow passwords to be saved'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'DisablePasswordSaving'; Type = 'DWord'; EnableVal = 1 },
    @{ RuleID = '18.10.57.3.9.1'; Name = 'RDS: Always prompt for password upon connection'; Key = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'; ValueName = 'fPromptForPassword'; Type = 'DWord'; EnableVal = 1 }
)

# Build the final active registry policy list
$ActivePolicies = [System.Collections.Generic.List[hashtable]]::new()
foreach ($p in $CISRegistryPolicies) { $ActivePolicies.Add($p) }
foreach ($p in $FirewallLoggingPolicies) { $ActivePolicies.Add($p) }
if (-not $SkipFirewallProfiles) {
    foreach ($p in $FirewallProfilePolicies) { $ActivePolicies.Add($p) }
}
if ($IncludeStrictRdpPrompt) {
    foreach ($p in $RdpSsoRestrictivePolicies) { $ActivePolicies.Add($p) }
}
if ($IncludeAsrRules) {
    foreach ($r in $AsrRules) {
        $ActivePolicies.Add(@{
            RuleID    = $r.RuleID
            Name      = "$($r.Name) (State=$AsrState)"
            Key       = 'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
            ValueName = $r.GUID
            Type      = 'String'
            EnableVal = $AsrState
        })
    }
}

# ==============================================================================
# HELPER FUNCTIONS
# ==============================================================================
function Invoke-WithRetry {
    param (
        [Parameter(Mandatory = $true)][scriptblock]$ScriptBlock,
        [int]$MaxAttempts = 5,
        [int]$InitialDelayMs = 250
    )
    $DelayMs = $InitialDelayMs
    for ($Attempt = 1; $Attempt -le $MaxAttempts; $Attempt++) {
        try {
            return & $ScriptBlock
        } catch {
            if ($Attempt -eq $MaxAttempts) { throw }
            Start-Sleep -Milliseconds $DelayMs
            $DelayMs = [Math]::Min($DelayMs * 2, 4000)
        }
    }
}

function Convert-ToPSRegistryPath {
    param ([string]$Key)
    return ($Key -replace '^HKLM\\', 'HKLM:\' -replace '^HKCU\\', 'HKCU:\')
}

function Get-DeterministicGuid {
    param ([Parameter(Mandatory = $true)][string]$Seed)
    $Sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $Bytes = $Sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Seed))
        $GuidBytes = New-Object byte[] 16
        [Array]::Copy($Bytes, 0, $GuidBytes, 0, 16)
        return ([Guid]::new($GuidBytes)).ToString('B').ToUpperInvariant()
    } finally {
        $Sha.Dispose()
    }
}

function Convert-PolicyTypeToRegXml {
    param ([Parameter(Mandatory = $true)][string]$PolicyType)
    switch ($PolicyType) {
        'DWord'        { return @{ RegType = 'REG_DWORD';     Image = '12'; DisplayDecimal = '1' } }
        'ExpandString' { return @{ RegType = 'REG_EXPAND_SZ'; Image = '11'; DisplayDecimal = '0' } }
        'String'       { return @{ RegType = 'REG_SZ';        Image = '11'; DisplayDecimal = '0' } }
        default        { return @{ RegType = 'REG_SZ';        Image = '11'; DisplayDecimal = '0' } }
    }
}

function New-GppRegistryXmlDocument {
    param (
        [Parameter(Mandatory = $true)][ValidateSet('Machine', 'User')][string]$Scope,
        [Parameter(Mandatory = $true)][System.Collections.IEnumerable]$Policies,
        [string]$ChangedTimestamp = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    )

    $HivePrefix = if ($Scope -eq 'Machine') { 'HKLM\' } else { 'HKCU\' }
    $HiveName   = if ($Scope -eq 'Machine') { 'HKEY_LOCAL_MACHINE' } else { 'HKEY_CURRENT_USER' }

    $Sb = [System.Text.StringBuilder]::new()
    [void]$Sb.AppendLine('<?xml version="1.0" encoding="utf-8"?>')
    [void]$Sb.AppendLine('<RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">')

    $ItemCount = 0
    foreach ($Policy in $Policies) {
        if (-not $Policy.Key.StartsWith($HivePrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        $SubKey   = $Policy.Key.Substring($HivePrefix.Length)
        $TypeInfo = Convert-PolicyTypeToRegXml -PolicyType $Policy.Type
        $RawValue = if ($TypeInfo.RegType -eq 'REG_DWORD') {
            ([uint32]$Policy.EnableVal).ToString('X8')
        } else {
            [string]$Policy.EnableVal
        }

        $Label = "CIS $($Policy.RuleID) - $($Policy.Name)"
        $Uid   = Get-DeterministicGuid -Seed "$HiveName|$SubKey|$($Policy.ValueName)"

        $EscLabel = [System.Security.SecurityElement]::Escape($Label)
        $EscKey   = [System.Security.SecurityElement]::Escape($SubKey)
        $EscName  = [System.Security.SecurityElement]::Escape([string]$Policy.ValueName)
        $EscVal   = [System.Security.SecurityElement]::Escape($RawValue)

        [void]$Sb.AppendLine("  <Registry clsid=`"{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}`" name=`"$EscLabel`" status=`"$EscLabel`" image=`"$($TypeInfo.Image)`" changed=`"$ChangedTimestamp`" uid=`"$Uid`">")
        [void]$Sb.AppendLine("    <Properties action=`"U`" displayDecimal=`"$($TypeInfo.DisplayDecimal)`" default=`"0`" hive=`"$HiveName`" key=`"$EscKey`" name=`"$EscName`" type=`"$($TypeInfo.RegType)`" value=`"$EscVal`"/>")
        [void]$Sb.AppendLine('  </Registry>')
        $ItemCount++
    }

    [void]$Sb.AppendLine('</RegistrySettings>')
    $XmlText = $Sb.ToString()

    # Validate XML well-formedness before returning
    [void][xml]$XmlText
    return @{ Content = $XmlText; ItemCount = $ItemCount }
}

function Set-GpoRegistryXml {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)][string]$SysvolBase,
        [Parameter(Mandatory = $true)][System.Collections.IEnumerable]$Policies,
        [string]$ExportBackupPath
    )

    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $MachDir   = "$SysvolBase\Machine\Preferences\Registry"
    $UserDir   = "$SysvolBase\User\Preferences\Registry"
    $MachFile  = "$MachDir\Registry.xml"
    $UserFile  = "$UserDir\Registry.xml"

    $MachXml = New-GppRegistryXmlDocument -Scope 'Machine' -Policies $Policies
    if ($PSCmdlet.ShouldProcess($MachFile, "Write GPP Machine Registry.xml ($($MachXml.ItemCount) items)")) {
        if (-not (Test-Path -LiteralPath $MachDir)) { New-Item -ItemType Directory -Path $MachDir -Force | Out-Null }
        Invoke-WithRetry -ScriptBlock {
            [System.IO.File]::WriteAllText($MachFile, $MachXml.Content, $Utf8NoBom)
        }
        Write-Log "Wrote Machine Registry.xml ($($MachXml.ItemCount) items) to $MachFile" -Level OK
    }

    $UserXml = New-GppRegistryXmlDocument -Scope 'User' -Policies $Policies
    if ($PSCmdlet.ShouldProcess($UserFile, "Write GPP User Registry.xml ($($UserXml.ItemCount) items)")) {
        if (-not (Test-Path -LiteralPath $UserDir)) { New-Item -ItemType Directory -Path $UserDir -Force | Out-Null }
        Invoke-WithRetry -ScriptBlock {
            [System.IO.File]::WriteAllText($UserFile, $UserXml.Content, $Utf8NoBom)
        }
        Write-Log "Wrote User Registry.xml ($($UserXml.ItemCount) items) to $UserFile" -Level OK
    }

    if ($ExportBackupPath -and $PSCmdlet.ShouldProcess($ExportBackupPath, 'Export copies of Machine/User Registry.xml')) {
        $MachBackupDir = Join-Path $ExportBackupPath 'Machine\Preferences\Registry'
        $UserBackupDir = Join-Path $ExportBackupPath 'User\Preferences\Registry'
        if (-not (Test-Path -LiteralPath $MachBackupDir)) { New-Item -ItemType Directory -Path $MachBackupDir -Force | Out-Null }
        if (-not (Test-Path -LiteralPath $UserBackupDir)) { New-Item -ItemType Directory -Path $UserBackupDir -Force | Out-Null }
        [System.IO.File]::WriteAllText((Join-Path $MachBackupDir 'Registry.xml'), $MachXml.Content, $Utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $UserBackupDir 'Registry.xml'), $UserXml.Content, $Utf8NoBom)
    }
}

function Remove-GpoRegistryXml {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)][string]$SysvolBase
    )

    foreach ($Scope in @('Machine', 'User')) {
        $RegDir  = "$SysvolBase\$Scope\Preferences\Registry"
        $XmlFile = "$RegDir\Registry.xml"
        if (Test-Path -LiteralPath $XmlFile) {
            if ($PSCmdlet.ShouldProcess($XmlFile, "Remove GPP $Scope Registry.xml from SYSVOL")) {
                Remove-Item -LiteralPath $XmlFile -Force
                Write-Log "Removed $XmlFile" -Level OK
            }
        }
        if ((Test-Path -LiteralPath $RegDir) -and (@(Get-ChildItem -LiteralPath $RegDir -Force).Count -eq 0)) {
            if ($PSCmdlet.ShouldProcess($RegDir, "Remove empty GPP $Scope Registry directory")) {
                Remove-Item -LiteralPath $RegDir -Force -Recurse
            }
        }
    }
}

# Adds/removes [{CSE}{tool}] entries and writes the list back sorted by CSE GUID
# (Group Policy stops at the first out-of-order GUID). Aligned with CIS-Benchmark-Remediation-7-V.
function Update-GpoExtensionList {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)][string]$GpoAdPath,
        [Parameter(Mandatory = $true)][ValidateSet('gPCMachineExtensionNames', 'gPCUserExtensionNames')][string]$Attribute,
        [string[]]$Add    = @(),
        [string[]]$Remove = @()
    )

    $Current = [string](Get-ADObject -Identity $GpoAdPath -Properties $Attribute).$Attribute
    $Text    = $Current
    foreach ($R in $Remove) {
        if ($R) { $Text = $Text.Replace($R, '') }
    }

    # Merge by CSE GUID (first GUID in each [...] group); tool GUIDs are de-duplicated and sorted
    $Map = @{}
    foreach ($Entry in (@([regex]::Matches($Text, '\[[^\]]*\]') | ForEach-Object { $_.Value }) + $Add)) {
        if ([string]::IsNullOrWhiteSpace($Entry)) { continue }
        $Guids = @([regex]::Matches($Entry, '\{[0-9A-Fa-f-]{36}\}') | ForEach-Object { $_.Value.ToUpperInvariant() })
        if ($Guids.Count -lt 1) { continue }
        if (-not $Map.ContainsKey($Guids[0])) {
            $Map[$Guids[0]] = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
        }
        foreach ($T in ($Guids | Select-Object -Skip 1)) {
            [void]$Map[$Guids[0]].Add($T)
        }
    }

    [string[]]$Cses = @($Map.Keys)
    [System.Array]::Sort($Cses, [System.StringComparer]::Ordinal)
    $New = -join @(foreach ($C in $Cses) { '[' + $C + (-join @($Map[$C])) + ']' })

    if ($New -ne $Current) {
        if ($PSCmdlet.ShouldProcess($GpoAdPath, "Update $Attribute -> $New")) {
            if ($New) {
                Set-ADObject -Identity $GpoAdPath -Replace @{ $Attribute = $New }
            } else {
                Set-ADObject -Identity $GpoAdPath -Clear $Attribute
            }
            Write-Log "Updated $Attribute = $New" -Level OK
        }
    } else {
        Write-Log "$Attribute already up-to-date and sorted." -Level SKIP
    }
}

function Set-GpoPolicyValue {
    param ([hashtable]$Policy)
    Invoke-WithRetry -ScriptBlock {
        Set-GPRegistryValue -Name $GPOName -Domain $DomainName -Key $Policy.Key -ValueName $Policy.ValueName -Type $Policy.Type -Value $Policy.EnableVal -ErrorAction Stop | Out-Null
    }
}

function Remove-GpoPolicyValue {
    param ([hashtable]$Policy)
    Invoke-WithRetry -ScriptBlock {
        Remove-GPRegistryValue -Name $GPOName -Domain $DomainName -Key $Policy.Key -ValueName $Policy.ValueName -ErrorAction SilentlyContinue | Out-Null
    }
}

function Set-LocalPolicyValue {
    param ([hashtable]$Policy)
    $PSPath = Convert-ToPSRegistryPath -Key $Policy.Key
    if (-not (Test-Path -LiteralPath $PSPath)) {
        New-Item -Path $PSPath -Force | Out-Null
    }
    New-ItemProperty -Path $PSPath -Name $Policy.ValueName -PropertyType $Policy.Type -Value $Policy.EnableVal -Force | Out-Null
}

function Remove-LocalPolicyValue {
    param ([hashtable]$Policy)
    $PSPath = Convert-ToPSRegistryPath -Key $Policy.Key
    if (Test-Path -LiteralPath $PSPath) {
        Remove-ItemProperty -Path $PSPath -Name $Policy.ValueName -ErrorAction SilentlyContinue
    }
}

function Get-AuditCsvContent {
    $Lines = [System.Collections.Generic.List[string]]::new()
    $Lines.Add('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')
    foreach ($Sub in $AuditSubcategories) {
        $Lines.Add(",System,$($Sub.Name),$($Sub.Guid),$($Sub.Inclusion),,$($Sub.Value)")
    }
    return (($Lines -join "`r`n") + "`r`n")
}

function Get-GptTmplEnableContent {
    # CIS 2.2.22: Guests (*S-1-5-32-546) + Local account and member of Administrators group (*S-1-5-114)
    # CIS 2.2.27: Guests (*S-1-5-32-546) + Local account (*S-1-5-113)
    $DenyNetwork = '*S-1-5-32-546'
    $DenyRdp     = '*S-1-5-32-546'
    if ($IncludeStrictLocalAdminDeny) {
        $DenyNetwork = '*S-1-5-32-546,*S-1-5-114'
        $DenyRdp     = '*S-1-5-32-546,*S-1-5-113'
    }

    $SystemAccess = [System.Collections.Generic.List[string]]::new()
    $SystemAccess.Add('[System Access]')
    if (-not $SkipAccountRename) {
        $SystemAccess.Add("NewAdministratorName = `"$NewAdminName`"")
        $SystemAccess.Add("NewGuestName = `"$NewGuestName`"")
    }
    if ($IncludePasswordPolicy) {
        $SystemAccess.Add('MinimumPasswordLength = 14')
        $SystemAccess.Add('PasswordComplexity = 1')
        $SystemAccess.Add('PasswordHistorySize = 24')
        $SystemAccess.Add('MaximumPasswordAge = 365')
        $SystemAccess.Add('MinimumPasswordAge = 1')
        $SystemAccess.Add('LockoutBadCount = 5')
        $SystemAccess.Add('ResetLockoutCount = 15')
        $SystemAccess.Add('LockoutDuration = 15')
    }

    $Block = @(
        '[Unicode]'
        'Unicode=yes'
        '[Version]'
        'signature="$CHICAGO$"'
        'Revision=1'
    ) + $SystemAccess + @(
        '[Privilege Rights]'
        'SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11'
        'SeInteractiveLogonRight = *S-1-5-32-544'
        'SeBackupPrivilege = *S-1-5-32-544'
        'SeRestorePrivilege = *S-1-5-32-544'
        'SeShutdownPrivilege = *S-1-5-32-544'
        'SeDebugPrivilege = *S-1-5-32-544'
        'SeAuditPrivilege = *S-1-5-19,*S-1-5-20'
        'SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6'
        "SeDenyNetworkLogonRight = $DenyNetwork"
        'SeDenyBatchLogonRight = *S-1-5-32-546'
        'SeDenyServiceLogonRight = *S-1-5-32-546'
        'SeDenyInteractiveLogonRight = *S-1-5-32-546'
        "SeDenyRemoteInteractiveLogonRight = $DenyRdp"
    )
    return ($Block -join "`r`n")
}

function Get-GptTmplRollbackContent {
    return @(
        '[Unicode]'
        'Unicode=yes'
        '[Version]'
        'signature="$CHICAGO$"'
        'Revision=1'
        '[System Access]'
        'NewAdministratorName = "Administrator"'
        'NewGuestName = "Guest"'
        '[Privilege Rights]'
        'SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11,*S-1-5-32-545,*S-1-5-32-551'
        'SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545,*S-1-5-32-551'
        'SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551'
        'SeRestorePrivilege = *S-1-5-32-544,*S-1-5-32-551'
        'SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-551'
        'SeAuditPrivilege = *S-1-5-19,*S-1-5-20'
        'SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6'
        'SeDenyNetworkLogonRight ='
        'SeDenyBatchLogonRight ='
        'SeDenyServiceLogonRight ='
        'SeDenyInteractiveLogonRight ='
        'SeDenyRemoteInteractiveLogonRight ='
    ) -join "`r`n"
}

function Set-GpoClientSideExtensions {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)][string]$GpoGuidBrace,
        [Parameter(Mandatory = $true)][bool]$IncludeSecurityAndAudit,
        [Parameter(Mandatory = $true)][bool]$IncludeGppRegistry
    )
    $DomainObj = Get-ADDomain -Identity $DomainName
    $GpoDN     = "CN=$GpoGuidBrace,CN=Policies,CN=System,$($DomainObj.DistinguishedName)"

    $MachAdd    = [System.Collections.Generic.List[string]]::new()
    $MachRemove = [System.Collections.Generic.List[string]]::new()
    $UserAdd    = [System.Collections.Generic.List[string]]::new()
    $UserRemove = [System.Collections.Generic.List[string]]::new()

    # Always strip the invalid legacy entry
    $MachRemove.Add($script:BadLegacyCseEntry)
    $UserRemove.Add($script:BadLegacyCseEntry)

    # Registry Policy CSE
    $MachAdd.Add($script:RegPolCseEntry)
    $UserAdd.Add($script:RegPolCseEntry)

    if ($IncludeSecurityAndAudit) {
        $MachAdd.Add($script:SecEditCseEntry)
        $MachAdd.Add($script:AuditCseEntry)
    } else {
        $MachRemove.Add($script:SecEditCseEntry)
        $MachRemove.Add($script:AuditCseEntry)
    }

    if ($IncludeGppRegistry) {
        foreach ($E in $script:GppRegistryEntries) {
            $MachAdd.Add($E)
            $UserAdd.Add($E)
        }
    } else {
        foreach ($E in $script:GppRegistryEntries) {
            $MachRemove.Add($E)
            $UserRemove.Add($E)
        }
    }

    Update-GpoExtensionList -GpoAdPath $GpoDN -Attribute 'gPCMachineExtensionNames' -Add $MachAdd.ToArray() -Remove $MachRemove.ToArray()
    Update-GpoExtensionList -GpoAdPath $GpoDN -Attribute 'gPCUserExtensionNames'    -Add $UserAdd.ToArray() -Remove $UserRemove.ToArray()
}

function Update-GpoVersionSync {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)][string]$GptIniPath,
        [Parameter(Mandatory = $true)][string]$GpoGuidBrace,
        [Parameter(Mandatory = $true)][string]$DisplayName
    )
    $DomainObj = Get-ADDomain -Identity $DomainName
    $GpoDN     = "CN=$GpoGuidBrace,CN=Policies,CN=System,$($DomainObj.DistinguishedName)"

    [int]$SysvolVersion = 0
    if (Test-Path -LiteralPath $GptIniPath) {
        foreach ($Line in (Get-Content -LiteralPath $GptIniPath -ErrorAction SilentlyContinue)) {
            if ($Line -match '^\s*Version\s*=\s*(\d+)') {
                $SysvolVersion = [int]$Matches[1]
                break
            }
        }
    }

    [int]$AdVersion = 0
    $AdGpo = Get-ADObject -Identity $GpoDN -Properties versionNumber -ErrorAction SilentlyContinue
    if ($null -ne $AdGpo -and $null -ne $AdGpo.versionNumber) {
        $AdVersion = [int]$AdGpo.versionNumber
    }

    # Always heal AD/SYSVOL version mismatch by incrementing from the higher value (+0x00010001)
    $BaseVersion = [Math]::Max($SysvolVersion, $AdVersion)
    $NewVersion  = $BaseVersion + 65537
    $IniContent  = "[General]`r`nVersion=$NewVersion`r`ndisplayName=$DisplayName`r`n"

    if ($PSCmdlet.ShouldProcess($GptIniPath, "Sync GPO version (AD=$AdVersion, SYSVOL=$SysvolVersion) -> $NewVersion")) {
        [System.IO.File]::WriteAllText($GptIniPath, $IniContent, [System.Text.Encoding]::ASCII)
        Set-ADObject -Identity $GpoDN -Replace @{ versionNumber = $NewVersion }
        Write-Log "Synced GPO version (AD=$AdVersion, SYSVOL=$SysvolVersion) -> $NewVersion (gpt.ini + AD versionNumber)" -Level OK
    }
}

function Test-CseGuidOrdering {
    param ([string]$ExtensionValue)
    if ([string]::IsNullOrWhiteSpace($ExtensionValue)) { return $true }
    $Cses = @([regex]::Matches($ExtensionValue, '\[(\{[0-9A-Fa-f-]{36}\})') | ForEach-Object { $_.Groups[1].Value.ToUpperInvariant() })
    for ($i = 1; $i -lt $Cses.Count; $i++) {
        if ([System.StringComparer]::Ordinal.Compare($Cses[$i - 1], $Cses[$i]) -gt 0) {
            return $false
        }
    }
    return $true
}

function Test-GpoDeploymentHealth {
    param (
        [Parameter(Mandatory = $true)][string]$GpoGuidBrace,
        [Parameter(Mandatory = $true)][string]$SysvolBase,
        [Parameter(Mandatory = $true)][string]$GptIniPath,
        [Parameter(Mandatory = $true)][string]$AuditCsvPath,
        [Parameter(Mandatory = $true)][string]$GptTmplPath
    )
    Write-Log '--- Post-Deployment GPO Health Verification ---' -Level INFO
    $DomainObj = Get-ADDomain -Identity $DomainName
    $GpoDN     = "CN=$GpoGuidBrace,CN=Policies,CN=System,$($DomainObj.DistinguishedName)"
    $AdGpo     = Get-ADObject -Identity $GpoDN -Properties gPCMachineExtensionNames, gPCUserExtensionNames, versionNumber

    $MachineExt = [string]$AdGpo.gPCMachineExtensionNames
    $UserExt    = [string]$AdGpo.gPCUserExtensionNames

    # 1. Verify GPP Registry Preferences CSEs match valid XML files for both Machine and User
    foreach ($Check in @(
        @{ Label = 'Machine'; Ext = $MachineExt; Path = "$SysvolBase\Machine\Preferences\Registry\Registry.xml" },
        @{ Label = 'User';    Ext = $UserExt;    Path = "$SysvolBase\User\Preferences\Registry\Registry.xml" }
    )) {
        if ($Check.Ext.Contains('{B087BE9D-ED37-454F-AF9C-04291E351182}')) {
            if (-not (Test-Path -LiteralPath $Check.Path) -or (Get-Item -LiteralPath $Check.Path).Length -eq 0) {
                Write-Log "[HEALTH FAIL] $($Check.Label) GPP Registry CSE registered but missing/empty $($Check.Path)!" -Level ERROR
                $script:Stats.Failed++
            } else {
                try {
                    [void][xml](Get-Content -LiteralPath $Check.Path -Raw -Encoding UTF8)
                    Write-Log "[HEALTH PASS] $($Check.Label) GPP Registry.xml exists and is valid XML ($($Check.Path))." -Level OK
                } catch {
                    Write-Log "[HEALTH FAIL] $($Check.Label) GPP Registry.xml failed XML validation: $_" -Level ERROR
                    $script:Stats.Failed++
                }
            }
        }
        if ($Check.Ext.Contains('{CAB54552-DEEA-4691-817E-ED4A4D3FED80}')) {
            Write-Log "[HEALTH FAIL] $($Check.Label) extension list still contains invalid legacy CSE entry!" -Level ERROR
            $script:Stats.Failed++
        }
        if (-not (Test-CseGuidOrdering -ExtensionValue $Check.Ext)) {
            Write-Log "[HEALTH FAIL] $($Check.Label) CSE GUIDs are NOT sorted ordinally!" -Level ERROR
            $script:Stats.Failed++
        } else {
            Write-Log "[HEALTH PASS] $($Check.Label) CSE GUID ordering verified." -Level OK
        }
    }

    # 2. Verify AD / SYSVOL version parity
    [int]$SysvolVer = -1
    if (Test-Path -LiteralPath $GptIniPath) {
        foreach ($Line in (Get-Content -LiteralPath $GptIniPath -ErrorAction SilentlyContinue)) {
            if ($Line -match '^\s*Version\s*=\s*(\d+)') { $SysvolVer = [int]$Matches[1]; break }
        }
    }
    [int]$AdVer = [int]$AdGpo.versionNumber
    if ($AdVer -eq $SysvolVer -and $AdVer -gt 0) {
        Write-Log "[HEALTH PASS] AD / SYSVOL version match ($AdVer)." -Level OK
    } else {
        Write-Log "[HEALTH FAIL] AD / SYSVOL version mismatch (AD=$AdVer, SYSVOL=$SysvolVer)." -Level ERROR
        $script:Stats.Failed++
    }

    # 3. Verify SYSVOL policy template files exist and are non-empty
    foreach ($Check in @(
        @{ Label = 'audit.csv';   Path = $AuditCsvPath },
        @{ Label = 'GptTmpl.inf'; Path = $GptTmplPath }
    )) {
        if ((Test-Path -LiteralPath $Check.Path) -and (Get-Item -LiteralPath $Check.Path).Length -gt 0) {
            Write-Log "[HEALTH PASS] $($Check.Label) verified at $($Check.Path)" -Level OK
        } else {
            Write-Log "[HEALTH FAIL] Missing or empty $($Check.Label) at $($Check.Path)" -Level ERROR
            $script:Stats.Failed++
        }
    }

    # 4. Warn if other enabled GPOs on TargetOU also use GPP Registry Preferences
    if ($TargetOU) {
        $Links = (Get-GPInheritance -Target $TargetOU -Domain $DomainName -ErrorAction SilentlyContinue).GpoLinks
        foreach ($Link in ($Links | Where-Object { $_.Enabled -and $_.DisplayName -ne $GPOName })) {
            try {
                $OtherGpo  = Get-GPO -Id $Link.GpoId -Domain $DomainName -ErrorAction Stop
                $OtherGuid = $OtherGpo.Id.ToString('B').ToUpper()
                $OtherDN   = "CN=$OtherGuid,CN=Policies,CN=System,$($DomainObj.DistinguishedName)"
                $OtherAd   = Get-ADObject -Identity $OtherDN -Properties gPCMachineExtensionNames, versionNumber
                if (([string]$OtherAd.gPCMachineExtensionNames).Contains('{B087BE9D-ED37-454F-AF9C-04291E351182}')) {
                    Write-Log "[WARN] Other enabled GPO '$($Link.DisplayName)' ($OtherGuid) on TargetOU also uses GPP Registry Preferences — verify no duplicate/conflicting policies." -Level WARN
                }
            } catch {
                Write-Log "[WARN] Could not inspect linked GPO '$($Link.DisplayName)': $_" -Level WARN
            }
        }
    }
}

# ==============================================================================
# WORKFLOW: AUDIT (Read-Only Compliance Check)
# ==============================================================================
function Invoke-AuditWorkflow {
    Write-Log "Running read-only CIS compliance audit against $($ActivePolicies.Count) registry controls..." -Level INFO

    if ($ResolvedMode -eq 'GPO') {
        $Gpo = Get-GPO -Name $GPOName -Domain $DomainName -ErrorAction SilentlyContinue
        if (-not $Gpo) {
            Write-Log "GPO '$GPOName' does not exist in domain '$DomainName'." -Level ERROR
            $script:Stats.Failed++
            return
        }
        foreach ($Policy in $ActivePolicies) {
            try {
                $Current = Get-GPRegistryValue -Name $GPOName -Domain $DomainName -Key $Policy.Key -ValueName $Policy.ValueName -ErrorAction SilentlyContinue
                if ($null -ne $Current -and [string]$Current.Value -eq [string]$Policy.EnableVal) {
                    $script:Stats.Compliant++
                } else {
                    $Actual = if ($null -eq $Current) { '<Not Configured>' } else { [string]$Current.Value }
                    Write-Log "[DRIFT] CIS $($Policy.RuleID) $($Policy.ValueName): Actual='$Actual' Expected='$($Policy.EnableVal)'" -Level WARN
                    $script:Stats.NonCompliant++
                }
            } catch {
                Write-Log "[AUDIT ERROR] CIS $($Policy.RuleID) $($Policy.ValueName): $_" -Level ERROR
                $script:Stats.Failed++
            }
        }
    } else {
        foreach ($Policy in $ActivePolicies) {
            try {
                $PSPath = Convert-ToPSRegistryPath -Key $Policy.Key
                $Actual = $null
                if (Test-Path -LiteralPath $PSPath) {
                    $Item = Get-ItemProperty -LiteralPath $PSPath -Name $Policy.ValueName -ErrorAction SilentlyContinue
                    if ($null -ne $Item) { $Actual = $Item.($Policy.ValueName) }
                }
                if ($null -ne $Actual -and [string]$Actual -eq [string]$Policy.EnableVal) {
                    $script:Stats.Compliant++
                } else {
                    $ActualDisplay = if ($null -eq $Actual) { '<Missing>' } else { [string]$Actual }
                    Write-Log "[DRIFT] CIS $($Policy.RuleID) $($Policy.ValueName): Actual='$ActualDisplay' Expected='$($Policy.EnableVal)'" -Level WARN
                    $script:Stats.NonCompliant++
                }
            } catch {
                Write-Log "[AUDIT ERROR] CIS $($Policy.RuleID) $($Policy.ValueName): $_" -Level ERROR
                $script:Stats.Failed++
            }
        }
    }
}

# ==============================================================================
# WORKFLOW: ENABLE (Apply Remediation)
# ==============================================================================
function Invoke-EnableWorkflow {
    if ($ResolvedMode -eq 'GPO') {
        $Gpo = Get-GPO -Name $GPOName -Domain $DomainName -ErrorAction SilentlyContinue
        if (-not $Gpo) {
            if ($PSCmdlet.ShouldProcess($GPOName, "Create GPO in domain '$DomainName'")) {
                $Gpo = New-GPO -Name $GPOName -Domain $DomainName -Comment 'CIS Windows Server 2022/2025 Level 1 Remediation (GPP Registry.xml + Registry.pol, RDP-Safe)'
                Write-Log "Created GPO '$GPOName' ($($Gpo.Id.ToString('B').ToUpper()))" -Level OK
            } else {
                Write-Log "Dry-run complete (-WhatIf): GPO '$GPOName' would be created, $($ActivePolicies.Count) policies applied, and GPP Registry.xml deployed." -Level INFO
                return
            }
        } else {
            Write-Log "Using existing GPO '$GPOName' ($($Gpo.Id.ToString('B').ToUpper()))" -Level INFO
            if ($BackupPath -and $PSCmdlet.ShouldProcess($GPOName, "Backup GPO to '$BackupPath'")) {
                if (-not (Test-Path -LiteralPath $BackupPath)) { New-Item -ItemType Directory -Path $BackupPath -Force | Out-Null }
                Backup-GPO -Name $GPOName -Domain $DomainName -Path $BackupPath -Comment "Pre-remediation backup $(Get-Date -Format 'u')" | Out-Null
                Write-Log "Backed up existing GPO '$GPOName' to '$BackupPath'" -Level OK
            }
        }

        Write-Log "Applying $($ActivePolicies.Count) deduplicated CIS registry policies to GPO (Registry.pol)..." -Level INFO
        foreach ($Policy in $ActivePolicies) {
            $TargetDesc = "CIS $($Policy.RuleID): $($Policy.Name)"
            if ($PSCmdlet.ShouldProcess($TargetDesc, "Set $($Policy.Key)\$($Policy.ValueName) = $($Policy.EnableVal)")) {
                try {
                    Set-GpoPolicyValue -Policy $Policy
                    $script:Stats.Applied++
                } catch {
                    Write-Log "Failed CIS $($Policy.RuleID) ($($Policy.ValueName)): $_" -Level ERROR
                    $script:Stats.Failed++
                }
            }
        }

        # Canonical SYSVOL UNC path
        $GpoGuidBrace = $Gpo.Id.ToString('B').ToUpper()
        $SysvolBase   = "\\$DomainName\SYSVOL\$DomainName\Policies\$GpoGuidBrace"
        $AuditDir     = "$SysvolBase\Machine\Microsoft\Windows NT\Audit"
        $SecEditDir   = "$SysvolBase\Machine\Microsoft\Windows NT\SecEdit"
        $GptIniPath   = "$SysvolBase\gpt.ini"

        # Deploy GPP Machine & User Registry.xml (proper RegistrySettings schema)
        Set-GpoRegistryXml -SysvolBase $SysvolBase -Policies $ActivePolicies -ExportBackupPath $BackupPath

        $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $AuditCsvContent = Get-AuditCsvContent
        if ($PSCmdlet.ShouldProcess("$AuditDir\audit.csv", 'Write Section 17 Advanced Audit Policy (27 subcategories)')) {
            if (-not (Test-Path -LiteralPath $AuditDir)) { New-Item -ItemType Directory -Path $AuditDir -Force | Out-Null }
            [System.IO.File]::WriteAllText("$AuditDir\audit.csv", $AuditCsvContent, $Utf8NoBom)
            Write-Log "Wrote audit.csv (UTF-8 no BOM, trailing CRLF) to $AuditDir\audit.csv" -Level OK
        }

        $GptTmplContent = Get-GptTmplEnableContent
        if ($PSCmdlet.ShouldProcess("$SecEditDir\GptTmpl.inf", 'Write Section 2.2 User Rights & 2.3 Account Renames (RDP-Safe)')) {
            if (-not (Test-Path -LiteralPath $SecEditDir)) { New-Item -ItemType Directory -Path $SecEditDir -Force | Out-Null }
            [System.IO.File]::WriteAllText("$SecEditDir\GptTmpl.inf", $GptTmplContent, [System.Text.Encoding]::Unicode)
            Write-Log "Wrote GptTmpl.inf to $SecEditDir\GptTmpl.inf" -Level OK
        }

        if ($BackupPath -and $PSCmdlet.ShouldProcess($BackupPath, 'Export copies of audit.csv and GptTmpl.inf')) {
            if (-not (Test-Path -LiteralPath $BackupPath)) { New-Item -ItemType Directory -Path $BackupPath -Force | Out-Null }
            [System.IO.File]::WriteAllText((Join-Path $BackupPath 'audit.csv'), $AuditCsvContent, $Utf8NoBom)
            [System.IO.File]::WriteAllText((Join-Path $BackupPath 'GptTmpl.inf'), $GptTmplContent, [System.Text.Encoding]::Unicode)
        }

        # Register sorted CSEs (Registry, Security, Audit, GPP Registry Preferences)
        Set-GpoClientSideExtensions -GpoGuidBrace $GpoGuidBrace -IncludeSecurityAndAudit $true -IncludeGppRegistry $true
        Update-GpoVersionSync -GptIniPath $GptIniPath -GpoGuidBrace $GpoGuidBrace -DisplayName $GPOName

        if ($TargetOU) {
            $ExistingLinks = (Get-GPInheritance -Target $TargetOU -Domain $DomainName -ErrorAction SilentlyContinue).GpoLinks
            $AlreadyLinked = $ExistingLinks | Where-Object { $_.DisplayName -eq $GPOName }
            if (-not $AlreadyLinked) {
                if ($PSCmdlet.ShouldProcess($TargetOU, "Link GPO '$GPOName'")) {
                    New-GPLink -Name $GPOName -Domain $DomainName -Target $TargetOU -LinkEnabled Yes | Out-Null
                    Write-Log "Linked GPO '$GPOName' to '$TargetOU'" -Level OK
                }
            } else {
                Write-Log "GPO '$GPOName' is already linked to '$TargetOU'" -Level SKIP
                $script:Stats.Skipped++
            }
        }

        # Post-deployment health verification (GPP XML validity, sorted CSEs, AD/SYSVOL parity, template files)
        if ($PSCmdlet.ShouldProcess($GPOName, 'Run post-deployment GPO health verification')) {
            Test-GpoDeploymentHealth -GpoGuidBrace $GpoGuidBrace -SysvolBase $SysvolBase -GptIniPath $GptIniPath -AuditCsvPath "$AuditDir\audit.csv" -GptTmplPath "$SecEditDir\GptTmpl.inf"
        }

        if ($GpoReportPath -and $PSCmdlet.ShouldProcess($GpoReportPath, "Export GPO HTML report for '$GPOName'")) {
            $ReportDir = Split-Path -Path $GpoReportPath -Parent
            if ($ReportDir -and -not (Test-Path -LiteralPath $ReportDir)) { New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null }
            Get-GPOReport -Name $GPOName -Domain $DomainName -ReportType Html -Path $GpoReportPath
            Write-Log "Exported GPO HTML report to $GpoReportPath" -Level OK
        }
    } else {
        # LOCAL / STANDALONE EXECUTION
        Write-Log "Applying $($ActivePolicies.Count) deduplicated CIS registry policies locally..." -Level INFO
        foreach ($Policy in $ActivePolicies) {
            $TargetDesc = "CIS $($Policy.RuleID): $($Policy.Name)"
            if ($PSCmdlet.ShouldProcess($TargetDesc, "Set local $($Policy.Key)\$($Policy.ValueName) = $($Policy.EnableVal)")) {
                try {
                    Set-LocalPolicyValue -Policy $Policy
                    $script:Stats.Applied++
                } catch {
                    Write-Log "Failed CIS $($Policy.RuleID) ($($Policy.ValueName)): $_" -Level ERROR
                    $script:Stats.Failed++
                }
            }
        }

        if ($IncludePasswordPolicy -and $PSCmdlet.ShouldProcess('Local Account Policy', 'net accounts /minpwage:1 /minpwlen:14 /maxpwage:365 /uniquepw:24')) {
            net accounts /minpwage:1 /minpwlen:14 /maxpwage:365 /uniquepw:24 | Out-Null
            Write-Log 'Applied local password policy via net accounts' -Level OK
        }

        Write-Log 'Applying Section 17 Advanced Audit Policies locally via auditpol.exe...' -Level INFO
        foreach ($Sub in $AuditSubcategories) {
            if ($PSCmdlet.ShouldProcess($Sub.Name, "auditpol /set /subcategory:$($Sub.Guid) /success:$($Sub.S) /failure:$($Sub.F)")) {
                $Output = auditpol /set /subcategory:"$($Sub.Guid)" /success:$($Sub.S) /failure:$($Sub.F) 2>&1
                if ($LASTEXITCODE -eq 0) {
                    $script:Stats.Applied++
                } else {
                    Write-Log "auditpol failed for $($Sub.RuleID) $($Sub.Name): $Output" -Level ERROR
                    $script:Stats.Failed++
                }
            }
        }

        if (-not $SkipFirewallProfiles -and $PSCmdlet.ShouldProcess('Windows Firewall', 'Enable Domain/Private/Public profiles, set Inbound=Block, ensure RDP allow rule')) {
            $Profiles = @(
                @{ Name = 'Domain';  Log = '%SystemRoot%\System32\logfiles\firewall\domainfw.log' },
                @{ Name = 'Private'; Log = '%SystemRoot%\System32\logfiles\firewall\privatefw.log' },
                @{ Name = 'Public';  Log = '%SystemRoot%\System32\logfiles\firewall\publicfw.log' }
            )
            foreach ($Prof in $Profiles) {
                Set-NetFirewallProfile -Name $Prof.Name -Enabled True -DefaultInboundAction Block -NotifyOnListen False -LogFileName $Prof.Log -LogMaxSizeKilobytes 16384 -LogBlocked True -LogAllowed True
            }
            Set-NetFirewallRule -Name 'RemoteDesktop-UserMode-In-TCP' -Enabled True -Action Allow -Direction Inbound -Profile Any -ErrorAction SilentlyContinue
            Set-NetFirewallRule -Name 'RemoteDesktop-UserMode-In-UDP' -Enabled True -Action Allow -Direction Inbound -Profile Any -ErrorAction SilentlyContinue
            Write-Log 'Configured local Windows Defender Firewall profiles and preserved RDP inbound rules (TCP/UDP 3389)' -Level OK
        }
    }
}

# ==============================================================================
# WORKFLOW: DISABLE (Rollback)
# ==============================================================================
function Invoke-DisableWorkflow {
    if ($ResolvedMode -eq 'GPO') {
        $Gpo = Get-GPO -Name $GPOName -Domain $DomainName -ErrorAction SilentlyContinue
        if (-not $Gpo) {
            Write-Log "GPO '$GPOName' not found in domain '$DomainName'. Nothing to roll back." -Level WARN
            return
        }

        if ($BackupPath -and $PSCmdlet.ShouldProcess($GPOName, "Backup GPO prior to rollback to '$BackupPath'")) {
            if (-not (Test-Path -LiteralPath $BackupPath)) { New-Item -ItemType Directory -Path $BackupPath -Force | Out-Null }
            Backup-GPO -Name $GPOName -Domain $DomainName -Path $BackupPath -Comment "Pre-rollback backup $(Get-Date -Format 'u')" | Out-Null
            Write-Log "Backed up GPO '$GPOName' prior to rollback" -Level OK
        }

        Write-Log "Removing $($ActivePolicies.Count) CIS registry policies from GPO '$GPOName'..." -Level INFO
        foreach ($Policy in $ActivePolicies) {
            if ($PSCmdlet.ShouldProcess("CIS $($Policy.RuleID): $($Policy.ValueName)", 'Remove-GPRegistryValue')) {
                try {
                    Remove-GpoPolicyValue -Policy $Policy
                    $script:Stats.Reverted++
                } catch {
                    Write-Log "Failed to revert CIS $($Policy.RuleID) ($($Policy.ValueName)): $_" -Level ERROR
                    $script:Stats.Failed++
                }
            }
        }

        $GpoGuidBrace = $Gpo.Id.ToString('B').ToUpper()
        $SysvolBase   = "\\$DomainName\SYSVOL\$DomainName\Policies\$GpoGuidBrace"
        $AuditCsvPath = "$SysvolBase\Machine\Microsoft\Windows NT\Audit\audit.csv"
        $GptTmplPath  = "$SysvolBase\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
        $GptIniPath   = "$SysvolBase\gpt.ini"

        # Delete GPP Machine & User Registry.xml and empty directories
        Remove-GpoRegistryXml -SysvolBase $SysvolBase

        if (Test-Path -LiteralPath $AuditCsvPath) {
            if ($PSCmdlet.ShouldProcess($AuditCsvPath, 'Remove audit.csv from SYSVOL')) {
                Remove-Item -LiteralPath $AuditCsvPath -Force
                Write-Log "Removed $AuditCsvPath" -Level OK
            }
        }

        if (Test-Path -LiteralPath $GptTmplPath) {
            if ($PSCmdlet.ShouldProcess($GptTmplPath, 'Reset GptTmpl.inf to OS default account names and user rights')) {
                [System.IO.File]::WriteAllText($GptTmplPath, (Get-GptTmplRollbackContent), [System.Text.Encoding]::Unicode)
                Write-Log "Reset $GptTmplPath to default rights and account names" -Level OK
            }
        }

        # Clean up Security, Audit, GPP Registry, and invalid legacy CSEs
        Set-GpoClientSideExtensions -GpoGuidBrace $GpoGuidBrace -IncludeSecurityAndAudit $false -IncludeGppRegistry $false
        Update-GpoVersionSync -GptIniPath $GptIniPath -GpoGuidBrace $GpoGuidBrace -DisplayName $GPOName

        if ($TargetOU) {
            if ($PSCmdlet.ShouldProcess($TargetOU, "Unlink GPO '$GPOName'")) {
                Remove-GPLink -Name $GPOName -Domain $DomainName -Target $TargetOU -ErrorAction SilentlyContinue | Out-Null
                Write-Log "Unlinked GPO '$GPOName' from '$TargetOU'" -Level OK
            }
        }
    } else {
        Write-Log "Removing $($ActivePolicies.Count) CIS registry policies locally..." -Level INFO
        foreach ($Policy in $ActivePolicies) {
            if ($PSCmdlet.ShouldProcess("CIS $($Policy.RuleID): $($Policy.ValueName)", 'Remove local registry value')) {
                try {
                    Remove-LocalPolicyValue -Policy $Policy
                    $script:Stats.Reverted++
                } catch {
                    Write-Log "Failed to revert local CIS $($Policy.RuleID) ($($Policy.ValueName)): $_" -Level ERROR
                    $script:Stats.Failed++
                }
            }
        }
        Write-Log 'Note: Local rollback removes managed registry values; review auditpol and firewall profiles manually if reverting to custom pre-baseline states.' -Level WARN
    }
}

# ==============================================================================
# MAIN ENTRY POINT
# ==============================================================================
try {
    switch ($Action) {
        'Enable'  { Invoke-EnableWorkflow }
        'Disable' { Invoke-DisableWorkflow }
        'Audit'   { Invoke-AuditWorkflow }
    }
} catch {
    Write-Log "Fatal execution error: $($_.Exception.Message)" -Level ERROR
    Write-Log "StackTrace: $($_.ScriptStackTrace)" -Level ERROR
    exit 1
}

Write-Log "----------------------------------------------------------------------" -Level INFO
Write-Log ("Summary | Applied: {0} | Reverted: {1} | Compliant: {2} | NonCompliant: {3} | Skipped: {4} | Failed: {5}" -f `
    $script:Stats.Applied, $script:Stats.Reverted, $script:Stats.Compliant, $script:Stats.NonCompliant, $script:Stats.Skipped, $script:Stats.Failed) -Level INFO
if ($Action -eq 'Enable' -and $ResolvedMode -eq 'GPO') {
    Write-Log "Next step: run 'gpupdate /force' on target servers." -Level INFO
}
Write-Log "----------------------------------------------------------------------" -Level INFO

if ($script:Stats.Failed -gt 0) {
    exit 2
}
if ($Action -eq 'Audit' -and $script:Stats.NonCompliant -gt 0) {
    exit 3
}
exit 0
