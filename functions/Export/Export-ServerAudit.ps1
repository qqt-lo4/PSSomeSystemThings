function Export-ServerAudit {
    <#
    .SYNOPSIS
        Audits one or more Windows servers and exports an HTML report with one tab per server.

    .DESCRIPTION
        For each requested server, opens a single remote PSSession and collects a broad set of
        system, security and diagnostic data (equally useful for a compliance audit, a
        security review or troubleshooting), then renders one report tab per server with one
        table per topic:

            - System summary      : OS, build, install date, last boot, domain, model, IPv4.
            - Network adapters    : IPv4 config, gateway and DNS servers per interface.
            - Network routes      : IPv4 routing table (destination, next hop, metric).
            - Disks / volumes     : per-volume size, free space and health.
            - Hosts file          : active (non-comment) hosts file entries.
            - Installed apps      : machine + per-user products of all profiles (Get-InstalledPrograms -ProgramAndFeatures -AllUsers).
            - Local users         : local accounts with disabled / never-expires flags.
            - Local groups        : every local group with its members (who has admin / user access).
            - Opened sessions     : logon sessions with user, logon type and start time.
            - Shares              : SMB shares (including administrative shares C$/ADMIN$/IPC$) with
                                    share + NTFS root permissions.
            - Services            : services with state, start mode and the account they run as.
            - Listening ports     : listening TCP/UDP endpoints with the owning process (attack surface).
            - Process snapshot    : running processes with owner, path and command line.
            - Startup items       : machine Run keys + common Startup folder entries.
            - Scheduled tasks     : non-Microsoft scheduled tasks with run-as account and action.
            - Roles & features    : installed Windows roles/features (servers only).
            - Third-party drivers : non-Microsoft signed drivers (stability / kernel surface).
            - Hotfixes            : installed updates (patch level evidence).
            - Pending reboot      : reboot-pending signals (CBS / WU / file rename / rename).
            - Windows Update      : notification level, WSUS, last search/install success.
            - Time sync           : w32tm source, NTP servers, last sync and offset.
            - Versions            : installed .NET Framework versions + PowerShell version.
            - IIS sites           : IIS sites + bindings (state, port, listener open, app pool runtime).
            - Password policy     : local password & lockout policy (secedit).
            - User rights         : User Rights Assignment / privileges per account (secedit).
            - Audit policy        : auditpol per-subcategory settings (logging configured).
            - PowerShell logging  : ScriptBlock / Module / Transcription logging policy.
            - Firewall            : per-profile state and default actions (Get-NetFirewallProfile).
            - Firewall rules      : effective inbound Allow rules (active profiles only).
            - RDP config          : Remote Desktop enabled / NLA / security layer / port.
            - Security options    : UAC / LSA hardening values (EnableLUA, LmCompatibilityLevel, ...).
            - SMB config          : SMBv1 / SMB signing / encryption (Get-SmbServerConfiguration).
            - Defender            : antivirus posture (Get-MpComputerStatus).
            - Defender excl.      : configured antivirus exclusions (Get-MpPreference).
            - GPO result          : gpresult /h RSoP report embedded inline as an iframe.
            - Security Center     : security products registered with Windows Security Center
                                    (root\SecurityCenter2; client OS only, empty on Server).
            - BitLocker           : per-volume encryption status (Get-BitLockerVolume).
            - Certificates        : LocalMachine\My certificates with expiry.
            - Trusted Root/CA     : Root + CA store certificates (unexpected trust anchors).
            - Event log config    : Windows Logs + server-role logs - enabled, mode, size, count.
            - Event entries       : the most recent N events per populated log (logging working).

        Collection reuses shared module functions (Get-InstalledPrograms from PSSomeAppsThings;
        Get-LocalUserAccount, Get-LocalGroupMembership, Get-EventLogConfiguration,
        Get-EventLogEntry, Get-AuditPolicySetting from PSSomeSystemThings) so this exporter
        only orchestrates and lays out the report.

    .PARAMETER FolderPath
        Local destination folder for the HTML report. Must exist.

    .PARAMETER Servers
        Server names (or FQDNs) to audit. The local computer is audited without WinRM.

    .PARAMETER Credential
        Credentials for the remote WinRM sessions. The local audit always uses the current user.

    .PARAMETER MaxEventsPerLog
        Maximum number of events retrieved per event log, most recent first. Default: 100.
        Only used with -EventEntries (or -All / no topic switch).

    .PARAMETER ThrottleLimit
        Maximum number of servers audited in parallel (runspaces). Default 1 = sequential.
        Parallel workers re-import the modules loaded in the calling session, and the
        -Compliance scriptblocks are re-created from their text (use only $Data / $Server).

    .PARAMETER Compliance
        Hashtable of compliance checks evaluated, per server, on the collected data. Each key is
        the check name; each value is either a scriptblock or a hashtable with a 'Test'
        scriptblock plus optional 'Description', 'Severity', 'Remediation' and 'Requires'
        (topic names the check needs; they are collected automatically).

        The scriptblock receives the server's data as $Data (hashtable: topic name -> rows, for
        example $Data.Hotfixes, $Data.IISSites) and the server name as $Server, and must
        return a hashtable:
            Status     : 'Compliant', 'Non-compliant', 'Unknown' or 'Unreachable'.
                         (legacy: Applicable = $true -> Non-compliant, $false -> Compliant,
                         $null -> Unknown)
            Details    : why - the failing condition, or the reason it is compliant.
        $Data.Connection (Server, Reachable, Error) is always present: when the server could not
        be reached nothing else is collected and a check should return 'Unreachable'.
        A check that throws or returns something else is reported as 'Error'. Results appear in
        a 'Compliance' section at the top of each server tab.

        When -Compliance is used without any topic switch (and without -All), only the topics
        required by the checks are collected.

    .PARAMETER All
        Collect every topic. This is also the behavior when no topic switch is specified.

    .PARAMETER SystemSummary
        System summary (OS, build, install date, last boot, domain, model, IPv4).

    .PARAMETER NetworkAdapters
        Network adapters (IPv4 config, gateway, DNS).

    .PARAMETER NetworkRoutes
        IPv4 routing table.

    .PARAMETER Disks
        Disks / volumes (size, free space, health).

    .PARAMETER HostsFile
        Active hosts file entries.

    .PARAMETER InstalledApps
        Installed applications (machine + user).

    .PARAMETER LocalUsers
        Local user accounts.

    .PARAMETER LocalGroups
        Local groups with their members.

    .PARAMETER Sessions
        Opened logon sessions.

    .PARAMETER Shares
        SMB shares with share + NTFS permissions, plus the Share Access Detail table.
        Also collects local groups internally (to resolve principals), without reporting them
        unless -LocalGroups is set.

    .PARAMETER Services
        Services with state, start mode and run-as account.

    .PARAMETER ListeningPorts
        Listening TCP/UDP endpoints with the owning process.

    .PARAMETER Processes
        Process snapshot.

    .PARAMETER StartupItems
        Startup items (Run keys + Startup folders).

    .PARAMETER ScheduledTasks
        Non-Microsoft scheduled tasks.

    .PARAMETER RolesFeatures
        Installed Windows roles and features.

    .PARAMETER Drivers
        Third-party drivers.

    .PARAMETER Hotfixes
        Installed hotfixes.

    .PARAMETER PendingReboot
        Pending reboot signals.

    .PARAMETER WindowsUpdate
        Windows Update configuration and status.

    .PARAMETER TimeSync
        Time synchronization (w32tm).

    .PARAMETER Versions
        .NET Framework and PowerShell versions.

    .PARAMETER AssemblyCopies
        Every copy of the .NET assemblies listed in -AssemblyName (Framework folders and GAC)
        with its exact version. Security fixes are delivered in specific DLLs and the copies do
        not all get updated together.

    .PARAMETER AssemblyName
        Assemblies searched by -AssemblyCopies. Default: System.Web (ASP.NET runtime).

    .PARAMETER IISSites
        IIS sites and bindings (state, protocol, IP, port, host header, whether a listener is
        really open, application pool runtime / identity, root path). Shows whether IIS actually
        serves anything.

    .PARAMETER IISApplications
        IIS applications with maximum detail: pool, runtime, identity, server-side files
        (aspx/ashx/asmx/svc...), bin DLLs, web.config (target framework, debug, auth), running
        worker process, whether ASP.NET is loaded, last log write. Shows whether ASP.NET is
        really used, not only installed.

    .PARAMETER PasswordPolicy
        Local password and lockout policy.

    .PARAMETER UserRights
        User Rights Assignment.

    .PARAMETER AuditPolicy
        Audit policy (auditpol).

    .PARAMETER PowerShellLogging
        PowerShell logging policy.

    .PARAMETER Firewall
        Firewall profiles.

    .PARAMETER FirewallRules
        Effective inbound Allow rules.

    .PARAMETER RDP
        Remote Desktop configuration.

    .PARAMETER SecurityOptions
        Local security options (UAC / LSA hardening, ...).

    .PARAMETER AdministrativeTemplates
        Administrative Templates of the local GPO.

    .PARAMETER SMB
        SMB server security configuration.

    .PARAMETER Defender
        Windows Defender status.

    .PARAMETER DefenderExclusions
        Windows Defender exclusions.

    .PARAMETER SecurityCenter
        Windows Security Center products.

    .PARAMETER BitLocker
        BitLocker volume status.

    .PARAMETER Certificates
        LocalMachine\My certificates.

    .PARAMETER TrustedCertificates
        Trusted Root and CA store certificates.

    .PARAMETER GPOResult
        gpresult HTML report embedded in the tab.

    .PARAMETER EventLogConfig
        Event log configuration.

    .PARAMETER EventEntries
        Most recent events per populated log.

    .OUTPUTS
        [System.IO.FileInfo] The generated HTML file.

    .EXAMPLE
        Export-ServerAudit -FolderPath "C:\Exports" -Servers @("FRPSCM01","FRPDC01") -Credential $cred

    .EXAMPLE
        Export-ServerAudit -FolderPath "C:\Exports" -Servers "FRPDC01" -SystemSummary -Shares -Firewall -RDP

    .EXAMPLE
        $checks = @{
            'IIS exposed' = @{
                Requires = 'RolesFeatures', 'IISSites'
                Severity = 'High'
                Test     = {
                    if (-not @($Data.Connection)[0].Reachable) { return @{ Status = 'Unreachable'; Details = @($Data.Connection)[0].Error } }
                    if ($Data.RolesFeatures.Name -notcontains 'Web-Server') {
                        return @{ Status = 'Compliant'; Details = 'IIS role not installed' }
                    }
                    $aActive = @($Data.IISSites | Where-Object { $_.State -like 'Started*' -and $_.Listening })
                    if (-not $aActive) { return @{ Status = 'Compliant'; Details = 'No IIS site is listening' } }
                    @{ Status = 'Non-compliant'; Details = "Listening: $(($aActive | ForEach-Object { "$($_.Site):$($_.Port)" }) -join ', ')" }
                }
            }
        }
        Export-ServerAudit -FolderPath "C:\Exports" -Servers "SRV01" -Compliance $checks

    .NOTES
        Author  : Loic Ade
        Version : 2.2.0

        Requires (must be loaded in the session): PSSomeWebUIThings (New-HTMLReport,
        ConvertTo-HTMLSectionV2, ConvertTo-HTMLIFrameSection), PSSomeAppsThings
        (Get-InstalledPrograms), PSSomeFileThings (Get-FileServerShares),
        PSSomeActiveDirectoryThings (Get-W32TimeConfiguration, Resolve-ADSidName),
        PSSomeIISThings (Get-IISSiteBinding / Get-IISApplication, only for -IISSites / -IISApplications).

        2.2.0 (2026-12-28) -
            - Skip content scans on non-web IIS sites for HTTP-only compliance checks.
            - Preserve error record context in warnings from parallel audits.
            - Inventory roles and features on Windows Server and Windows client, and
              mark dependent checks Unknown when the inventory is unavailable.
            - Audit the local computer without WinRM and explicitly report unreachable servers.
            - Report WinRM access or authentication failures as Error rather than Unreachable.
            - Include per-user programs from all profiles in Installed Applications
              (Get-InstalledPrograms -AllUsers, new 'User' column).
        2.1.0 (2026-12-24) - System Summary now shows UBR / FullBuild (OS patch revision). New -AssemblyCopies topic (.NET assembly copies, optionally in IIS
            application folders), a 'Compliance' first tab (Totals, summary page + one page per check
            with a check-details table). Compliance checks now return Status (Compliant /
            Non-compliant / Unknown / Unreachable; legacy Applicable still accepted) and get
            $Data.Connection: an unreachable server gets a 'Collection error' page and its checks
            decide the status. The header server count no longer includes the Compliance tab. Process Snapshot now
            shows ParentName/ParentProcessId and executable version, vendor, signature, SHA256,
            file dates, start time and loaded modules. New -ThrottleLimit: number of servers
            audited in parallel (runspaces, default 1 = sequential). Workers import the same
            modules as the calling session and the compliance checks are re-created from their
            text, so they must only rely on $Data / $Server. Results are merged in -Servers order.
        2.0.0 (2026-12-23) - Modular: one switch per topic (see parameters). With no topic switch (or
            -All) everything is collected, as before. Includes the new -IISSites topic
            (Get-IISSiteBinding): IIS sites, bindings and app pools, and -IISApplications
            (Get-IISApplication): applications, pools, content/web.config/worker/log
            indicators of ASP.NET usage. New -Compliance
            parameter: per-server checks (scriptblocks) evaluated on the collected data,
            each returning Applicable + Details, shown in a 'Compliance' section.
        1.4.0 (2026-08-26) - Local Group Policy that gpresult omits: new "Administrative
            Templates (Local GPO)" section (registry.pol decoded against the host's own
            ADMX/ADML) and a full "Security Options" section (secedit [Registry Values]
            named from the host's sceregvl.inf + MUI resources), replacing the earlier
            UAC/LSA-only snapshot. Names resolve in English by default (CMMC), configurable,
            with automatic English fallback - no hard-coded name tables.
        1.3.1 (2026-08-21) - Share Access Detail 'members' column now classifies
            each principal by AD objectClass (Resolve-ADObject): a user granted
            directly reads "(user: ...)" instead of "not a group"; CREATOR OWNER
            resolves to the folder owner (captured per share). Local-group member
            names lose the redundant NetBIOS-domain prefix (see
            Get-LocalGroupMembership 1.0.1).
        1.3.0 (2026-08-20) - Cross-link processes, listening ports and
            services by ProcessId (Add-ServiceProcessCorrelation, a separate
            data step): Services gain a ProcessId column linking to the
            owning process; Process Snapshot and Listening Ports gain a
            Service column (owning service display names) linking to the
            Services table; a port's ProcessId links to its process row
            (Process Snapshot is now keyed on ProcessId). Requires the
            New-HTMLReport update that makes numeric columns linkable and
            scopes row navigation to the source tab (per-server PID reuse).
            Shares now reuse the audit session and enable Get-FileServerShares
            -IncludeRegistryShares / -IncludeWmiShares so configured shares
            an account can't see via Get-SmbShare still surface (Source column).
            A "Share Access Detail" table (Expand-SharePermissionDetail) is
            added below Shares: one row per (share, principal) with its share
            and NTFS rights side by side - the exact per-group access list -
            plus a 'members' column (Add-SharePrincipalMembers) expanding each
            principal's direct members (local groups from the collected local-
            group data, domain groups via the AD module). The Shares NTFS
            column is slimmed to principal names (ntfsPrincipals); the verbose
            rights live in the detail table. Redundant columns are hidden
            (server everywhere; path/source in the detail table).
        1.2.1 (2026-07-08) - Base collection split into four sub-steps
            (summary/services/features/hotfixes) so the inner bar advances
            during the base phase; hotfixes now reads the CBS registry
            hive instead of Win32_QuickFixEngineering because that WMI
            provider can hang for tens of minutes on some servers. The
            registry read returns in milliseconds and never hangs, at the
            cost of leaving the Description / InstalledBy columns blank.
        1.2.0 (2026-07-08) - Nested per-server progress bar (-Id 2) under the
            outer server-loop bar (-Id 1) via Update-InnerProgress; each
            collection step advances it so a slow server no longer looks frozen.
        1.1.0 (2026-07-07) - Moved from the Export-CMMCItems project into PSSomeSystemThings
            (the report is generic); wording de-CMMC-ised.
        1.0.0 (2026-06-25) - Initial version
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory)]
        [string]$FolderPath,

        [Parameter(Mandatory)]
        [string[]]$Servers,

        [PSCredential]$Credential,

        [int]$MaxEventsPerLog = 100,

        [switch]$All,
        [switch]$SystemSummary,
        [switch]$NetworkAdapters,
        [switch]$NetworkRoutes,
        [switch]$Disks,
        [switch]$HostsFile,
        [switch]$InstalledApps,
        [switch]$LocalUsers,
        [switch]$LocalGroups,
        [switch]$Sessions,
        [switch]$Shares,
        [switch]$Services,
        [switch]$ListeningPorts,
        [switch]$Processes,
        [switch]$StartupItems,
        [switch]$ScheduledTasks,
        [switch]$RolesFeatures,
        [switch]$Drivers,
        [switch]$Hotfixes,
        [switch]$PendingReboot,
        [switch]$WindowsUpdate,
        [switch]$TimeSync,
        [switch]$Versions,
        [switch]$IISSites,
        [switch]$AssemblyCopies,
        [string[]]$AssemblyName = @('System.Web'),
        [switch]$IISApplications,
        [switch]$PasswordPolicy,
        [switch]$UserRights,
        [switch]$AuditPolicy,
        [switch]$PowerShellLogging,
        [switch]$Firewall,
        [switch]$FirewallRules,
        [switch]$RDP,
        [switch]$SecurityOptions,
        [switch]$AdministrativeTemplates,
        [switch]$SMB,
        [switch]$Defender,
        [switch]$DefenderExclusions,
        [switch]$SecurityCenter,
        [switch]$BitLocker,
        [switch]$Certificates,
        [switch]$TrustedCertificates,
        [switch]$GPOResult,
        [switch]$EventLogConfig,
        [switch]$EventEntries,

        [hashtable]$Compliance,

        [ValidateRange(1, 64)]
        [int]$ThrottleLimit = 1
    )

    Begin {
        if (-not (Test-Path $FolderPath -PathType Container)) {
            throw "Folder does not exist: $FolderPath"
        }

        # Topic selection: explicit switches, or everything when -All / no topic switch.
        $aTopicNames = @('SystemSummary','NetworkAdapters','NetworkRoutes','Disks','HostsFile','InstalledApps',
            'LocalUsers','LocalGroups','Sessions','Shares','Services','ListeningPorts','Processes','StartupItems',
            'ScheduledTasks','RolesFeatures','Drivers','Hotfixes','PendingReboot','WindowsUpdate','TimeSync',
            'Versions','AssemblyCopies','IISSites','IISApplications','PasswordPolicy','UserRights','AuditPolicy','PowerShellLogging','Firewall','FirewallRules',
            'RDP','SecurityOptions','AdministrativeTemplates','SMB','Defender','DefenderExclusions',
            'SecurityCenter','BitLocker','Certificates','TrustedCertificates','GPOResult','EventLogConfig',
            'EventEntries')
        $bAnyTopic  = [bool]($aTopicNames | Where-Object { $PSBoundParameters.ContainsKey($_) })
        # With -Compliance alone, only the topics the checks require are collected (limited export).
        $bSelectAll = $All.IsPresent -or (-not $bAnyTopic -and -not $Compliance)
        $hSel = @{}
        foreach ($sTopic in $aTopicNames) {
            $hSel[$sTopic] = $bSelectAll -or [bool]$PSBoundParameters[$sTopic]
        }

        # Validate the compliance checks and enable the topics they require.
        $bNeedsHttpScan = $false
        $bNeedsUnrestrictedScan = $bSelectAll -or $IISApplications.IsPresent -or $AssemblyCopies.IsPresent
        if ($Compliance) {
            foreach ($sCheck in $Compliance.Keys) {
                $oCheck = $Compliance[$sCheck]
                if ($oCheck -is [scriptblock]) { $bNeedsUnrestrictedScan = $true; continue }
                if ($oCheck -isnot [System.Collections.IDictionary] -or $oCheck.Test -isnot [scriptblock]) {
                    throw "Compliance check '$sCheck' must be a scriptblock or a hashtable with a 'Test' scriptblock."
                }
                foreach ($sRequired in @($oCheck.Requires)) {
                    if (-not $sRequired) { continue }
                    if ($sRequired -notin $aTopicNames) { throw "Compliance check '$sCheck' requires unknown topic '$sRequired'." }
                    $hSel[$sRequired] = $true
                    if ($sRequired -in 'IISApplications', 'AssemblyCopies') {
                        if ($oCheck.IISHttpOnly -eq $true) { $bNeedsHttpScan = $true }
                        else { $bNeedsUnrestrictedScan = $true }
                    }
                }
                $bHttpOnlyScan = $bNeedsHttpScan -and -not $bNeedsUnrestrictedScan
            }
        }

        # Report section title -> topic name, used to hand the collected data to the compliance checks.
        $hTitleTopic = @{
            'System Summary' = 'SystemSummary'; 'Network Adapters' = 'NetworkAdapters'; 'Network Routes' = 'NetworkRoutes'
            'Disks / Volumes' = 'Disks'; 'Hosts File' = 'HostsFile'; 'Installed Applications' = 'InstalledApps'
            'Local Users' = 'LocalUsers'; 'Local Groups' = 'LocalGroups'; 'Opened Sessions' = 'Sessions'
            'Shares' = 'Shares'; 'Services' = 'Services'; 'Listening Ports' = 'ListeningPorts'; 'Process Snapshot' = 'Processes'
            'Startup Items' = 'StartupItems'; 'Scheduled Tasks' = 'ScheduledTasks'; 'Roles & Features' = 'RolesFeatures'
            'Third-Party Drivers' = 'Drivers'; 'Hotfixes' = 'Hotfixes'; 'Pending Reboot' = 'PendingReboot'
            'Windows Update' = 'WindowsUpdate'; 'Time Synchronization' = 'TimeSync'
            'Framework & PowerShell Versions' = 'Versions'; '.NET Assembly Copies' = 'AssemblyCopies'; 'IIS Sites & Bindings' = 'IISSites'; 'IIS Applications' = 'IISApplications'
            'Local Password Policy' = 'PasswordPolicy'; 'User Rights Assignment' = 'UserRights'; 'Audit Policy' = 'AuditPolicy'
            'PowerShell Logging' = 'PowerShellLogging'; 'Firewall Profiles' = 'Firewall'
            'Firewall Rules (inbound allow)' = 'FirewallRules'; 'RDP Configuration' = 'RDP'; 'Security Options' = 'SecurityOptions'
            'Administrative Templates (Local GPO)' = 'AdministrativeTemplates'; 'SMB Server Configuration' = 'SMB'
            'Windows Defender' = 'Defender'; 'Defender Exclusions' = 'DefenderExclusions'
            'Windows Security Center' = 'SecurityCenter'; 'BitLocker' = 'BitLocker'; 'Machine Certificates' = 'Certificates'
            'Trusted Root & CA Certificates' = 'TrustedCertificates'; 'Event Log Configuration' = 'EventLogConfig'
        }
        # Data other topics depend on, collected even when not reported themselves.
        $bNeedServices = $hSel.Services -or $hSel.ListeningPorts -or $hSel.Processes
        $bNeedGroups   = $hSel.LocalGroups -or $hSel.Shares
    }

    Process {
        $sTimestamp   = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
        $sFileName    = "Export_Server_Audit_${sTimestamp}.html"
        $sBaseName    = [System.IO.Path]::GetFileNameWithoutExtension($sFileName)
        $sFilePath    = Join-Path $FolderPath $sFileName
        $sCallerName  = "Exporting Server Audit"
        $aWindowsLogs = @('Application', 'Security', 'Setup', 'System', 'ForwardedEvents')

        # Everything below up to the end of the per-server loop lives in $sbAudit so it can run
        # either inline (dot-sourced, sequential) or inside runspaces (-ThrottleLimit > 1), where
        # each worker audits one server and returns its own specs / summary.
        $sbAudit = {

        # Per-server progress helper. Each collection step calls this to move a
        # nested progress bar under the outer -Id 1 loop so a slow server does
        # not look frozen. $script:iStep resets before each server; iStepTotal
        # is the count of collection steps in the loop body - kept by hand.
        $script:iStepTotal = [Math]::Max(1, @($aTopicNames | Where-Object { $hSel[$_] }).Count)
        function Update-InnerProgress {
            Param([string]$sLabel)
            $script:iStep++
            # Clamp to 100: a miscount (more steps than iStepTotal) must never throw on
            # Write-Progress -PercentComplete, it should just peg the bar at full.
            $iPct = if ($script:iStepTotal -gt 0) { [Math]::Min(100, [int](($script:iStep / $script:iStepTotal) * 100)) } else { 0 }
            Write-Progress -Id 2 -ParentId 1 -Activity $sServer `
                -Status "$sLabel ($($script:iStep)/$($script:iStepTotal))" `
                -PercentComplete $iPct
        }

        # Runs one compliance check against a server's collected data. The check must return a
        # hashtable: Status ('Compliant', 'Non-compliant', 'Unknown' or 'Unreachable') and Details (why).
        # The legacy form Applicable ($true = non-compliant, $false = compliant, $null = unknown) is still
        # accepted. Any failure becomes an 'Error' row, never an exception.
        function Invoke-ComplianceCheck {
            Param([string]$sName, $oCheck, [hashtable]$hData, [string]$sServer, [hashtable]$hCollectionErrors)
            $hMeta  = if ($oCheck -is [System.Collections.IDictionary]) { $oCheck } else { @{} }
            $oConnection = @($hData.Connection)[0]
            $sBlockedStatus = $null
            if (-not $oConnection.Reachable) {
                $sBlockedStatus = $oConnection.Result
                $sBlockedDetails = $oConnection.Error
            } else {
                $aFailed = @(foreach ($sTopic in $hMeta['Requires']) {
                    if ($sTopic -and $hCollectionErrors.ContainsKey($sTopic)) {
                        "${sTopic}: $($hCollectionErrors[$sTopic])"
                    }
                })
                if ($aFailed.Count) {
                    $sBlockedStatus = 'Unknown'
                    $sBlockedDetails = "Required data could not be collected: $($aFailed -join '; ')"
                }
            }
            if ($sBlockedStatus) {
                return [PSCustomObject][ordered]@{
                    Check       = $sName
                    Status      = $sBlockedStatus
                    Severity    = $hMeta['Severity']
                    Details     = $sBlockedDetails
                    Description = $hMeta['Description']
                    Remediation = $hMeta['Remediation']
                }
            }
            $sbTest = if ($oCheck -is [scriptblock]) { $oCheck } else { $oCheck.Test }
            $sStatus = 'Error'; $sDetails = $null
            try {
                $aVars = @((New-Object System.Management.Automation.PSVariable 'Data', $hData),
                           (New-Object System.Management.Automation.PSVariable 'Server', $sServer))
                $aOut  = @($sbTest.InvokeWithContext(@{}, $aVars, @($hData, $sServer)))
                $hRes  = $aOut | Where-Object { $_ -is [System.Collections.IDictionary] } | Select-Object -Last 1
                if (-not $hRes) { throw "the check must return a hashtable with 'Status' and 'Details'" }
                $sDetails = $hRes['Details']
                if ($hRes.Contains('Status')) {
                    $sStatus = @('Compliant', 'Non-compliant', 'Unknown', 'Unreachable') | Where-Object { $_ -eq "$($hRes['Status'])" } | Select-Object -First 1
                    if (-not $sStatus) { $sStatus = 'Error'; throw "'Status' must be Compliant, Non-compliant, Unknown or Unreachable (got '$($hRes['Status'])')" }
                } else {
                    $bApp = $hRes['Applicable']
                    if ($bApp -eq $true -and $bApp -is [bool])      { $sStatus = 'Non-compliant' }
                    elseif ($bApp -eq $false -and $bApp -is [bool]) { $sStatus = 'Compliant' }
                    elseif ($null -eq $bApp)                        { $sStatus = 'Unknown' }
                    else { throw "'Applicable' must be `$true, `$false or `$null" }
                }
            } catch {
                $sDetails = "Check error: $($_.Exception.Message)"
            }
            [PSCustomObject][ordered]@{
                Check       = $sName
                Status      = $sStatus
                Severity    = $hMeta['Severity']
                Details     = $sDetails
                Description = $hMeta['Description']
                Remediation = $hMeta['Remediation']
            }
        }

        # Evaluates the checks on one server and adds its Compliance page and summary row.
        # $hData holds the collected topics plus 'Connection' (Server, Reachable, Error).
        function Add-ServerCompliance {
            Param([string]$sServer, [int]$iSpecStart, $oConnection, [hashtable]$hCollectionErrors = @{})
            $hData = @{}
            foreach ($sTopic in $aTopicNames) { if ($hSel[$sTopic]) { $hData[$sTopic] = @() } }
            foreach ($hSpec in @($aSpecs | Where-Object { $_.Tab -eq $sServer -and $_.Data })) {
                $sTopic = $hTitleTopic[$hSpec.Title]
                if (-not $sTopic -and $hSpec.Title -like 'Events - *') { $sTopic = 'EventEntries' }
                if ($sTopic) { $hData[$sTopic] = @($hData[$sTopic]) + @($hSpec.Data) }
            }
            $hData['Connection'] = @($oConnection)
            $aCompliance = @(foreach ($sCheck in ($Compliance.Keys | Sort-Object)) {
                Invoke-ComplianceCheck -sName $sCheck -oCheck $Compliance[$sCheck] -hData $hData -sServer $sServer -hCollectionErrors $hCollectionErrors
            })
            # Placed first in the server tab.
            $aSpecs.Insert($iSpecStart, @{ Tab = $sServer; Title = 'Compliance'; Name = 'Check'; Data = $aCompliance
                ColumnOrder = @('Check', 'Status', 'Severity', 'Details', 'Description', 'Remediation')
                NoSort = $true })
            $iNonCompliant = @($aCompliance | Where-Object { $_.Status -eq 'Non-compliant' }).Count
            $aProblem = @($aCompliance | Where-Object { $_.Status -ne 'Compliant' })
            $sResult = if ($iNonCompliant) { 'Non-compliant' }
                elseif (@($aCompliance | Where-Object { $_.Status -eq 'Error' }).Count) { 'Error' }
                elseif (@($aCompliance | Where-Object { $_.Status -eq 'Unreachable' }).Count) { 'Unreachable' }
                elseif (@($aCompliance | Where-Object { $_.Status -eq 'Unknown' }).Count) { 'Unknown' }
                else { 'Compliant' }
            $sDetails = if ($aProblem.Count) { ($aProblem | ForEach-Object { "$($_.Check) [$($_.Status)] : $($_.Details)" }) -join "`n" }
                else { ($aCompliance | ForEach-Object { "$($_.Check) : $($_.Details)" }) -join "`n" }
            $aSummary.Add([PSCustomObject][ordered]@{ Server = $sServer; Result = $sResult; Details = $sDetails })
            if (-not $oConnection.Reachable) {
                Write-Host "Server audit: '$sServer' compliance - $sResult; $($aCompliance.Count) check(s) not evaluated." -ForegroundColor Cyan
            } else {
                    $iUnknown = @($aCompliance | Where-Object { $_.Status -eq 'Unknown' }).Count
                    Write-Host "Server audit: '$sServer' compliance - $iNonCompliant non-compliant, $iUnknown unknown check(s) out of $($aCompliance.Count)." -ForegroundColor Cyan
            }
        }

        # Base collection split into four scriptblocks (summary / services /
        # features / hotfixes) so each runs as its own Update-InnerProgress
        # step. Lumping them in a single Invoke-Command hid which piece was
        # slow: Get-WindowsFeature and Win32_QuickFixEngineering can both
        # take minutes on some servers, and the progress bar looked frozen.

        $sbSummary = {
            $os  = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
            $cs  = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
            $aIp = @((Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction SilentlyContinue).IPAddress |
                Where-Object { $_ -and $_ -notmatch ':' })
            $iUbr = try { [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR -ErrorAction Stop).UBR } catch { $null }
            [PSCustomObject][ordered]@{
                ComputerName      = $env:COMPUTERNAME
                Domain            = $cs.Domain
                OS                = $os.Caption
                ProductType       = $os.ProductType
                Version           = $os.Version
                Build             = $os.BuildNumber
                UBR               = $iUbr
                FullBuild         = if ($null -ne $iUbr) { "$($os.Version).$iUbr" } else { $null }
                Architecture      = $os.OSArchitecture
                InstallDate       = $os.InstallDate
                LastBootUpTime    = $os.LastBootUpTime
                Manufacturer      = $cs.Manufacturer
                Model             = $cs.Model
                LogicalProcessors = $cs.NumberOfLogicalProcessors
                MemoryGB          = if ($cs.TotalPhysicalMemory) { [math]::Round($cs.TotalPhysicalMemory / 1GB, 1) } else { $null }
                IPv4Addresses     = ($aIp -join ', ')
            }
        }

        $sbServices = {
            Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
                [PSCustomObject][ordered]@{
                    Name        = $_.Name
                    DisplayName = $_.DisplayName
                    State       = $_.State
                    StartMode   = $_.StartMode
                    RunAs       = $_.StartName
                    # ProcessId of the hosting process, or $null when the service
                    # is stopped. Win32_Service reports 0 for a stopped service,
                    # but PID 0 is a real row (System Idle Process) in the snapshot,
                    # so a literal 0 would render as a misleading link to it -
                    # null renders blank and links nowhere. Add-ServiceProcessCorrelation
                    # already ignores PID <= 0 when joining by process.
                    ProcessId   = if ($_.ProcessId -gt 0) { $_.ProcessId } else { $null }
                    PathName    = $_.PathName
                }
            } | Sort-Object DisplayName
        }

        # Hotfixes read from the CBS (Component-Based Servicing) registry hive
        # rather than Win32_QuickFixEngineering. The WMI provider is known to
        # spin for tens of minutes - or hang outright - on some servers with
        # a stuck CBS/WU worker, freezing the whole audit; the registry is a
        # plain kernel-level enumeration that returns in milliseconds even on
        # a server with thousands of packages, and "no updates installed"
        # returns instantly. The trade-off: CBS packages don't expose the
        # Description / InstalledBy fields that WMI synthesised, so those
        # columns are left blank.
        #
        # CBS emits one subkey per (KB, component) so a single KB touching 20
        # components appears 20 times; we dedupe on KB and keep the earliest
        # InstallTime seen. InstallTime is stored as a split FILETIME
        # (InstallTimeHigh/InstallTimeLow, each a UInt32) that reassembles to
        # a 64-bit tick count.
        $sbHotfixes = {
            $sReg = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
            if (-not (Test-Path $sReg)) { return }

            $hByKb = @{}
            foreach ($oKey in (Get-ChildItem $sReg -ErrorAction SilentlyContinue)) {
                if ($oKey.PSChildName -notmatch '(?i)KB(\d+)') { continue }
                $sKb = 'KB' + $matches[1]

                $iHigh = $oKey.GetValue('InstallTimeHigh')
                $iLow  = $oKey.GetValue('InstallTimeLow')
                $dInst = $null
                if ($null -ne $iHigh -and $null -ne $iLow) {
                    try {
                        $lFt = ([long][UInt32]$iHigh -shl 32) -bor [long][UInt32]$iLow
                        $dInst = [DateTime]::FromFileTime($lFt)
                    } catch {}
                }

                if (-not $hByKb.ContainsKey($sKb)) {
                    $hByKb[$sKb] = $dInst
                } elseif ($dInst -and (-not $hByKb[$sKb] -or $dInst -lt $hByKb[$sKb])) {
                    $hByKb[$sKb] = $dInst
                }
            }

            $hByKb.Keys | ForEach-Object {
                [PSCustomObject][ordered]@{
                    HotFixID    = $_
                    Description = ''
                    InstalledBy = ''
                    InstalledOn = $hByKb[$_]
                }
            } | Sort-Object -Property @{ Expression = {
                if ($_.InstalledOn) { $_.InstalledOn } else { [DateTime]::MinValue }
            } } -Descending
        }

        # Collect everything first; build the section files in a single pass afterwards so
        # the section ids stay globally unique and contiguous.
        $aSpecs     = [System.Collections.Generic.List[object]]::new()
        $aGpResults = [System.Collections.Generic.List[object]]::new()
        $aTabs      = @()
        $aSummary   = [System.Collections.Generic.List[object]]::new()
        $iServer    = 0

        $aLocalNames = @('.', 'localhost', '127.0.0.1', '::1', $env:COMPUTERNAME)
        $sDnsSuffix = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName
        if ($env:COMPUTERNAME -and $sDnsSuffix) { $aLocalNames += "$env:COMPUTERNAME.$sDnsSuffix" }
        foreach ($sServer in $aWorkServers) {
            $iServer++
            Write-Progress -Id 1 -Activity $sCallerName `
                -Status "Auditing $sServer ($iServer/$($Servers.Count))..." `
                -PercentComplete ([int](($iServer / [math]::Max($Servers.Count, 1)) * 100))
            $script:iStep = 0

            $hSessionParams = @{ ComputerName = $sServer; ErrorAction = 'Stop' }
            if ($Credential) { $hSessionParams.Credential = $Credential }

            $oSession = $null
            $hCollect = @{}
            try {
                if ($sServer -in $aLocalNames -or $sServer.TrimEnd('.') -in $aLocalNames) {
                    if ($Credential) { Write-Verbose "Local audit of '$sServer' uses the current account, not -Credential." }
                } else {
                    $oSession = New-PSSession @hSessionParams
                    $hCollect.Session = $oSession
                }
            } catch {
                $oSessionError = $_
                $bAccessDenied = $oSessionError.CategoryInfo.Category -in 'PermissionDenied', 'AuthenticationError' -or
                    $oSessionError.FullyQualifiedErrorId -match '^AccessDenied(?:,|$)' -or
                    ($oSessionError.Exception -is [System.Management.Automation.Remoting.PSRemotingTransportException] -and
                        $oSessionError.Exception.ErrorCode -in 5, -2147024891)
                $sConnResult = if ($bAccessDenied) { 'Error' } else { 'Unreachable' }
                $sConnError = if ($bAccessDenied) { "WinRM access or authentication failed: $($oSessionError.Exception.Message)" }
                    else { "Cannot open a session: $($oSessionError.Exception.Message)" }
                Write-Warning "$sCallerName : '$sServer' - $sConnError"
                $aTabs += $sServer
                $iUnreachStart = $aSpecs.Count
                $oConnection = [PSCustomObject]@{ Server = $sServer; Reachable = $false; Result = $sConnResult; Error = $sConnError }
                $aSpecs.Add(@{ Tab = $sServer; Title = 'Collection error'; Name = 'Server'
                    Data = @($oConnection) })
                if ($Compliance -and $Compliance.Count) {
                    Add-ServerCompliance -sServer $sServer -iSpecStart $iUnreachStart -oConnection $oConnection
                } else {
                    $aSummary.Add([PSCustomObject][ordered]@{ Server = $sServer; Result = $sConnResult; Details = $sConnError })
                }
                continue
            }

            $aTabs += $sServer
            $iSpecStart = $aSpecs.Count
            $hCollectionErrors = @{}
            try {
                # --- Base info: summary / services / features / hotfixes ---
                # Split into four Invoke-Command calls so each advances the
                # inner progress bar independently: Get-WindowsFeature and
                # Win32_QuickFixEngineering can each take minutes and would
                # otherwise stall a single "base info" step with no feedback.
                $oBase = [PSCustomObject]@{ Summary = $null; Services = @(); Features = @(); Hotfixes = @() }

                if ($hSel.SystemSummary) {
                    Update-InnerProgress 'System summary'
                    try { $oBase.Summary = Invoke-Command @hCollect -ScriptBlock $sbSummary }
                    catch { Write-Warning "$sCallerName : '$sServer' system summary - $($_.Exception.Message)" }
                }

                if ($oBase.Summary)  { $aSpecs.Add(@{ Tab = $sServer; Title = 'System Summary';  Name = 'ComputerName'; Data = @($oBase.Summary) }) }

                if ($bNeedServices) {
                    Update-InnerProgress 'Services'
                    try { $oBase.Services = @(Invoke-Command @hCollect -ScriptBlock $sbServices) }
                    catch { Write-Warning "$sCallerName : '$sServer' services - $($_.Exception.Message)" }
                }

                if ($hSel.RolesFeatures) {
                    Update-InnerProgress 'Roles & Features'
                    try {
                        $aFeatures = @(Get-WindowsFeatureInventory @hCollect -ErrorAction Stop)
                        $oIisFeature = $aFeatures | Where-Object { $_.Name -in 'Web-Server', 'IIS-WebServerRole' -and $null -eq $_.Installed } | Select-Object -First 1
                        if ($oIisFeature) { throw "IIS feature '$($oIisFeature.Name)' has an indeterminate state: $($oIisFeature.State)." }
                        # Keep the existing RolesFeatures identifier for IIS checks.
                        $oBase.Features = @($aFeatures | Where-Object Installed | Select-Object -Property @(
                            @{ Name = 'Name'; Expression = { if ($_.Name -eq 'IIS-WebServerRole') { 'Web-Server' } else { $_.Name } } }
                            'DisplayName', 'FeatureType', 'Installed', 'State'
                            @{ Name = 'NativeName'; Expression = { $_.Name } }
                        ))
                    }
                    catch {
                        $sFeatureError = $_.Exception.Message
                        $hCollectionErrors['RolesFeatures'] = $sFeatureError
                        Write-Warning "$sCallerName : '$sServer' roles & features - $sFeatureError"
                        $aSpecs.Add(@{ Tab = $sServer; Title = 'Roles & Features - Collection error'; Name = 'Topic'
                            Data = @([PSCustomObject]@{ Topic = 'Roles & Features'; Error = $sFeatureError }) })
                    }
                }

                if ($hSel.Hotfixes) {
                    Update-InnerProgress 'Hotfixes'
                    try { $oBase.Hotfixes = @(Invoke-Command @hCollect -ScriptBlock $sbHotfixes) }
                    catch { Write-Warning "$sCallerName : '$sServer' hotfixes - $($_.Exception.Message)" }
                }

                # --- Network adapters (reused module function) ---
                if ($hSel.NetworkAdapters) { Update-InnerProgress 'Network'
                try {
                    $aNet = @(Get-IPConfiguration @hCollect)
                    if ($aNet.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Network Adapters'; Name = 'InterfaceName'; Data = $aNet }) }
                } catch { Write-Warning "$sCallerName : '$sServer' network - $($_.Exception.Message)" } }

                # --- Network routes (reused module function) ---
                if ($hSel.NetworkRoutes) { Update-InnerProgress 'Routes'
                try {
                    $aRoute = @(Get-NetworkRoute @hCollect)
                    if ($aRoute.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Network Routes'; Name = 'Destination'; Data = $aRoute }) }
                } catch { Write-Warning "$sCallerName : '$sServer' routes - $($_.Exception.Message)" } }

                # --- Disks / volumes (reused module function) ---
                if ($hSel.Disks) { Update-InnerProgress 'Volumes'
                try {
                    $aVol = @(Get-Volume @hCollect |
                        Where-Object { $_.Size -gt 0 } |
                        ForEach-Object {
                            [PSCustomObject][ordered]@{
                                DriveLetter  = $_.DriveLetter
                                Label        = $_.FileSystemLabel
                                FileSystem   = $_.FileSystem
                                DriveType    = "$($_.DriveType)"
                                SizeGB       = [math]::Round($_.Size / 1GB, 1)
                                FreeGB       = [math]::Round($_.SizeRemaining / 1GB, 1)
                                FreePercent  = if ($_.Size) { [math]::Round(($_.SizeRemaining / $_.Size) * 100, 1) } else { $null }
                                HealthStatus = "$($_.HealthStatus)"
                            }
                        } | Sort-Object DriveLetter)
                    if ($aVol.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Disks / Volumes'; Name = 'DriveLetter'; Data = $aVol }) }
                } catch { Write-Warning "$sCallerName : '$sServer' volumes - $($_.Exception.Message)" } }

                # --- Hosts file entries (reused module function; Hostnames array joined for display) ---
                if ($hSel.HostsFile) { Update-InnerProgress 'Hosts file'
                try {
                    $aHostsFile = @(Get-HostsFileEntry @hCollect |
                        Select-Object IPAddress, @{ Name = 'Hostnames'; Expression = { $_.Hostnames -join ', ' } })
                    if ($aHostsFile.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Hosts File'; Name = 'IPAddress'; Data = $aHostsFile }) }
                } catch { Write-Warning "$sCallerName : '$sServer' hosts file - $($_.Exception.Message)" } }

                # --- Installed applications (reused module function) ---
                if ($hSel.InstalledApps) { Update-InnerProgress 'Apps'
                try {
                    $aApps = @(Get-InstalledPrograms @hCollect -ProgramAndFeatures -AllUsers |
                        Select-Object Name, Version, Publisher, InstallDate, Scope, User |
                        Sort-Object Name)
                    if ($aApps.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Installed Applications'; Name = 'Name'; Data = $aApps }) }
                } catch { Write-Warning "$sCallerName : '$sServer' apps - $($_.Exception.Message)" } }

                # --- Local users / groups (reused module functions) ---
                if ($hSel.LocalUsers) { Update-InnerProgress 'Local users'
                try {
                    $aUsers = @(Get-LocalUserAccount @hCollect)
                    if ($aUsers.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Local Users'; Name = 'Name'; Data = $aUsers }) }
                } catch { Write-Warning "$sCallerName : '$sServer' local users - $($_.Exception.Message)" } }

                # Reset first so a failed collection can't leak the previous
                # server's groups into this server's share-principal resolution.
                $aGroups = @()
                if ($bNeedGroups) { Update-InnerProgress 'Local groups'
                try {
                    $aGroups = @(Get-LocalGroupMembership @hCollect)
                    if ($hSel.LocalGroups -and $aGroups.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Local Groups'; Name = 'Name'; Data = $aGroups }) }
                } catch { Write-Warning "$sCallerName : '$sServer' local groups - $($_.Exception.Message)" } }

                # --- Opened sessions / logged-on users (reused module function) ---
                if ($hSel.Sessions) { Update-InnerProgress 'Sessions'
                try {
                    $aSess = @(Get-OpenedSessions @hCollect |
                        Select-Object Domain, Name, LogonType, AuthenticationPackage, StartTime, LogonId |
                        Sort-Object LogonId -Unique)
                    if ($aSess.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Opened Sessions'; Name = 'Name'; Data = $aSess }) }
                } catch { Write-Warning "$sCallerName : '$sServer' sessions - $($_.Exception.Message)" } }

                # --- Shares (reused module function: share-level + NTFS root permissions) ---
                # Reuses the audit session. -IncludeRegistryShares / -IncludeWmiShares add
                # permission-tolerant enumeration (LanmanServer registry + Win32_Share) merged
                # with Get-SmbShare, so configured shares an account can't "see" via SMB still
                # appear (with a Source column showing where each was found). -ExcludeSystem
                # $false keeps the administrative shares (C$, ADMIN$, IPC$, ...) in the report.
                if ($hSel.Shares) { Update-InnerProgress 'Shares'
                try {
                    $aShares = @(Get-FileServerShares @hCollect -IncludeNTFS -ExcludeSystem $false `
                        -IncludeRegistryShares -IncludeWmiShares)
                    if ($aShares.Count) {
                        # Shares table: hide the per-server column (the whole tab is
                        # this server) and the verbose full-rights NTFS column - the
                        # lightweight ntfsPrincipals (names only) is shown instead,
                        # with the rights broken out in the detail table below.
                        $aSpecs.Add(@{ Tab = $sServer; Title = 'Shares'; Name = 'name'; Data = $aShares
                            ColumnOrder = @('name', 'path', 'description', 'shareState', 'sharePermissions', 'ntfsPrincipals', 'source')
                            Hidden = @('server', 'owner', 'ntfsPermissions') })
                        # Per-(share, principal) access matrix below the Shares table:
                        # exactly which group/user has which share + NTFS right.
                        # path/source/server are dropped here (already in Shares).
                        $aShareDetail = @(Expand-SharePermissionDetail -Share $aShares)
                        if ($aShareDetail.Count) {
                            # Resolve each principal's direct AD members (host-side,
                            # best-effort) into a 'members' column so the detail also
                            # answers "who is actually in that group".
                            try { Add-SharePrincipalMembers -Detail $aShareDetail -LocalGroup $aGroups }
                            catch { Write-Warning "$sCallerName : '$sServer' principal members - $($_.Exception.Message)" }
                            $aSpecs.Add(@{ Tab = $sServer; Title = 'Share Access Detail'; Name = 'principal'
                                Data = $aShareDetail
                                ColumnOrder = @('share', 'principal', 'sharePermission', 'ntfsPermission', 'members')
                                Hidden = @('server', 'path', 'source', 'owner')
                                Sort = @('share', 'principal') })
                        }
                    }
                } catch { Write-Warning "$sCallerName : '$sServer' shares - $($_.Exception.Message)" } }

                # --- Services / Roles & Features / Hotfixes ---
                if ($hSel.Services -and $oBase.Services -and @($oBase.Services).Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Services';         Name = 'DisplayName'; Data = @($oBase.Services); Linkable = @('ProcessId') }) }
                if ($oBase.Features -and @($oBase.Features).Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Roles & Features'; Name = 'DisplayName'; Data = @($oBase.Features) }) }

                # --- Third-party drivers (reused module function) ---
                if ($hSel.Drivers) { Update-InnerProgress 'Drivers'
                try {
                    $aDrv = @(Get-ThirdPartyDriver @hCollect)
                    if ($aDrv.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Third-Party Drivers'; Name = 'Device'; Data = $aDrv; Sort = @('Provider', 'Device') }) }
                } catch { Write-Warning "$sCallerName : '$sServer' drivers - $($_.Exception.Message)" } }
                if ($oBase.Hotfixes -and @($oBase.Hotfixes).Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Hotfixes';         Name = 'HotFixID'; Data = @($oBase.Hotfixes); Sort = @(@{ InstalledOn = 'DESC' }) }) }

                # --- Pending reboot (reused module function) ---
                if ($hSel.PendingReboot) { Update-InnerProgress 'Pending reboot'
                try {
                    $aReboot = @(Get-PendingReboot @hCollect)
                    if ($aReboot.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Pending Reboot'; Name = 'RebootPending'; Data = $aReboot }) }
                } catch { Write-Warning "$sCallerName : '$sServer' pending reboot - $($_.Exception.Message)" } }

                # --- Windows Update configuration / status (reused module function) ---
                if ($hSel.WindowsUpdate) { Update-InnerProgress 'Windows update'
                try {
                    $aWu = @(Get-WindowsUpdateConfiguration @hCollect)
                    if ($aWu.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Windows Update'; Name = 'NotificationLevel'; Data = $aWu }) }
                } catch { Write-Warning "$sCallerName : '$sServer' windows update - $($_.Exception.Message)" } }

                # --- Time synchronization (reused module function; opens its own connection) ---
                if ($hSel.TimeSync) { Update-InnerProgress 'Time sync'
                try {
                    $hTimeParams = @{ ComputerName = $sServer }
                    if ($Credential) { $hTimeParams.Credential = $Credential }
                    $aTime = @(Get-W32TimeConfiguration @hTimeParams)
                    if ($aTime.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Time Synchronization'; Name = 'CurrentSource'; Data = $aTime }) }
                } catch { Write-Warning "$sCallerName : '$sServer' time sync - $($_.Exception.Message)" } }

                # --- Framework & PowerShell versions (reused module functions) ---
                if ($hSel.Versions) { Update-InnerProgress 'Versions'
                try {
                    $oDotNet = Get-DotNetVersions @hCollect
                    if ($oDotNet) {
                        try {
                            $oPsv = Get-PSVersion @hCollect
                            if ($oPsv -and $oPsv.PSVersion) { $oDotNet | Add-Member -NotePropertyName 'PowerShell' -NotePropertyValue "$($oPsv.PSVersion)" -Force }
                        } catch {}
                        $aSpecs.Add(@{ Tab = $sServer; Title = 'Framework & PowerShell Versions'; Name = 'PowerShell'; Data = @($oDotNet) })
                    }
                } catch { Write-Warning "$sCallerName : '$sServer' versions - $($_.Exception.Message)" } }

                # --- IIS sites & bindings (reused module function; nothing returned when IIS is absent) ---
                if ($hSel.IISSites) { Update-InnerProgress 'IIS sites'
                try {
                    $aIis = @(Get-IISSiteBinding @hCollect)
                    if ($aIis.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'IIS Sites & Bindings'; Name = 'Site'; Data = $aIis
                        ColumnOrder = @('Site', 'State', 'Protocol', 'IPAddress', 'Port', 'HostHeader', 'Listening', 'SslFlags', 'AppPool', 'RuntimeVersion', 'PipelineMode', 'AppPoolIdentity', 'PhysicalPath')
                        Hidden = @('SiteId', 'BindingInformation', 'CertificateHash', 'Enable32Bit') }) }
                } catch { Write-Warning "$sCallerName : '$sServer' IIS sites - $($_.Exception.Message)" } }

                $aIisApp = @()
                if ($hSel.IISApplications) { Update-InnerProgress 'IIS applications'
                try {
                    $hIisApp = @{}
                    if ($bHttpOnlyScan) { $hIisApp.HttpOnlyContentScan = $true }
                    $aIisApp = @(Get-IISApplication @hCollect @hIisApp)
                    if ($aIisApp.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'IIS Applications'; Name = 'Application'; Data = $aIisApp
                        ColumnOrder = @('Application', 'SiteState', 'Bindings', 'AppPool', 'RuntimeVersion', 'PipelineMode', 'PoolIdentity', 'ServerSideFiles', 'HasBin', 'BinDllCount', 'HasGlobalAsax', 'TargetFramework', 'CompilationDebug', 'AuthenticationMode', 'WorkerProcessIds', 'AspNetLoaded', 'LastLogWrite', 'PhysicalPath')
                        Hidden = @('SiteId', 'Site', 'Path') }) }
                } catch { Write-Warning "$sCallerName : '$sServer' IIS applications - $($_.Exception.Message)" } }

                # Assembly copies, including copies embedded in IIS application folders when those were collected.
                if ($hSel.AssemblyCopies) { Update-InnerProgress 'Assembly copies'
                try {
                    $hAsm = @{ Name = $AssemblyName }
                    if ($hSel.IISApplications -and $aIisApp) {
                        $hAsm.ExtraPath = @($aIisApp | Where-Object { $_.PhysicalPath -and $_.PathExists } | ForEach-Object { $_.PhysicalPath } | Select-Object -Unique)
                    }
                    $aAsm = @(Get-DotNetAssemblyCopy @hCollect @hAsm | Sort-Object Path -Unique)
                    if ($aAsm.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = '.NET Assembly Copies'; Name = 'Path'; Data = $aAsm
                        ColumnOrder = @('Assembly', 'Version', 'Runtime', 'Location', 'LastWriteTime', 'Path') }) }
                } catch { Write-Warning "$sCallerName : '$sServer' assembly copies - $($_.Exception.Message)" } }

                # --- Listening ports + process snapshot, correlated by PID ---
                # Collect both, then cross-link them (and the services collected
                # earlier) with Add-ServiceProcessCorrelation - a separate data
                # step, so the report can hop port -> process (via PID) and
                # port/process -> service. $aPorts/$aProc are reset each server
                # so a failed collection can't leak the previous server's data
                # into the correlation. The specs below only declare rendering
                # and the clickable links (ProcessId -> Process Snapshot rows,
                # whose Name property is the PID; Service -> Services rows).
                $aPorts = @()
                if ($hSel.ListeningPorts) {
                    Update-InnerProgress 'Listening ports'
                    try { $aPorts = @(Get-ListeningPort @hCollect) }
                    catch { Write-Warning "$sCallerName : '$sServer' listening ports - $($_.Exception.Message)" }
                }

                $aProc = @()
                if ($hSel.Processes) {
                    Update-InnerProgress 'Processes'
                    try { $aProc = @(Get-ProcessSnapshot @hCollect) }
                    catch { Write-Warning "$sCallerName : '$sServer' processes - $($_.Exception.Message)" }
                }

                if ($hSel.ListeningPorts -or $hSel.Processes) {
                    try {
                        Add-ServiceProcessCorrelation -Process $aProc -ListeningPort $aPorts -Service @($oBase.Services)
                    } catch { Write-Warning "$sCallerName : '$sServer' service correlation - $($_.Exception.Message)" }
                }

                if ($aPorts.Count) {
                    $aSpecs.Add(@{ Tab = $sServer; Title = 'Listening Ports'; Name = 'LocalPort'
                        Data = $aPorts; Sort = @('Protocol', 'LocalPort')
                        ColumnOrder = @('Protocol', 'LocalAddress', 'LocalPort', 'ProcessId', 'ProcessName', 'Service', 'ProcessPath')
                        Linkable = @('ProcessId', 'Service') })
                }
                if ($aProc.Count) {
                    $aSpecs.Add(@{ Tab = $sServer; Title = 'Process Snapshot'; Name = 'ProcessId'
                        Data = $aProc
                        ColumnOrder = @('Name', 'ProcessId', 'ParentName', 'ParentProcessId', 'Service', 'User', 'Path', 'FileVersion', 'ProductVersion', 'ProductName', 'CompanyName', 'FileDescription', 'OriginalFilename', 'SignatureStatus', 'Signer', 'SHA256', 'FileCreated', 'FileModified', 'StartTime', 'Modules', 'CommandLine')
                        Linkable = @('Service') })
                }

                # --- Startup items (reused module function) ---
                if ($hSel.StartupItems) { Update-InnerProgress 'Startup items'
                try {
                    $aStartup = @(Get-StartupItem @hCollect)
                    if ($aStartup.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Startup Items'; Name = 'Name'; Data = $aStartup }) }
                } catch { Write-Warning "$sCallerName : '$sServer' startup items - $($_.Exception.Message)" } }

                # --- Scheduled tasks, non-Microsoft (reused module function) ---
                if ($hSel.ScheduledTasks) { Update-InnerProgress 'Scheduled tasks'
                try {
                    $aTasks = @(Get-NonMicrosoftScheduledTask @hCollect)
                    if ($aTasks.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Scheduled Tasks'; Name = 'TaskName'; Data = $aTasks }) }
                } catch { Write-Warning "$sCallerName : '$sServer' scheduled tasks - $($_.Exception.Message)" } }

                # --- Local password & lockout policy (reused module function) ---
                if ($hSel.PasswordPolicy) { Update-InnerProgress 'Password policy'
                try {
                    $aPwd = @(Get-LocalPasswordPolicy @hCollect)
                    if ($aPwd.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Local Password Policy'; Name = 'MinimumPasswordLength'; Data = $aPwd }) }
                } catch { Write-Warning "$sCallerName : '$sServer' password policy - $($_.Exception.Message)" } }

                # --- User Rights Assignment (reused module function; Accounts array joined) ---
                if ($hSel.UserRights) { Update-InnerProgress 'User rights'
                try {
                    $aUra = @(Get-UserRightsAssignment @hCollect |
                        Select-Object Privilege, @{ Name = 'Accounts'; Expression = { $_.Accounts -join '; ' } })
                    if ($aUra.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'User Rights Assignment'; Name = 'Privilege'; Data = $aUra }) }
                } catch { Write-Warning "$sCallerName : '$sServer' user rights - $($_.Exception.Message)" } }

                # --- Audit policy (reused module function) ---
                if ($hSel.AuditPolicy) { Update-InnerProgress 'Audit policy'
                try {
                    $aAudit = @(Get-AuditPolicySetting @hCollect)
                    if ($aAudit.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Audit Policy'; Name = 'Subcategory'; Data = $aAudit }) }
                } catch { Write-Warning "$sCallerName : '$sServer' audit policy - $($_.Exception.Message)" } }

                # --- PowerShell logging configuration (reused module function) ---
                if ($hSel.PowerShellLogging) { Update-InnerProgress 'Powershell logging'
                try {
                    $aPsLog = @(Get-PowerShellLoggingConfiguration @hCollect)
                    if ($aPsLog.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'PowerShell Logging'; Name = 'ScriptBlockLogging'; Data = $aPsLog }) }
                } catch { Write-Warning "$sCallerName : '$sServer' powershell logging - $($_.Exception.Message)" } }

                # --- Security posture: firewall / SMB / Defender / BitLocker / certificates ---
                if ($hSel.Firewall) { Update-InnerProgress 'Firewall'
                try {
                    $aFw = @(Get-FirewallProfileStatus @hCollect)
                    if ($aFw.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Firewall Profiles'; Name = 'Profile'; Data = $aFw }) }
                } catch { Write-Warning "$sCallerName : '$sServer' firewall - $($_.Exception.Message)" } }

                # Inbound Allow rules of the effective (enabled + adapter-bound) profiles only.
                if ($hSel.FirewallRules) { Update-InnerProgress 'Firewall rules'
                try {
                    $aFwRules = @(Get-FirewallRule @hCollect -ActiveProfilesOnly)
                    if ($aFwRules.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Firewall Rules (inbound allow)'; Name = 'DisplayName'; Data = $aFwRules }) }
                } catch { Write-Warning "$sCallerName : '$sServer' firewall rules - $($_.Exception.Message)" } }

                if ($hSel.RDP) { Update-InnerProgress 'RDP'
                try {
                    $aRdp = @(Get-RDPConfiguration @hCollect)
                    if ($aRdp.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'RDP Configuration'; Name = 'RDPEnabled'; Data = $aRdp }) }
                } catch { Write-Warning "$sCallerName : '$sServer' RDP - $($_.Exception.Message)" } }

                # Security Options - the full local policy (secedit [Registry Values]), with each
                # option named dynamically from the host's own sceregvl.inf + MUI resources
                # (no hard-coded table). Supersedes the earlier UAC/LSA-only registry snapshot.
                if ($hSel.SecurityOptions) { Update-InnerProgress 'Security options'
                try {
                    $aSecOpt = @(Get-LocalSecurityOption @hCollect)
                    if ($aSecOpt.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Security Options'; Name = 'Option'; Data = $aSecOpt; Sort = @('Option') }) }
                } catch { Write-Warning "$sCallerName : '$sServer' security options - $($_.Exception.Message)" } }

                # Local GPO Administrative Templates - registry.pol (Machine + User) decoded against
                # the host's ADMX/ADML catalog. This is the local policy that gpresult often omits.
                if ($hSel.AdministrativeTemplates) { Update-InnerProgress 'Administrative templates'
                try {
                    $aAdmTpl = @(Get-LocalAdministrativeTemplate @hCollect)
                    if ($aAdmTpl.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Administrative Templates (Local GPO)'; Name = 'Policy'; Data = $aAdmTpl; Sort = @('Scope', 'Policy') }) }
                } catch { Write-Warning "$sCallerName : '$sServer' administrative templates - $($_.Exception.Message)" } }

                if ($hSel.SMB) { Update-InnerProgress 'SMB config'
                try {
                    $aSmb = @(Get-SmbServerSecurityConfiguration @hCollect)
                    if ($aSmb.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'SMB Server Configuration'; Name = 'EnableSMB1Protocol'; Data = $aSmb }) }
                } catch { Write-Warning "$sCallerName : '$sServer' SMB config - $($_.Exception.Message)" } }

                if ($hSel.Defender) { Update-InnerProgress 'Defender'
                try {
                    $aDef = @(Get-DefenderStatus @hCollect)
                    if ($aDef.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Windows Defender'; Name = 'AMServiceEnabled'; Data = $aDef }) }
                } catch { Write-Warning "$sCallerName : '$sServer' Defender - $($_.Exception.Message)" } }

                if ($hSel.DefenderExclusions) { Update-InnerProgress 'Defender exclusions'
                try {
                    $aDefExcl = @(Get-DefenderExclusion @hCollect)
                    if ($aDefExcl.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Defender Exclusions'; Name = 'Value'; Data = $aDefExcl; Sort = @('Type', 'Value') }) }
                } catch { Write-Warning "$sCallerName : '$sServer' Defender exclusions - $($_.Exception.Message)" } }

                # Windows Security Center (root\SecurityCenter2) - client OS only; empty on Server.
                if ($hSel.SecurityCenter) { Update-InnerProgress 'Security center'
                try {
                    $aWsc = @(Get-SecurityCenterProduct @hCollect)
                    if ($aWsc.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Windows Security Center'; Name = 'ProductName'; Data = $aWsc }) }
                } catch { Write-Warning "$sCallerName : '$sServer' security center - $($_.Exception.Message)" } }

                if ($hSel.BitLocker) { Update-InnerProgress 'BitLocker'
                try {
                    $aBl = @(Get-BitLockerStatus @hCollect)
                    if ($aBl.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'BitLocker'; Name = 'MountPoint'; Data = $aBl }) }
                } catch { Write-Warning "$sCallerName : '$sServer' BitLocker - $($_.Exception.Message)" } }

                if ($hSel.Certificates) { Update-InnerProgress 'Certificates'
                try {
                    $aCert = @(Get-MachineCertificate @hCollect)
                    if ($aCert.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Machine Certificates'; Name = 'Subject'; Data = $aCert; Sort = @(@{ NotAfter = 'ASC' }) }) }
                } catch { Write-Warning "$sCallerName : '$sServer' certificates - $($_.Exception.Message)" } }

                # Trusted Root + intermediate CA stores (reuse Get-MachineCertificate -StoreName),
                # tagged with their store, to spot an unexpected trust anchor.
                if ($hSel.TrustedCertificates) { Update-InnerProgress 'Trusted certs'
                try {
                    $aRootCa = @(
                        @(Get-MachineCertificate @hCollect -StoreName Root | Select-Object @{ Name = 'Store'; Expression = { 'Root' } }, *) +
                        @(Get-MachineCertificate @hCollect -StoreName CA   | Select-Object @{ Name = 'Store'; Expression = { 'CA' } }, *)
                    )
                    if ($aRootCa.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Trusted Root & CA Certificates'; Name = 'Subject'; Data = $aRootCa; Sort = @('Store', 'Subject') }) }
                } catch { Write-Warning "$sCallerName : '$sServer' trusted certs - $($_.Exception.Message)" } }

                # --- GPO result (gpresult /h) as an inline iframe section ---
                # The HTML report is written to a sibling <basename>_items folder and embedded
                # inline in this server's tab via an iframe section (not the tab-level
                # ExternalSections mechanism, which would hide the other tables).
                if ($hSel.GPOResult) { Update-InnerProgress 'Gpresult'
                try {
                    $sGpHtml = Get-GPResultHtml @hCollect
                    if ($sGpHtml) {
                        $sGpFile = 'gpresult_' + ($sServer -replace '[^\w\-]', '_').ToLower() + '.html'
                        $aGpResults.Add([PSCustomObject]@{ FileName = $sGpFile; Html = $sGpHtml })
                        $aSpecs.Add(@{ Tab = $sServer; Title = 'GPO Result (gpresult)'; IFrameSrc = "${sBaseName}_items/$sGpFile" })
                    }
                } catch { Write-Warning "$sCallerName : '$sServer' gpresult - $($_.Exception.Message)" } }

                # --- Event log configuration (reused module function) ---
                if ($hSel.EventLogConfig) { Update-InnerProgress 'Event log config'
                try {
                    $aLogCfg = @(Get-EventLogConfiguration @hCollect -WindowsLogs $aWindowsLogs)
                    if ($aLogCfg.Count) { $aSpecs.Add(@{ Tab = $sServer; Title = 'Event Log Configuration'; Name = 'LogName'; Data = $aLogCfg }) }
                } catch { Write-Warning "$sCallerName : '$sServer' event log config - $($_.Exception.Message)" } }

                # --- Event entries: one table per populated log, newest first ---
                if ($hSel.EventEntries) { Update-InnerProgress 'Events'
                try {
                    $aEvents = @(Get-EventLogEntry @hCollect -WindowsLogs $aWindowsLogs -MaxEventsPerLog $MaxEventsPerLog)
                    if ($aEvents.Count) {
                        $aGrouped = $aEvents | Group-Object LogName
                        $aOrdered = $aGrouped | Sort-Object @{ Expression = { $_.Name -notin $aWindowsLogs } }, Name
                        foreach ($oGroup in $aOrdered) {
                            $aSpecs.Add(@{
                                Tab = $sServer; Title = "Events - $($oGroup.Name)"; Name = 'TimeCreated'
                                Data = @($oGroup.Group); NoSort = $true
                            })
                        }
                    }
                } catch { Write-Warning "$sCallerName : '$sServer' events - $($_.Exception.Message)" } }

                Write-Host "Server audit: '$sServer' collected." -ForegroundColor Cyan
            } finally {
                if ($oSession) { Remove-PSSession -Session $oSession -ErrorAction SilentlyContinue }
                Write-Progress -Id 2 -ParentId 1 -Activity $sServer -Completed
            }

            # --- Compliance: evaluate the checks on this server's collected data ---
            if ($Compliance -and $Compliance.Count) {
                Add-ServerCompliance -sServer $sServer -iSpecStart $iSpecStart -oConnection ([PSCustomObject]@{ Server = $sServer; Reachable = $true; Error = $null }) -hCollectionErrors $hCollectionErrors
            }
        }
        } # end of $sbAudit

        if ($ThrottleLimit -le 1 -or @($Servers).Count -le 1) {
            $aWorkServers = $Servers
            . $sbAudit
        } else {
            $aSpecs     = [System.Collections.Generic.List[object]]::new()
            $aGpResults = [System.Collections.Generic.List[object]]::new()
            $aTabs      = @()
            $aSummary   = [System.Collections.Generic.List[object]]::new()

            # Scriptblocks cannot cross runspaces: the compliance checks travel as text.
            $hComplianceText = $null
            if ($Compliance) {
                $hComplianceText = @{}
                foreach ($sCheck in $Compliance.Keys) {
                    $oCheck = $Compliance[$sCheck]
                    if ($oCheck -is [scriptblock]) { $hComplianceText[$sCheck] = $oCheck.ToString() }
                    else {
                        $hCopy = @{}
                        foreach ($sKey in $oCheck.Keys) { $hCopy[$sKey] = if ($oCheck[$sKey] -is [scriptblock]) { $oCheck[$sKey].ToString() } else { $oCheck[$sKey] } }
                        $hComplianceText[$sCheck] = $hCopy
                    }
                }
            }

            # The workers import the same non-system modules as the calling session.
            $aModulePaths = @(Get-Module | Where-Object {
                $_.Path -and $_.Path -notlike "$PSHOME*" -and $_.Path -notlike "$env:windir*" -and $_.Name -ne 'PSReadLine'
            } | ForEach-Object { $_.Path })

            $sWorker = {
                Param($hCtx)
                foreach ($sVar in $hCtx.Keys) { Set-Variable -Name $sVar -Value $hCtx[$sVar] }
                foreach ($sMod in $aModulePaths) { try { Import-Module -Name $sMod -DisableNameChecking -ErrorAction Stop } catch { Write-Warning "Cannot import module $sMod - $($_.Exception.Message)" } }
                if ($aComplianceText) {
                    $Compliance = @{}
                    foreach ($sCheck in $aComplianceText.Keys) {
                        $oText = $aComplianceText[$sCheck]
                        if ($oText -is [string]) { $Compliance[$sCheck] = [scriptblock]::Create($oText) }
                        else {
                            $hCopy = @{}
                            foreach ($sKey in $oText.Keys) { $hCopy[$sKey] = if ($sKey -eq 'Test') { [scriptblock]::Create($oText[$sKey]) } else { $oText[$sKey] } }
                            $Compliance[$sCheck] = $hCopy
                        }
                    }
                }
                $sbAudit = [scriptblock]::Create($sAuditText)
                . $sbAudit
                [PSCustomObject]@{ Specs = @($aSpecs); GpResults = @($aGpResults); Tabs = @($aTabs); Summary = @($aSummary) }
            }

            $oPool = [runspacefactory]::CreateRunspacePool(1, [Math]::Min($ThrottleLimit, @($Servers).Count))
            $oPool.Open()
            $aJobs = @()
            try {
                foreach ($sSrv in $Servers) {
                    $hCtx = @{
                        aWorkServers = @($sSrv); Servers = @($sSrv); hSel = $hSel; Credential = $Credential
                        sCallerName = $sCallerName; hTitleTopic = $hTitleTopic; aTopicNames = $aTopicNames
                        aComplianceText = $hComplianceText; Compliance = $null; sBaseName = $sBaseName
                        aWindowsLogs = $aWindowsLogs; MaxEventsPerLog = $MaxEventsPerLog; AssemblyName = $AssemblyName
                        bNeedServices = $bNeedServices; bNeedGroups = $bNeedGroups; aModulePaths = $aModulePaths
                        bHttpOnlyScan = $bHttpOnlyScan
                        sAuditText = $sbAudit.ToString()
                    }
                    $oPs = [powershell]::Create()
                    $oPs.RunspacePool = $oPool
                    [void]$oPs.AddScript($sWorker.ToString()).AddArgument($hCtx)
                    $aJobs += [PSCustomObject]@{ Server = $sSrv; Ps = $oPs; Handle = $oPs.BeginInvoke() }
                }
                Write-Host "Server audit: $(@($Servers).Count) server(s), up to $ThrottleLimit in parallel." -ForegroundColor Cyan
                while (@($aJobs | Where-Object { -not $_.Handle.IsCompleted }).Count) {
                    $iDone = @($aJobs | Where-Object { $_.Handle.IsCompleted }).Count
                    Write-Progress -Id 1 -Activity $sCallerName -Status "Auditing servers in parallel ($iDone/$(@($Servers).Count) done)..." `
                        -PercentComplete ([int](($iDone / @($Servers).Count) * 100))
                    Start-Sleep -Milliseconds 500
                }
                # Merged in the order of -Servers so the tabs stay stable.
                foreach ($oJob in $aJobs) {
                    try {
                        $oRes = $oJob.Ps.EndInvoke($oJob.Handle) | Select-Object -Last 1
                        foreach ($oW in $oJob.Ps.Streams.Warning) { Write-Warning "$($oW.Message)" }
                        foreach ($oI in $oJob.Ps.Streams.Information) { Write-Host "$($oI.MessageData)" -ForegroundColor Cyan }
                        foreach ($oE in $oJob.Ps.Streams.Error) {
                            $sCommand = $oE.InvocationInfo.MyCommand.Name
                            if (-not $sCommand) { $sCommand = $oE.CategoryInfo.Activity }
                            $aErrorContext = @(
                                if ($sCommand) { "Command: $sCommand" }
                                if ($oE.CategoryInfo.Category) { "Category: $($oE.CategoryInfo.Category)" }
                                if ($oE.FullyQualifiedErrorId) { "ErrorId: $($oE.FullyQualifiedErrorId)" }
                                if ($oE.CategoryInfo.TargetName) { "Target: $($oE.CategoryInfo.TargetName)" }
                                if ($oE.ScriptStackTrace) { "Stack: $($oE.ScriptStackTrace -replace '\r?\n', ' <- ')" }
                            )
                            $sContext = if ($aErrorContext.Count) { " [$($aErrorContext -join '; ')]" } else { '' }
                            Write-Warning "$sCallerName : '$($oJob.Server)' - $($oE.Exception.Message)$sContext"
                        }
                        if ($oRes) {
                            foreach ($oSpec in $oRes.Specs)        { $aSpecs.Add($oSpec) }
                            foreach ($oGp in $oRes.GpResults)      { $aGpResults.Add($oGp) }
                            foreach ($oSum in $oRes.Summary)       { $aSummary.Add($oSum) }
                            $aTabs += @($oRes.Tabs)
                        }
                    } catch {
                        Write-Warning "$sCallerName : '$($oJob.Server)' worker failed - $($_.Exception.Message)"
                        $aTabs += $oJob.Server
                        $aSummary.Add([PSCustomObject][ordered]@{ Server = $oJob.Server; Result = 'Error'; Details = "Worker failed: $($_.Exception.Message)" })
                        $aSpecs.Add(@{ Tab = $oJob.Server; Title = 'Collection error'; Name = 'Server'
                            Data = @([PSCustomObject]@{ Server = $oJob.Server; Error = $_.Exception.Message }) })
                    } finally { $oJob.Ps.Dispose() }
                }
            } finally {
                $oPool.Close(); $oPool.Dispose()
                Write-Progress -Id 1 -Activity $sCallerName -Completed
            }
        }

        if ($aSpecs.Count -eq 0) {
            Write-Warning "$sCallerName : no data collected from any server, skipping report generation."
            return
        }

        # Compliance tab (first): a summary page (one row per server, one column per check) and one
        # page per check listing every server's status and details.
        if ($aSummary.Count) {
            $sSummaryTab = 'Compliance'
            $aTabs = @($sSummaryTab) + @($aTabs)
            $aCheckRows = foreach ($hSpec in @($aSpecs | Where-Object { $_.Title -eq 'Compliance' -and $_.Tab -ne $sSummaryTab })) {
                foreach ($oRow in $hSpec.Data) { [PSCustomObject]@{ Server = $hSpec.Tab; Check = $oRow.Check; Status = $oRow.Status; Severity = $oRow.Severity; Details = $oRow.Details } }
            }
            $aCheckRows = @($aCheckRows | Where-Object { $_ })
            $aCheckNames = @($Compliance.Keys | Sort-Object)
            $aSummaryRows = foreach ($oSum in $aSummary) {
                $hRow = [ordered]@{ Server = $oSum.Server; Result = $oSum.Result }
                $aOwn = @($aCheckRows | Where-Object { $_.Server -eq $oSum.Server })
                foreach ($oOwn in $aOwn) { $hRow[$oOwn.Check] = $oOwn.Status }
                if (-not $aOwn) { $hRow['Details'] = $oSum.Details }
                [PSCustomObject]$hRow
            }
            # Totals: number of servers per status, overall then per check.
            $aStatuses = 'Non-compliant', 'Unknown', 'Error', 'Unreachable', 'Compliant'
            $aTotals = @(
                $hT = [ordered]@{ Scope = 'All checks (server result)' }
                foreach ($sSt in $aStatuses) { $hT[$sSt] = @($aSummary | Where-Object { $_.Result -eq $sSt }).Count }
                $hT['Servers'] = $aSummary.Count
                [PSCustomObject]$hT
                foreach ($sCheckName in $aCheckNames) {
                    $aOfCheck = @($aCheckRows | Where-Object { $_.Check -eq $sCheckName })
                    $hT = [ordered]@{ Scope = $sCheckName }
                    foreach ($sSt in $aStatuses) { $hT[$sSt] = @($aOfCheck | Where-Object { $_.Status -eq $sSt }).Count }
                    $hT['Servers'] = $aOfCheck.Count
                    [PSCustomObject]$hT
                }
            )
            $aSpecs.Insert(0, @{ Tab = $sSummaryTab; Title = 'Totals'; Name = 'Scope'; Data = $aTotals
                ColumnOrder = @('Scope') + $aStatuses + @('Servers'); NoSort = $true })
            $aSpecs.Insert(1, @{ Tab = $sSummaryTab; Title = 'Summary'; Name = 'Server'; Data = @($aSummaryRows)
                ColumnOrder = @('Server', 'Result') + $aCheckNames + @('Details'); NoSort = $true })
            $iPage = 2
            foreach ($sCheckName in $aCheckNames) {
                $aPage = @($aCheckRows | Where-Object { $_.Check -eq $sCheckName } | Sort-Object @{ Expression = {
                    switch ($_.Status) { 'Non-compliant' { 0 } 'Error' { 1 } 'Unknown' { 2 } 'Unreachable' { 3 } default { 4 } } } }, Server |
                    Select-Object Server, Status, Details)
                $hCheckMeta = if ($Compliance[$sCheckName] -is [System.Collections.IDictionary]) { $Compliance[$sCheckName] } else { @{} }
                $aSpecs.Insert($iPage++, @{ Tab = $sSummaryTab; Title = "$sCheckName - Check details"; Name = 'Severity'
                    Data = @([PSCustomObject][ordered]@{ Severity = $hCheckMeta['Severity']; Description = $hCheckMeta['Description']; Remediation = $hCheckMeta['Remediation'] })
                    ColumnOrder = @('Severity', 'Description', 'Remediation'); NoSort = $true })
                $aSpecs.Insert($iPage++, @{ Tab = $sSummaryTab; Title = $sCheckName; Name = 'Server'; Data = $aPage
                    ColumnOrder = @('Server', 'Status', 'Details'); NoSort = $true })
            }
        }

        # ===== Persist gpresult HTML into the sibling _items folder =====
        # Written with a UTF-8 BOM so the browser detects the encoding of the
        # (originally UTF-16) gpresult output correctly inside the iframe.
        if ($aGpResults.Count -gt 0) {
            $sItemsFolder = Join-Path $FolderPath "${sBaseName}_items"
            if (-not (Test-Path $sItemsFolder)) { New-Item -ItemType Directory -Path $sItemsFolder -Force | Out-Null }
            $oUtf8Bom = New-Object System.Text.UTF8Encoding($true)
            foreach ($oGp in $aGpResults) {
                [System.IO.File]::WriteAllText((Join-Path $sItemsFolder $oGp.FileName), $oGp.Html, $oUtf8Bom)
            }
        }

        # ===== Build section files (single contiguous id sequence) =====
        Write-Progress -Id 1 -Activity $sCallerName -Status "Building report sections..." -PercentComplete 99
        $aSectionFiles = @()
        $iTotal        = 0
        $iSec          = 0
        foreach ($hSpec in $aSpecs) {
            # gpresult (and any future embedded HTML) is an iframe section, not a data table.
            if ($hSpec.IFrameSrc) {
                $aSectionFiles += ConvertTo-HTMLIFrameSection -Title $hSpec.Title -Id "sec_$iSec" `
                    -Tab $hSpec.Tab -Src $hSpec.IFrameSrc
                $iSec++
                continue
            }
            $hParams = @{
                Title            = $hSpec.Title
                Id               = "sec_$iSec"
                Tab              = $hSpec.Tab
                Data             = @($hSpec.Data)
                NameProperty     = $hSpec.Name
                DetectAllColumns = $true
            }
            if ($hSpec.Sort)        { $hParams.SortProperty    = $hSpec.Sort }
            if ($hSpec.NoSort)      { $hParams.NoSort          = $true }
            if ($hSpec.ColumnOrder) { $hParams.ColumnOrder     = $hSpec.ColumnOrder }
            if ($hSpec.Linkable)    { $hParams.LinkableColumns = $hSpec.Linkable }
            if ($hSpec.Hidden)      { $hParams.HiddenCols      = $hSpec.Hidden }
            $aSectionFiles += ConvertTo-HTMLSectionV2 @hParams
            $iTotal += @($hSpec.Data).Count
            $iSec++
        }

        # ===== Generate report =====
        $oReport = New-HTMLReport -Title "Server Audit - $sTimestamp" `
            -Brand "Server Audit" `
            -DeviceInfo "$(@($Servers).Count) server(s)" `
            -SectionFiles $aSectionFiles `
            -Tabs $aTabs `
            -AccentColor "#3949ab" `
            -FilePath $sFilePath `
            -ObjectCount $iTotal

        Write-Progress -Id 1 -Activity $sCallerName -Completed
        Write-Host "Server audit exported: $sFilePath ($iTotal objects across $(@($Servers).Count) server tab(s))" -ForegroundColor Green

        return $oReport
    }
}
