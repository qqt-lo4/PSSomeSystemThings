function Get-FirewallRule {
    <#
    .SYNOPSIS
        Lists Windows Firewall rules of a host with filters, with remote execution support.

    .DESCRIPTION
        Wraps Get-NetFirewallRule and returns the rules matching the requested direction,
        action, enabled state and profile, each joined with its port filter (protocol /
        local port) and application filter (program). With the defaults (Inbound / Allow /
        Enabled) it gives the host's real inbound exposure beyond the per-profile on/off state.

        -ActiveProfilesOnly restricts the result to the rules that are actually in force: it
        intersects, on the target, the ENABLED firewall profiles (Get-NetFirewallProfile) with
        the profiles currently ASSIGNED to a network connection (Get-NetConnectionProfile) - a
        profile can be enabled yet bound to no adapter, in which case its rules do not apply -
        and keeps only rules scoped to that active set (plus rules scoped to Any profile).

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER Direction
        Inbound, Outbound or Any. Default: Inbound.

    .PARAMETER Action
        Allow, Block, NotConfigured or Any. Default: Allow.

    .PARAMETER Enabled
        True, False or Any. Default: True.

    .PARAMETER NetworkProfile
        One or more profiles to keep (Domain / Private / Public). A rule that applies to Any
        profile always matches. Ignored when -ActiveProfilesOnly is set. Omit to keep every
        profile.

    .PARAMETER ActiveProfilesOnly
        Keep only the rules of the profiles that are both enabled and currently bound to a
        network adapter (the effective exposure). Overrides -NetworkProfile.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject[]] One object per rule: DisplayName, Direction, Action, Enabled,
        Profile, Protocol, LocalPort, Program, Group.

    .EXAMPLE
        Get-FirewallRule -ComputerName SRV01 -Credential $cred -ActiveProfilesOnly

    .EXAMPLE
        Get-FirewallRule -Direction Outbound -Action Block -Profile Domain

    .NOTES
        Author  : Loic Ade
        Version : 1.1.0

        Version History:
        1.1.0 - Added -ActiveProfilesOnly (enabled profiles intersected with the profiles
                bound to network adapters)
        1.0.0 - Initial version
    #>
    [CmdletBinding()]
    Param(
        [ValidateSet('Inbound', 'Outbound', 'Any')]
        [string]$Direction = 'Inbound',

        [ValidateSet('Allow', 'Block', 'NotConfigured', 'Any')]
        [string]$Action = 'Allow',

        [ValidateSet('True', 'False', 'Any')]
        [string]$Enabled = 'True',

        [ValidateSet('Domain', 'Private', 'Public')]
        [string[]]$NetworkProfile,

        [switch]$ActiveProfilesOnly,

        [Alias("Cn")]
        [string[]]$ComputerName,

        [pscredential]$Credential,

        [System.Management.Automation.Runspaces.PSSession[]]$Session
    )

    Begin {
        if ($Session -and $ComputerName) {
            throw "Incompatible arguments : you can't use Session and ComputerName at the same time"
        }
        $oScriptBlock = {
            Param([object]$Params)
            if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) { return }

            # Decide the profile filter ($null = no filter).
            $aProfileFilter = $null
            if ($Params.ActiveProfilesOnly) {
                $aEnabled = @()
                if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
                    $aEnabled = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { $_.Enabled } | ForEach-Object { "$($_.Name)" })
                }
                $aOnAdapters = @()
                if (Get-Command Get-NetConnectionProfile -ErrorAction SilentlyContinue) {
                    $aOnAdapters = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object {
                        switch ("$($_.NetworkCategory)") {
                            'DomainAuthenticated' { 'Domain' }
                            'Private'             { 'Private' }
                            'Public'              { 'Public' }
                        }
                    } | Select-Object -Unique)
                }
                # Enabled AND bound to an adapter. If no connection profiles were detected
                # (or the cmdlet is missing), fall back to the enabled set.
                $aProfileFilter = if ($aOnAdapters.Count -gt 0) {
                    @($aEnabled | Where-Object { $_ -in $aOnAdapters })
                } else {
                    $aEnabled
                }
            } elseif ($Params.NetworkProfile) {
                $aProfileFilter = @($Params.NetworkProfile)
            }

            $hFilter = @{ ErrorAction = 'SilentlyContinue' }
            if ($Params.Direction -ne 'Any') { $hFilter.Direction = $Params.Direction }
            if ($Params.Action    -ne 'Any') { $hFilter.Action    = $Params.Action }
            if ($Params.Enabled   -ne 'Any') { $hFilter.Enabled   = $Params.Enabled }

            $aRules = @(Get-NetFirewallRule @hFilter)
            if ($null -ne $aProfileFilter) {
                $aRules = @($aRules | Where-Object {
                    $sProf = "$($_.Profile)"
                    ($sProf -eq 'Any') -or ($aProfileFilter | Where-Object { $sProf -match $_ })
                })
            }
            if ($aRules.Count -eq 0) { return }

            # Pre-index the port / application filters by rule so the per-rule lookup does not
            # pay an association query each time (much faster on a busy rule set).
            $hPort = @{}
            foreach ($f in (Get-NetFirewallPortFilter -All -ErrorAction SilentlyContinue)) { $hPort[$f.InstanceID] = $f }
            $hApp = @{}
            foreach ($f in (Get-NetFirewallApplicationFilter -All -ErrorAction SilentlyContinue)) { $hApp[$f.InstanceID] = $f }

            $aRules | ForEach-Object {
                $r  = $_
                $pf = $hPort[$r.InstanceID]
                $af = $hApp[$r.InstanceID]
                [PSCustomObject][ordered]@{
                    DisplayName = $r.DisplayName
                    Direction   = "$($r.Direction)"
                    Action      = "$($r.Action)"
                    Enabled     = "$($r.Enabled)"
                    Profile     = "$($r.Profile)"
                    Protocol    = $pf.Protocol
                    LocalPort   = (@($pf.LocalPort) -join ',')
                    Program     = $af.Program
                    Group       = $r.DisplayGroup
                }
            } | Sort-Object DisplayName
        }
    }
    Process {
        $hRemote = @{}
        if ($Session) {
            $hRemote.Session = $Session
        } elseif ($ComputerName) {
            $hRemote.ComputerName = $ComputerName
            if ($Credential) { $hRemote.Credential = $Credential }
        }
        $oArgs = @{
            Direction          = $Direction
            Action             = $Action
            Enabled            = $Enabled
            NetworkProfile     = $NetworkProfile
            ActiveProfilesOnly = [bool]$ActiveProfilesOnly
        }
        Invoke-Command @hRemote -ScriptBlock $oScriptBlock -ArgumentList $oArgs |
            Select-Object -Property * -ExcludeProperty RunspaceId, PSComputerName, PSShowComputerName
    }
}
