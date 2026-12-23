function Get-NetworkRoute {
    <#
    .SYNOPSIS
        Lists the IPv4 routing table of a host, with remote execution support.

    .DESCRIPTION
        Wraps Get-NetRoute and returns the IPv4 routes (destination prefix, next hop, metric,
        interface, store). Useful to diagnose multi-NIC / VPN routing. Falls back to parsing
        'route print' on hosts without the NetTCPIP module.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject[]] One object per route: Destination, NextHop, Metric, InterfaceIndex,
        InterfaceAlias, Store.

    .EXAMPLE
        Get-NetworkRoute -ComputerName SRV01 -Credential $cred

    .NOTES
        Author  : Loic Ade
        Version : 1.0.0

        Version History:
        1.0.0 - Initial version
    #>
    [CmdletBinding()]
    Param(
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
            if (Get-Command Get-NetRoute -ErrorAction SilentlyContinue) {
                Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
                    [PSCustomObject][ordered]@{
                        Destination    = $_.DestinationPrefix
                        NextHop        = $_.NextHop
                        Metric         = $_.RouteMetric
                        InterfaceIndex = $_.ifIndex
                        InterfaceAlias = $_.InterfaceAlias
                        Store          = "$($_.Store)"
                    }
                } | Sort-Object Destination
            } else {
                # Fallback: parse 'route print -4'. Columns are language-neutral numbers.
                $bIn = $false
                foreach ($sLine in (& route print -4 2>$null)) {
                    if ($sLine -match 'Active Routes|Itin.raires actifs') { $bIn = $true; continue }
                    if ($sLine -match 'Persistent|Persistant') { break }
                    if (-not $bIn) { continue }
                    if ($sLine -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$') {
                        [PSCustomObject][ordered]@{
                            Destination    = "$($Matches[1])/$($Matches[2])"
                            NextHop        = $Matches[3]
                            Metric         = [int]$Matches[5]
                            InterfaceIndex = $null
                            InterfaceAlias = $Matches[4]
                            Store          = 'route print'
                        }
                    }
                }
            }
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
        Invoke-Command @hRemote -ScriptBlock $oScriptBlock |
            Select-Object -Property * -ExcludeProperty RunspaceId, PSComputerName, PSShowComputerName
    }
}
