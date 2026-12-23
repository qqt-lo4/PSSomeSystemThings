function Get-HostsFileEntry {
    <#
    .SYNOPSIS
        Lists the active entries of the hosts file of a host, with remote execution support.

    .DESCRIPTION
        Reads %SystemRoot%\System32\drivers\etc\hosts and returns the non-comment entries as
        IP / hostname(s) pairs. Static DNS overrides are a frequent source of connectivity
        surprises and are of security interest (traffic redirection).

        Hostnames is returned as a string[] (a hosts line may map one IP to several names) so
        the result stays programmatically usable; join it for display if needed.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject[]] One object per active entry: IPAddress, Hostnames (string[]).

    .EXAMPLE
        Get-HostsFileEntry -ComputerName SRV01 -Credential $cred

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
            $sHosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
            if (-not (Test-Path $sHosts)) { return }
            foreach ($sLine in (Get-Content -LiteralPath $sHosts -ErrorAction SilentlyContinue)) {
                # Strip inline comments, then split IP / hostname(s).
                $sClean = ($sLine -replace '#.*$', '').Trim()
                if (-not $sClean) { continue }
                $aParts = $sClean -split '\s+'
                if ($aParts.Count -lt 2) { continue }
                [PSCustomObject][ordered]@{
                    IPAddress = $aParts[0]
                    Hostnames = [string[]]@($aParts[1..($aParts.Count - 1)])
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
