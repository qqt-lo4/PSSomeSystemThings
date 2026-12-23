function Get-RDPConfiguration {
    <#
    .SYNOPSIS
        Reports the Remote Desktop (RDP) configuration of a host, with remote execution support.

    .DESCRIPTION
        Reads the Terminal Server registry configuration and returns whether RDP is enabled,
        whether Network Level Authentication (NLA) is required, the security layer, minimum
        encryption level and the listening port. Describes the remote-access surface.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject] RDPEnabled, NLARequired, SecurityLayer, MinEncryptionLevel, Port.

    .EXAMPLE
        Get-RDPConfiguration -ComputerName SRV01 -Credential $cred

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
            $sTs   = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
            $sRdp  = "$sTs\WinStations\RDP-Tcp"
            $oTs   = Get-ItemProperty $sTs  -ErrorAction SilentlyContinue
            $oRdp  = Get-ItemProperty $sRdp -ErrorAction SilentlyContinue

            $sSecLayer = switch ($oRdp.SecurityLayer) { 0 { 'RDP' } 1 { 'Negotiate' } 2 { 'SSL/TLS' } default { $null } }
            $sEnc = switch ($oRdp.MinEncryptionLevel) { 1 { 'Low' } 2 { 'Client Compatible' } 3 { 'High' } 4 { 'FIPS' } default { $null } }

            [PSCustomObject][ordered]@{
                RDPEnabled         = ($null -ne $oTs.fDenyTSConnections -and [int]$oTs.fDenyTSConnections -eq 0)
                NLARequired        = ($null -ne $oRdp.UserAuthentication -and [int]$oRdp.UserAuthentication -eq 1)
                SecurityLayer      = $sSecLayer
                MinEncryptionLevel = $sEnc
                Port               = $oRdp.PortNumber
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
