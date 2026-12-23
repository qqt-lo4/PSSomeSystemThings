function Get-DefenderExclusion {
    <#
    .SYNOPSIS
        Lists the Microsoft Defender Antivirus exclusions of a host, with remote support.

    .DESCRIPTION
        Reads Get-MpPreference and returns one row per configured exclusion (path, extension,
        process, IP address). Exclusions are a common blind spot in malware protection, so
        enumerating them is useful for both audit and troubleshooting. Returns nothing when
        Defender is not present on the target.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject[]] One object per exclusion: Type, Value.

    .EXAMPLE
        Get-DefenderExclusion -ComputerName SRV01 -Credential $cred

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
            if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) { return }
            $p = Get-MpPreference -ErrorAction SilentlyContinue
            if (-not $p) { return }
            $aMap = @(
                @('Path',      $p.ExclusionPath),
                @('Extension', $p.ExclusionExtension),
                @('Process',   $p.ExclusionProcess),
                @('IpAddress', $p.ExclusionIpAddress)
            )
            foreach ($oPair in $aMap) {
                foreach ($v in @($oPair[1])) {
                    if ($v) { [PSCustomObject][ordered]@{ Type = $oPair[0]; Value = "$v" } }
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
            Select-Object -Property * -ExcludeProperty RunspaceId, PSComputerName, PSShowComputerName |
            Sort-Object Type, Value
    }
}
