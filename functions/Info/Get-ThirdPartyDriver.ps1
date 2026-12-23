function Get-ThirdPartyDriver {
    <#
    .SYNOPSIS
        Lists the non-Microsoft signed drivers of a host, with remote execution support.

    .DESCRIPTION
        Returns the drivers from Win32_PnPSignedDriver whose provider is not Microsoft:
        device, provider, version, date, signer and signed state. Third-party kernel drivers
        are a stability (BSOD) and security surface. De-duplicated by device + version.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject[]] One object per driver: Device, Provider, Version, DriverDate,
        Signer, IsSigned.

    .EXAMPLE
        Get-ThirdPartyDriver -ComputerName SRV01 -Credential $cred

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
            Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue |
                Where-Object { $_.DeviceName -and $_.DriverProviderName -and ($_.DriverProviderName -notmatch 'Microsoft') } |
                ForEach-Object {
                    [PSCustomObject][ordered]@{
                        Device     = $_.DeviceName
                        Provider   = $_.DriverProviderName
                        Version    = $_.DriverVersion
                        DriverDate = $_.DriverDate
                        Signer     = $_.Signer
                        IsSigned   = $_.IsSigned
                    }
                } |
                Sort-Object Device, Version -Unique |
                Sort-Object Provider, Device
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
