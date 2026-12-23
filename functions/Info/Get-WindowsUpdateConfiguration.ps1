function Get-WindowsUpdateConfiguration {
    <#
    .SYNOPSIS
        Reports the Windows Update configuration and status of a host, with remote support.

    .DESCRIPTION
        Combines the Windows Update Agent COM object (notification level, last successful
        search and installation dates) with the WU / WSUS policy registry values (WSUS server,
        target group, Automatic Updates option) to describe how the host is patched and when it
        last succeeded. Diagnostic for patch-compliance gaps.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject] NotificationLevel, LastSearchSuccess, LastInstallSuccess, UseWSUS,
        WSUSServer, TargetGroup, AUOptionsPolicy, NoAutoUpdate.

    .EXAMPLE
        Get-WindowsUpdateConfiguration -ComputerName SRV01 -Credential $cred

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
            $hResult = [ordered]@{
                NotificationLevel  = $null
                LastSearchSuccess  = $null
                LastInstallSuccess = $null
                UseWSUS            = $false
                WSUSServer         = $null
                TargetGroup        = $null
                AUOptionsPolicy    = $null
                NoAutoUpdate       = $null
            }

            try {
                $oAu = New-Object -ComObject Microsoft.Update.AutoUpdate
                $hResult.NotificationLevel = switch ([int]$oAu.Settings.NotificationLevel) {
                    0 { 'Not configured' } 1 { 'Disabled' } 2 { 'Notify before download' }
                    3 { 'Notify before install' } 4 { 'Scheduled install' } default { "$($oAu.Settings.NotificationLevel)" }
                }
                $hResult.LastSearchSuccess  = $oAu.Results.LastSearchSuccessDate
                $hResult.LastInstallSuccess = $oAu.Results.LastInstallationSuccessDate
            } catch {}

            $oWu   = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'    -ErrorAction SilentlyContinue
            $oAuReg = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
            if ($oWu) {
                $hResult.UseWSUS     = [bool]$oWu.WUServer
                $hResult.WSUSServer  = $oWu.WUServer
                $hResult.TargetGroup = $oWu.TargetGroup
            }
            if ($oAuReg -and $null -ne $oAuReg.AUOptions) {
                $hResult.AUOptionsPolicy = switch ([int]$oAuReg.AUOptions) {
                    2 { 'Notify download + install' } 3 { 'Auto download, notify install' }
                    4 { 'Auto download + schedule' } 5 { 'Local admin chooses' }
                    7 { 'Auto download + schedule (allow local)' } default { "$($oAuReg.AUOptions)" }
                }
                $hResult.NoAutoUpdate = ($oAuReg.NoAutoUpdate -eq 1)
            }

            [PSCustomObject]$hResult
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
