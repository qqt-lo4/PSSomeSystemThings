function Get-PendingReboot {
    <#
    .SYNOPSIS
        Reports whether a host has a pending reboot, with remote execution support.

    .DESCRIPTION
        Inspects the well-known reboot-pending signals and returns one object summarising them:
            - Component Based Servicing RebootPending key,
            - Windows Update Auto Update RebootRequired key,
            - PendingFileRenameOperations value (Session Manager),
            - a pending computer rename (Active vs pending ComputerName).
        RebootPending is $true when any signal is set. Explains inconsistent post-patch behaviour.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject] ComponentBasedServicing, WindowsUpdate, PendingFileRename,
        ComputerRenamePending, RebootPending.

    .EXAMPLE
        Get-PendingReboot -ComputerName SRV01 -Credential $cred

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
            $bCbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
            $bWu  = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'

            $oPfr = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
            $bPfr = [bool]($oPfr.PendingFileRenameOperations)

            $sActive = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -Name ComputerName -ErrorAction SilentlyContinue).ComputerName
            $sPending = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -Name ComputerName -ErrorAction SilentlyContinue).ComputerName
            $bRename = ($sActive -and $sPending -and ($sActive -ne $sPending))

            [PSCustomObject][ordered]@{
                ComponentBasedServicing = $bCbs
                WindowsUpdate           = $bWu
                PendingFileRename       = $bPfr
                ComputerRenamePending   = $bRename
                RebootPending           = ($bCbs -or $bWu -or $bPfr -or $bRename)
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
