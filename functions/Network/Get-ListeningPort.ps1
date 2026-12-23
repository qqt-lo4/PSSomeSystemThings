function Get-ListeningPort {
    <#
    .SYNOPSIS
        Lists the listening TCP/UDP ports of a host and their owning process, with remote support.

    .DESCRIPTION
        Returns every listening endpoint (TCP in the Listen state, plus UDP endpoints, which
        have no state) together with the owning process id, name and executable path. The
        process path is resolved from Win32_Process (which does not throw on protected
        processes the way Get-Process .Path can). This surfaces the host's network attack
        surface for an audit.

        Uses Get-NetTCPConnection / Get-NetUDPEndpoint when the NetTCPIP module is present
        (Windows 8 / Server 2012 and later); otherwise falls back to parsing netstat -ano so
        the collection still works on legacy hosts. netstat connection states are emitted in
        English on every locale, so the fallback is language-independent.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject[]] One object per listening endpoint: Protocol, LocalAddress, LocalPort,
        ProcessId, ProcessName, ProcessPath.

    .EXAMPLE
        Get-ListeningPort -ComputerName SRV01 -Credential $cred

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
            # PID -> process (name + executable path). Win32_Process never throws on the path
            # the way Get-Process .Path does for protected processes.
            $hProc = @{}
            foreach ($p in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
                $hProc[[int]$p.ProcessId] = [PSCustomObject]@{ Name = $p.Name; Path = $p.ExecutablePath }
            }

            $aRows = New-Object System.Collections.Generic.List[object]
            $Add = {
                Param([string]$Protocol, [string]$Address, [int]$Port, [int]$ProcId)
                $pi = $hProc[$ProcId]
                $sName = if ($pi) { $pi.Name } else { $null }
                $sPath = if ($pi) { $pi.Path } else { $null }
                $aRows.Add([PSCustomObject][ordered]@{
                    Protocol     = $Protocol
                    LocalAddress = $Address
                    LocalPort    = $Port
                    ProcessId    = $ProcId
                    ProcessName  = $sName
                    ProcessPath  = $sPath
                })
            }

            if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
                Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
                    & $Add 'TCP' $_.LocalAddress ([int]$_.LocalPort) ([int]$_.OwningProcess)
                }
                if (Get-Command Get-NetUDPEndpoint -ErrorAction SilentlyContinue) {
                    Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
                        & $Add 'UDP' $_.LocalAddress ([int]$_.LocalPort) ([int]$_.OwningProcess)
                    }
                }
            } else {
                # Fallback: netstat -ano. TCP lines carry a state column (keep LISTENING only);
                # UDP lines have no state. States are English on all locales.
                foreach ($sLine in (& netstat -ano 2>$null)) {
                    $t = $sLine.Trim()
                    if ($t -match '^(TCP|UDP)\s+(\S+)\s+\S+\s+(?:(LISTENING)\s+)?(\d+)$') {
                        $sProto = $Matches[1]
                        $sLocal = $Matches[2]
                        $sState = $Matches[3]
                        $iPid   = [int]$Matches[4]
                        if ($sProto -eq 'TCP' -and $sState -ne 'LISTENING') { continue }
                        if ($sLocal -match '^\[(.+)\]:(\d+)$') { $sAddr = $Matches[1]; $iPort = [int]$Matches[2] }
                        elseif ($sLocal -match '^(.+):(\d+)$')  { $sAddr = $Matches[1]; $iPort = [int]$Matches[2] }
                        else { $sAddr = $sLocal; $iPort = 0 }
                        & $Add $sProto $sAddr $iPort $iPid
                    }
                }
            }

            $aRows | Sort-Object Protocol, LocalPort, LocalAddress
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
