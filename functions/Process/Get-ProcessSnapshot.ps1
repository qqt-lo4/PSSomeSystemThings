function Get-ProcessSnapshot {
    <#
    .SYNOPSIS
        Captures the running processes of a host with owner and path, with remote support.

    .DESCRIPTION
        Returns a point-in-time snapshot of the running processes from Win32_Process: name,
        pid, parent pid and parent name, owning account (resolved via Get-Process), executable
        path and command line. Complements the listening-ports view and is useful for diagnostic / forensic
        snapshots.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject[]] One object per process: Name, ProcessId, ParentProcessId, ParentName, User, Path, FileVersion, ProductVersion, CommandLine.

    .EXAMPLE
        Get-ProcessSnapshot -ComputerName SRV01 -Credential $cred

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
            # Owner is resolved in ONE bulk call (Get-Process -IncludeUserName) indexed by PID,
            # rather than a per-process Win32_Process.GetOwner (which is far too slow on a host
            # with hundreds of processes). -IncludeUserName needs elevation; if it is not
            # available the owner column is simply left empty.
            $hUser = @{}
            try {
                Get-Process -IncludeUserName -ErrorAction Stop | ForEach-Object { $hUser[[int]$_.Id] = $_.UserName }
            } catch {}

            $aProcs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
            $hName = @{}
            foreach ($oP in $aProcs) { $hName[[int]$oP.ProcessId] = $oP.Name }

            # Version info is read once per distinct executable path.
            $hVer = @{}
            foreach ($sPath in ($aProcs | Where-Object { $_.ExecutablePath } | ForEach-Object { $_.ExecutablePath } | Select-Object -Unique)) {
                $hVer[$sPath] = try { (Get-Item -LiteralPath $sPath -ErrorAction Stop).VersionInfo } catch { $null }
            }

            $aProcs | ForEach-Object {
                $oVi = if ($_.ExecutablePath) { $hVer[$_.ExecutablePath] }
                [PSCustomObject][ordered]@{
                    Name        = $_.Name
                    ProcessId   = $_.ProcessId
                    ParentProcessId = $_.ParentProcessId
                    ParentName  = $hName[[int]$_.ParentProcessId]
                    User        = $hUser[[int]$_.ProcessId]
                    Path        = $_.ExecutablePath
                    FileVersion = if ($oVi) { '{0}.{1}.{2}.{3}' -f $oVi.FileMajorPart, $oVi.FileMinorPart, $oVi.FileBuildPart, $oVi.FilePrivatePart }
                    ProductVersion = if ($oVi) { $oVi.ProductVersion }
                    CommandLine = $_.CommandLine
                }
            } | Sort-Object Name, ProcessId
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
