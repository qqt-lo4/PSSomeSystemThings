function Get-ProcessSnapshot {
    <#
    .SYNOPSIS
        Captures the running processes of a host with owner and path, with remote support.

    .DESCRIPTION
        Returns a point-in-time snapshot of the running processes from Win32_Process: name,
        pid, parent pid and parent name, owning account (resolved via Get-Process), executable
                path, file/product version of the executable and command line. Complements the listening-ports view and is useful for diagnostic / forensic
        snapshots.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .PARAMETER ModuleProcessName
        Process names (without .exe) for which the loaded modules outside the OS system
        folders are listed (Modules column). Pass an empty array to disable. Needs elevation.

    .PARAMETER NoHash
        Skips the SHA256 computation of the executables.

    .PARAMETER NoSignature
        Skips the Authenticode signature check of the executables.

    .OUTPUTS
        [PSCustomObject[]] One object per process: Name, ProcessId, ParentProcessId, ParentName, User, Path,
        FileVersion, ProductVersion, ProductName, CompanyName, FileDescription, OriginalFilename,
        SignatureStatus, Signer, SHA256, FileCreated, FileModified, StartTime, Modules, CommandLine.

    .EXAMPLE
        Get-ProcessSnapshot -ComputerName SRV01 -Credential $cred

    .NOTES
        Author  : Loic Ade
        Version : 1.2.1

        Version History:
        1.2.1 (2026-12-24) - Fix: parse error on Windows PowerShell 5.1 (conditional values in the
            output hashtable are now computed beforehand).
        1.2.0 (2026-12-24) - Adds product/company/description/original filename, Authenticode
            signature, SHA256, file dates, process start time and loaded modules of targeted
            processes (-ModuleProcessName, -NoHash, -NoSignature).
        1.1.0 (2026-12-24) - Adds ParentProcessId/ParentName and executable FileVersion/ProductVersion
            (read once per distinct path).
        1.0.0 - Initial version
    #>
    [CmdletBinding()]
    Param(
        [Alias("Cn")]
        [string[]]$ComputerName,

        [pscredential]$Credential,

        [System.Management.Automation.Runspaces.PSSession[]]$Session,

        [string[]]$ModuleProcessName = @('w3wp', 'httpd', 'java', 'javaw', 'php-cgi', 'nginx', 'tomcat9', 'dotnet'),

        [switch]$NoHash,

        [switch]$NoSignature
    )

    Begin {
        if ($Session -and $ComputerName) {
            throw "Incompatible arguments : you can't use Session and ComputerName at the same time"
        }
        $oScriptBlock = {
            Param([bool]$bHash, [bool]$bSignature, [string[]]$aModuleProcess)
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
            # Signature and hash are also cached per path.
            $hFile = @{}
            foreach ($sPath in ($aProcs | Where-Object { $_.ExecutablePath } | ForEach-Object { $_.ExecutablePath } | Select-Object -Unique)) {
                $oItem = try { Get-Item -LiteralPath $sPath -ErrorAction Stop } catch { $null }
                $oSig = $null
                if ($oItem -and $bSignature) { $oSig = try { Get-AuthenticodeSignature -LiteralPath $sPath -ErrorAction Stop } catch { $null } }
                $sHash = $null
                if ($oItem -and $bHash) { $sHash = try { (Get-FileHash -LiteralPath $sPath -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $null } }
                $hFile[$sPath] = @{ Item = $oItem; Sig = $oSig; Hash = $sHash }
            }

            # Loaded modules (outside the OS system folders) only for the targeted process names.
            $hMod = @{}
            if ($aModuleProcess) {
                foreach ($oP in $aProcs) {
                    $sBase = [IO.Path]::GetFileNameWithoutExtension($oP.Name)
                    if ($aModuleProcess -contains $sBase) {
                        $hMod[[int]$oP.ProcessId] = try {
                            (@((Get-Process -Id $oP.ProcessId -ErrorAction Stop).Modules) |
                                Where-Object { $_.FileName -notmatch '^[A-Za-z]:\\Windows\\(System32|SysWOW64|WinSxS)\\' } |
                                ForEach-Object { '{0} ({1})' -f $_.ModuleName, $_.FileVersionInfo.FileVersion } |
                                Sort-Object -Unique) -join '; '
                        } catch { $null }
                    }
                }
            }

            $aProcs | ForEach-Object {
                $oF = if ($_.ExecutablePath) { $hFile[$_.ExecutablePath] }
                $oVi = if ($oF -and $oF.Item) { $oF.Item.VersionInfo }
                $oSig = if ($oF) { $oF.Sig }
                # Computed outside the hashtable: 'key = if {}' without else is not parsed reliably by Windows PowerShell 5.1.
                $sFileVersion = $null; $sProductVersion = $null; $sProductName = $null; $sCompany = $null; $sDescription = $null; $sOriginal = $null
                if ($oVi) {
                    $sFileVersion = '{0}.{1}.{2}.{3}' -f $oVi.FileMajorPart, $oVi.FileMinorPart, $oVi.FileBuildPart, $oVi.FilePrivatePart
                    $sProductVersion = $oVi.ProductVersion; $sProductName = $oVi.ProductName; $sCompany = $oVi.CompanyName
                    $sDescription = $oVi.FileDescription; $sOriginal = $oVi.OriginalFilename
                }
                $sSigStatus = $null; $sSigner = $null
                if ($oSig) {
                    $sSigStatus = "$($oSig.Status)"
                    if ($oSig.SignerCertificate) { $sSigner = $oSig.SignerCertificate.Subject }
                }
                $sHash = $null; $sCreated = $null; $sModified = $null
                if ($oF) {
                    $sHash = $oF.Hash
                    if ($oF.Item) {
                        $sCreated = $oF.Item.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')
                        $sModified = $oF.Item.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
                    }
                }
                $sStart = $null
                if ($_.CreationDate) { $sStart = $_.CreationDate.ToString('yyyy-MM-dd HH:mm:ss') }
                [PSCustomObject][ordered]@{
                    Name        = $_.Name
                    ProcessId   = $_.ProcessId
                    ParentProcessId = $_.ParentProcessId
                    ParentName  = $hName[[int]$_.ParentProcessId]
                    User        = $hUser[[int]$_.ProcessId]
                    Path        = $_.ExecutablePath
                    FileVersion = $sFileVersion
                    ProductVersion = $sProductVersion
                    ProductName = $sProductName
                    CompanyName = $sCompany
                    FileDescription = $sDescription
                    OriginalFilename = $sOriginal
                    SignatureStatus = $sSigStatus
                    Signer = $sSigner
                    SHA256 = $sHash
                    FileCreated = $sCreated
                    FileModified = $sModified
                    StartTime = $sStart
                    Modules = $hMod[[int]$_.ProcessId]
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
        Invoke-Command @hRemote -ScriptBlock $oScriptBlock -ArgumentList (-not $NoHash), (-not $NoSignature), (,$ModuleProcessName) |
            Select-Object -Property * -ExcludeProperty RunspaceId, PSComputerName, PSShowComputerName
    }
}
