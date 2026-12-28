function Get-DotNetAssemblyCopy {
    <#
    .SYNOPSIS
        Lists every copy of one or more .NET assemblies (DLLs) with their exact version.

    .DESCRIPTION
        Security fixes are delivered in specific assemblies (for example System.Web.dll for
        ASP.NET), and several copies can coexist (.NET 2.0/3.5 and 4.x, 32/64-bit, GAC) without
        being updated together. This function finds every copy of the requested assemblies in
        the .NET Framework folders and the GAC, plus any extra folder (for example application
        'bin' folders that embed their own copy), and returns the exact file version of each.

        Supports remote execution via ComputerName, Credential, or PSSession.

    .PARAMETER Name
        Assembly name(s), with or without the .dll extension (e.g. 'System.Web', 'System.Web.Extensions').

    .PARAMETER ExtraPath
        Additional folders searched recursively (4 levels deep), e.g. IIS site roots.
        Not searched by default.

    .PARAMETER ComputerName
        Remote computer name to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession for remote execution.

    .OUTPUTS
        [PSCustomObject[]] One object per file: Assembly, Version, Runtime, Location, LastWriteTime, Path.

    .EXAMPLE
        Get-DotNetAssemblyCopy -Name System.Web -ComputerName SRV01

    .EXAMPLE
        Get-DotNetAssemblyCopy -Name System.Web, System.Web.Extensions -ExtraPath C:\inetpub

    .NOTES
        Author  : Loïc Ade
        Version : 1.0.1

        1.0.1 - Support older PowerShell versions without ::new() or Get-ChildItem -Depth.
    #>
    Param(
        [Parameter(Mandatory)]
        [string[]]$Name,
        [string[]]$ExtraPath,
        [string]$ComputerName,
        [pscredential]$Credential,
        [System.Management.Automation.Runspaces.PSSession]$Session
    )

    $sbCollect = {
        Param([string[]]$aName, [string[]]$aExtra)
        $sWin = $env:windir
        $bHasDepth = (Get-Command Get-ChildItem).Parameters.ContainsKey('Depth')
        function Find-AssemblyFile {
            Param([string]$sDirectory, [string]$sFilter, [int]$iRemaining)
            Get-ChildItem -LiteralPath $sDirectory -Filter $sFilter -File -ErrorAction SilentlyContinue
            if ($iRemaining -gt 0) {
                foreach ($oDir in (Get-ChildItem -LiteralPath $sDirectory -Directory -ErrorAction SilentlyContinue)) {
                    if (-not ($oDir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        Find-AssemblyFile $oDir.FullName $sFilter ($iRemaining - 1)
                    }
                }
            }
        }
        foreach ($sName in $aName) {
            $sBase = $sName -replace '\.dll$', ''
            $aRoots = @(
                @{ Location = 'Framework'; Path = "$sWin\Microsoft.NET\Framework*\v*\$sBase.dll" }
                @{ Location = 'GAC'; Path = "$sWin\Microsoft.NET\assembly\GAC_*\$sBase\*\$sBase.dll" }
                @{ Location = 'GAC'; Path = "$sWin\assembly\GAC_*\$sBase\*\$sBase.dll" }
                foreach ($sExtra in $aExtra) { @{ Location = 'Extra'; Path = $sExtra; Recurse = $true } }
            )
            foreach ($hRoot in $aRoots) {
                $aFiles = @(if (-not $hRoot.Recurse) {
                    Get-ChildItem -Path $hRoot.Path -ErrorAction SilentlyContinue
                } elseif ($bHasDepth) {
                    Get-ChildItem -LiteralPath $hRoot.Path -Filter "$sBase.dll" -Recurse -Depth 4 -File -ErrorAction SilentlyContinue
                } else {
                    Find-AssemblyFile $hRoot.Path "$sBase.dll" 4
                })
                foreach ($oFile in $aFiles) {
                    $oVi = $oFile.VersionInfo
                    [PSCustomObject][ordered]@{
                        Assembly      = $sBase
                        Version       = '{0}.{1}.{2}.{3}' -f $oVi.FileMajorPart, $oVi.FileMinorPart, $oVi.FileBuildPart, $oVi.FilePrivatePart
                        Runtime       = if ($oVi.FileMajorPart -ge 4) { '4.x' } else { '2.0/3.5' }
                        Location      = $hRoot.Location
                        LastWriteTime = $oFile.LastWriteTime
                        Path          = $oFile.FullName
                    }
                }
            }
        }
    }

    $aExtra = @($ExtraPath | Where-Object { $_ })
    $hIcm = @{ ScriptBlock = $sbCollect; ArgumentList = @($Name, $aExtra) }
    if ($Session) { $hIcm.Session = $Session }
    elseif ($ComputerName) { $hIcm.ComputerName = $ComputerName; if ($Credential) { $hIcm.Credential = $Credential } }
    Invoke-Command @hIcm | Select-Object -Property * -ExcludeProperty RunspaceId, PSComputerName, PSShowComputerName
}
