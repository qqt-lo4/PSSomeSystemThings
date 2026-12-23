function Get-StartupItem {
    <#
    .SYNOPSIS
        Lists machine startup items (Run keys + Startup folder) of a host, with remote support.

    .DESCRIPTION
        Enumerates the machine-wide auto-start locations: the HKLM Run / RunOnce registry keys
        (64-bit and 32-bit) and the common (All Users) Startup folder. Surfaces third-party
        auto-start entries for troubleshooting and persistence review. Per-user (HKCU) Run keys
        are intentionally not read: over a remote session they would only reflect the connecting
        account, not the interactive users of the host.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject[]] One object per entry: Name, Location, Command.

    .EXAMPLE
        Get-StartupItem -ComputerName SRV01 -Credential $cred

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
            $aRows = New-Object System.Collections.Generic.List[object]

            $aRunKeys = @(
                'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
            )
            foreach ($sKey in $aRunKeys) {
                $oProps = Get-ItemProperty -Path $sKey -ErrorAction SilentlyContinue
                if (-not $oProps) { continue }
                foreach ($p in $oProps.PSObject.Properties) {
                    if ($p.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
                    $aRows.Add([PSCustomObject][ordered]@{
                        Name     = $p.Name
                        Location = ($sKey -replace '^HKLM:\\', 'HKLM\')
                        Command  = "$($p.Value)"
                    })
                }
            }

            $sStartup = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'
            if (Test-Path $sStartup) {
                Get-ChildItem -Path $sStartup -File -ErrorAction SilentlyContinue | ForEach-Object {
                    $aRows.Add([PSCustomObject][ordered]@{
                        Name     = $_.Name
                        Location = 'Common Startup folder'
                        Command  = $_.FullName
                    })
                }
            }

            $aRows | Sort-Object Location, Name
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
