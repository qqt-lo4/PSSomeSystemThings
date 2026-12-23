function Get-UserRightsAssignment {
    <#
    .SYNOPSIS
        Reports the local User Rights Assignment (privileges) of a host, with remote support.

    .DESCRIPTION
        Exports the [Privilege Rights] section with secedit and returns, per privilege
        (SeServiceLogonRight, SeDenyNetworkLogonRight, SeBackupPrivilege, ...), the accounts
        that hold it. SIDs are resolved to DOMAIN\Name on the target (its LSA resolves local,
        domain and well-known SIDs); unresolved SIDs are kept raw. Privileges are a classic
        elevation vector, so this is high-value for an access audit. Requires elevation.

        Accounts is returned as string[] (a privilege can be held by several accounts) so the
        result stays programmatically usable; join it for display.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject[]] One object per privilege: Privilege, Accounts (string[]).

    .EXAMPLE
        Get-UserRightsAssignment -ComputerName SRV01 -Credential $cred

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
            $sTmp = Join-Path $env:TEMP ("ura_{0}.inf" -f [Guid]::NewGuid().ToString('N'))
            try {
                $null = & secedit.exe /export /areas USER_RIGHTS /cfg $sTmp 2>$null
                if (-not (Test-Path $sTmp)) { return }
                $bInSection = $false
                foreach ($sLine in (Get-Content -LiteralPath $sTmp)) {
                    if ($sLine -match '^\s*\[Privilege Rights\]\s*$') { $bInSection = $true; continue }
                    if ($sLine -match '^\s*\[') { if ($bInSection) { break }; continue }
                    if (-not $bInSection) { continue }
                    if ($sLine -match '^\s*(Se\w+)\s*=\s*(.*)$') {
                        $sPriv = $Matches[1]
                        $aAccounts = @()
                        foreach ($sTok in ($Matches[2] -split ',')) {
                            $sT = $sTok.Trim()
                            if (-not $sT) { continue }
                            if ($sT -match '^\*?(S-1-[\d-]+)$') {
                                $sSid = $Matches[1]
                                try { $aAccounts += (New-Object System.Security.Principal.SecurityIdentifier($sSid)).Translate([System.Security.Principal.NTAccount]).Value }
                                catch { $aAccounts += $sSid }
                            } else {
                                $aAccounts += $sT
                            }
                        }
                        [PSCustomObject][ordered]@{
                            Privilege = $sPriv
                            Accounts  = [string[]]@($aAccounts)
                        }
                    }
                }
            } finally {
                Remove-Item -LiteralPath $sTmp -Force -ErrorAction SilentlyContinue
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
            Sort-Object Privilege
    }
}
