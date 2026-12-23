function Get-GPResultHtml {
    <#
    .SYNOPSIS
        Returns the gpresult HTML RSoP report of a host as a string, with remote execution support.

    .DESCRIPTION
        Runs gpresult /h on the target, reads the produced HTML report back and returns it as a
        string, then removes the temporary file. The report is the resultant set of policy
        (applied GPOs) for the computer and the running user. gpresult writes UTF-16; the file
        is read with [System.IO.File]::ReadAllText, which honours the BOM, so the returned
        string is correct regardless of encoding.

        The caller is responsible for persisting the returned HTML (e.g. next to a report and
        embedding it in an iframe). Returns $null when gpresult produced no file.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .PARAMETER Scope
        Which RSoP scope to include. Default: Computer.
        - Computer: /scope computer - computer policy only. This is the right choice
                    when running through a WinRM session, because the session's user
                    context has no interactive profile and gpresult without a scope
                    filter errors out ("does not have RSOP data") - producing no file
                    and returning $null.
        - User:     /scope user     - user policy only (needs an interactive user).
        - Both:     no /scope flag  - default gpresult behaviour, computer + current user.

    .OUTPUTS
        [string] The gpresult HTML report (one per target), or $null.

    .EXAMPLE
        Get-GPResultHtml -ComputerName SRV01 -Credential $cred | Set-Content srv01_gpo.html

    .EXAMPLE
        Get-GPResultHtml -Session $sess -Scope Computer

    .NOTES
        Author  : Loic Ade
        Version : 1.1.0

        Version History:
        1.1.0 (2026-07-08) - Added -Scope parameter with default 'Computer'; without it,
                             gpresult run through a WinRM session fails because the
                             session has no interactive user, no file is produced and
                             $null was returned silently. Also surface the exit code
                             and stderr as a Write-Warning so future failures aren't hidden.
        1.0.0 - Initial version
    #>
    [CmdletBinding()]
    Param(
        [Alias("Cn")]
        [string[]]$ComputerName,

        [pscredential]$Credential,

        [System.Management.Automation.Runspaces.PSSession[]]$Session,

        [ValidateSet('Computer', 'User', 'Both')]
        [string]$Scope = 'Computer'
    )

    Begin {
        if ($Session -and $ComputerName) {
            throw "Incompatible arguments : you can't use Session and ComputerName at the same time"
        }
        $oScriptBlock = {
            Param([string]$sScope)
            $sTmp = Join-Path $env:TEMP ("gpresult_{0}.html" -f [Guid]::NewGuid().ToString('N'))
            try {
                $aArgs = @('/h', $sTmp, '/f')
                if ($sScope -eq 'Computer')  { $aArgs += @('/scope', 'computer') }
                elseif ($sScope -eq 'User')  { $aArgs += @('/scope', 'user') }
                $aOut = & gpresult.exe @aArgs 2>&1 | ForEach-Object { "$_" }
                $iCode = $LASTEXITCODE
                if (Test-Path $sTmp) {
                    [System.IO.File]::ReadAllText($sTmp)
                } else {
                    $sMsg = if ($aOut) { $aOut -join ' | ' } else { '(no output captured)' }
                    Write-Warning "gpresult (/scope $sScope) exit=$iCode - $sMsg"
                    $null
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
        Invoke-Command @hRemote -ScriptBlock $oScriptBlock -ArgumentList $Scope
    }
}
