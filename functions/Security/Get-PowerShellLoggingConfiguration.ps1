function Get-PowerShellLoggingConfiguration {
    <#
    .SYNOPSIS
        Reports the PowerShell logging policy of a host, with remote execution support.

    .DESCRIPTION
        Reads the PowerShell audit policy registry keys and returns whether Script Block
        Logging, Module Logging and Transcription are enabled, plus the transcription output
        directory and invocation-header flag. Evidence of PowerShell action traceability.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject] ScriptBlockLogging, ModuleLogging, Transcription,
        TranscriptionOutputDir, TranscriptionInvocationHeader.

    .EXAMPLE
        Get-PowerShellLoggingConfiguration -ComputerName SRV01 -Credential $cred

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
            $sBase = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
            $oSbl = Get-ItemProperty "$sBase\ScriptBlockLogging" -ErrorAction SilentlyContinue
            $oMod = Get-ItemProperty "$sBase\ModuleLogging"      -ErrorAction SilentlyContinue
            $oTr  = Get-ItemProperty "$sBase\Transcription"      -ErrorAction SilentlyContinue
            [PSCustomObject][ordered]@{
                ScriptBlockLogging           = ($oSbl.EnableScriptBlockLogging -eq 1)
                ScriptBlockInvocationLogging = ($oSbl.EnableScriptBlockInvocationLogging -eq 1)
                ModuleLogging                = ($oMod.EnableModuleLogging -eq 1)
                Transcription                = ($oTr.EnableTranscripting -eq 1)
                TranscriptionOutputDir       = $oTr.OutputDirectory
                TranscriptionInvocationHeader = ($oTr.EnableInvocationHeader -eq 1)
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
