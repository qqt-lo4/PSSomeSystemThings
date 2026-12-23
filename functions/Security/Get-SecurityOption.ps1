function Get-SecurityOption {
    <#
    .SYNOPSIS
        Reports key UAC / LSA security options of a host, with remote execution support.

    .DESCRIPTION
        Reads the well-known hardening values from the Policies\System and LSA registry keys:
        UAC (EnableLUA, admin/user consent prompts, secure desktop, admin approval mode,
        LocalAccountTokenFilterPolicy) and LSA options (LmCompatibilityLevel, anonymous
        restrictions, NoLMHash, blank-password use). A one-glance hardening posture.

        Supports remote execution via -ComputerName / -Credential or an existing -Session.
        When neither is supplied the local machine is queried.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .OUTPUTS
        [PSCustomObject] UAC and LSA hardening values.

    .EXAMPLE
        Get-SecurityOption -ComputerName SRV01 -Credential $cred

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
            $oSys = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
            $oLsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
            [PSCustomObject][ordered]@{
                EnableLUA                    = $oSys.EnableLUA
                AdminApprovalMode            = $oSys.FilterAdministratorToken
                ConsentPromptBehaviorAdmin   = $oSys.ConsentPromptBehaviorAdmin
                ConsentPromptBehaviorUser    = $oSys.ConsentPromptBehaviorUser
                PromptOnSecureDesktop        = $oSys.PromptOnSecureDesktop
                LocalAccountTokenFilterPolicy = $oSys.LocalAccountTokenFilterPolicy
                LmCompatibilityLevel         = $oLsa.LmCompatibilityLevel
                RestrictAnonymous            = $oLsa.RestrictAnonymous
                RestrictAnonymousSAM         = $oLsa.RestrictAnonymousSAM
                EveryoneIncludesAnonymous    = $oLsa.EveryoneIncludesAnonymous
                NoLMHash                     = $oLsa.NoLmHash
                LimitBlankPasswordUse        = $oLsa.LimitBlankPasswordUse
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
