function Get-WindowsFeatureInventory {
    <#
    .SYNOPSIS
        Lists Windows roles and optional features with their installation state.

    .DESCRIPTION
        Uses ServerManager on Windows Server and DISM on Windows client. Names are
        returned as reported by the provider. Installed is null for states that
        cannot be classified.

    .PARAMETER Session
        Existing PowerShell session in which to collect the inventory. Omit for a local inventory.

    .EXAMPLE
        Get-WindowsFeatureInventory -Session $session | Where-Object Installed

    .NOTES
        Version : 1.0.0
        1.0.0 (2026-12-28) - Initial release.
    #>
    [CmdletBinding()]
    Param(
        [System.Management.Automation.Runspaces.PSSession]$Session
    )

    $sbInventory = {
        $oOS = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($oOS.ProductType -in 2, 3) {
            if (-not (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
                throw "ServerManager command Get-WindowsFeature is unavailable on $($oOS.Caption) in PowerShell $($PSVersionTable.PSVersion)."
            }
            $aFeatures = @(Get-WindowsFeature -ErrorAction Stop)
        } elseif ($oOS.ProductType -eq 1) {
            if (-not (Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue)) {
                throw "DISM command Get-WindowsOptionalFeature is unavailable on $($oOS.Caption) in PowerShell $($PSVersionTable.PSVersion)."
            }
            $aFeatures = @(Get-WindowsOptionalFeature -Online -ErrorAction Stop)
        } else {
            throw 'Cannot select a feature inventory provider: the Windows OS type could not be determined.'
        }
        if (-not $aFeatures.Count) { throw 'The Windows feature inventory provider returned no entries.' }

        foreach ($oFeature in $aFeatures) {
            if ($oOS.ProductType -eq 1) {
                $sNativeName = $oFeature.FeatureName
                $sDisplayName = $sNativeName
                $sFeatureType = 'OptionalFeature'
                $sState = [string]$oFeature.State
                $bInstalled = if ($sState -eq 'Enabled') { $true }
                    elseif ($sState -in 'Disabled', 'DisabledWithPayloadRemoved') { $false }
                    else { $null }
            } else {
                $sNativeName = $oFeature.Name
                $sDisplayName = $oFeature.DisplayName
                $sFeatureType = $oFeature.FeatureType
                $sState = [string]$oFeature.InstallState
                $bInstalled = $oFeature.Installed
            }
            [PSCustomObject][ordered]@{
                Name        = $sNativeName
                DisplayName = $sDisplayName
                FeatureType = $sFeatureType
                Installed   = $bInstalled
                State       = $sState
            }
        }
    }

    $hRemote = @{}
    if ($Session) { $hRemote.Session = $Session }
    Invoke-Command @hRemote -ScriptBlock $sbInventory -ErrorAction Stop |
        Select-Object Name, DisplayName, FeatureType, Installed, State |
        Sort-Object DisplayName
}
