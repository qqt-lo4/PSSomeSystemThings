function Get-LocalSecurityOption {
    <#
    .SYNOPSIS
        Reports the local "Security Options" policy of a host (secedit [Registry Values]) in
        human-readable form, named against the machine's own SCE definitions (no hard-coded table).

    .DESCRIPTION
        The Security Options node of local Group Policy (Local Policies > Security Options) is the
        [Registry Values] section of the Security Configuration Editor database. gpresult does not
        reliably surface it, but "secedit /export /areas SECURITYPOLICY" dumps it - as an INF full
        of raw registry paths and "type,value" pairs that are unreadable on their own, e.g.
            MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5

        This function decodes each entry using the machine's OWN Security Configuration Editor
        definitions, so nothing is hard-coded:
            HKLM\...\SeCEdit\Reg Values  - the primary catalog. More complete than sceregvl.inf on
                                           modern Windows (covers the UAC options and more) and
                                           carries DisplayName + DisplayChoices as direct MUI
                                           resource references (e.g. "@scecli.dll,-8200").
            %windir%\inf\sceregvl.inf    - fallback for any path the registry key does not carry;
                                           its name/choice references route through the file's own
                                           [Strings] section.
        The MUI references are resolved to text with SHLoadIndirectString, in the language selected
        via SetThreadPreferredUILanguages.

        Runs inside the target session (the INF export needs the machine's SCE database and the DLL
        resources live there), following the Get-SecurityOption / Get-LocalPasswordPolicy pattern.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .PARAMETER Language
        Culture for the friendly names (e.g. 'en-US', 'fr-FR'). Defaults to 'en-US' - the canonical
        language for a CMMC audit. The MUI loader falls back to the host's installed language when
        the requested one is unavailable.

    .OUTPUTS
        [PSCustomObject] one per configured option: Option (friendly), Setting (decoded),
        RegistryPath, RawValue.

    .EXAMPLE
        Get-LocalSecurityOption -Session $oSession

    .NOTES
        Author  : Loic Ade
        Version : 1.0.0

        1.0.0 (2026-08-26) - Initial version. Dynamic sceregvl.inf + SHLoadIndirectString naming.
    #>
    [CmdletBinding()]
    Param(
        [Alias("Cn")]
        [string[]]$ComputerName,

        [pscredential]$Credential,

        [System.Management.Automation.Runspaces.PSSession[]]$Session,

        [string]$Language = 'en-US'
    )

    Begin {
        if ($Session -and $ComputerName) {
            throw "Incompatible arguments : you can't use Session and ComputerName at the same time"
        }

        $oScriptBlock = {
            param([string]$Language = 'en-US')

            # ---------- MUI resource resolver (@file.dll,-N -> text) ----------
            # SHLoadIndirectString resolves in the thread's PREFERRED UI language. .NET's
            # CurrentUICulture does NOT drive this Win32 path, so the language must be set with
            # SetThreadPreferredUILanguages. We build the preference list "<requested>, en-US", so
            # a French-based host still yields English option names for the audit when the en-US MUI
            # is installed (it ships with Windows in most cases); Windows then falls back to the
            # host's installed language if neither is present.
            try {
                Add-Type -Namespace Win32Sce -Name Mui -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("shlwapi.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern int SHLoadIndirectString(string pszSource, System.Text.StringBuilder pszOutBuf, int cchOutBuf, System.IntPtr ppvReserved);
[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode, SetLastError=true)]
public static extern bool SetThreadPreferredUILanguages(int dwFlags, string pwszLanguagesBuffer, out int pulNumLanguages);
'@ -ErrorAction SilentlyContinue
            } catch {}
            try {
                $aPref = @($Language, 'en-US') | Where-Object { $_ } | Select-Object -Unique
                $sBuf  = ($aPref -join "`0") + "`0`0"   # MUI_LANGUAGE_NAME list, double-null terminated
                $iNum  = 0
                [void][Win32Sce.Mui]::SetThreadPreferredUILanguages(0x8, $sBuf, [ref]$iNum)  # 0x8 = MUI_LANGUAGE_NAME
            } catch {}
            $sbMui = New-Object System.Text.StringBuilder 1024
            $fnRes = {
                param([string]$s)
                if (-not $s) { return '' }
                # [Strings] values are quoted; strip the quotes BEFORE testing for the "@dll,-N"
                # indirect-resource form, otherwise the leading quote hides the '@'.
                $s = $s.Trim().Trim('"').Trim()
                if ($s -notlike '@*') { return $s }             # literal string (older OSes)
                [void]$sbMui.Clear()
                $hr = try { [Win32Sce.Mui]::SHLoadIndirectString($s, $sbMui, $sbMui.Capacity, [IntPtr]::Zero) } catch { -1 }
                if ($hr -eq 0) { $sbMui.ToString() } else { $s }
            }

            # ---------- 1. Export the effective Security Options via secedit ----------
            $sInf = Join-Path $env:TEMP ("secopt_{0}.inf" -f [Guid]::NewGuid().ToString('N'))
            try {
                $null = & secedit.exe /export /areas SECURITYPOLICY /cfg $sInf /quiet 2>$null
                if (-not (Test-Path $sInf)) { return }
                $aInf = Get-Content -LiteralPath $sInf -ErrorAction Stop
            } catch { return }
            finally { }

            # [Registry Values] : "MACHINE\path=type,value"
            $hApplied = [ordered]@{}
            $bIn = $false
            foreach ($sLine in $aInf) {
                if ($sLine -match '^\s*\[(.+)\]\s*$') { $bIn = ($Matches[1] -eq 'Registry Values'); continue }
                if (-not $bIn) { continue }
                if ($sLine -match '^\s*(.+?)\s*=\s*(\d+)\s*,\s*(.*)$') {
                    $hApplied[$Matches[1].Trim()] = @{ Type = [int]$Matches[2]; Value = $Matches[3].Trim() }
                }
            }
            Remove-Item $sInf -ErrorAction SilentlyContinue
            if ($hApplied.Count -eq 0) { return }

            # ---------- 2. Build the name/choice catalog from the host's own SCE definitions ----------
            # Primary source: the "SeCEdit\Reg Values" registry key. On modern Windows it is more
            # complete than %windir%\inf\sceregvl.inf (it covers the UAC options and more) and stores
            # DisplayName + DisplayChoices as direct MUI resource references ("@dll,-N"). We fall back
            # to sceregvl.inf for any path the registry key does not carry. Everything is read from the
            # host - no hard-coded name table.
            # Each path collects CANDIDATE references from BOTH sources (some resource ids resolve in
            # one DLL but not the other) plus a human-readable fallback key, so a path is never left
            # nameless when its MUI resource happens to be missing.
            $hDef = @{}   # lower path -> @{ Names=[List[ref]]; NameKey=text; Choices=@{ value -> [List[ref]] } }

            # Primary source: the SCE "Reg Values" registry key (DisplayName + DisplayChoices as
            # direct "@dll,-N" refs; covers the UAC options that modern sceregvl.inf drops).
            $sRegBase = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SeCEdit\Reg Values'
            if (Test-Path $sRegBase) {
                foreach ($oKey in (Get-ChildItem $sRegBase -ErrorAction SilentlyContinue)) {
                    $oProp = Get-ItemProperty -LiteralPath $oKey.PSPath -ErrorAction SilentlyContinue
                    if (-not $oProp.DisplayName) { continue }
                    $sPath  = ($oKey.PSChildName -replace '/', '\')
                    $oEntry = @{ Names = [System.Collections.Generic.List[string]]::new(); NameKey = ($sPath -split '\\')[-1]; Choices = @{} }
                    $oEntry.Names.Add("$($oProp.DisplayName)")
                    foreach ($sChoice in @($oProp.DisplayChoices)) {
                        $aPair = "$sChoice".Split('|')
                        if ($aPair.Count -eq 2 -and $aPair[0].Trim() -match '^\d+$') {
                            $sV = $aPair[0].Trim()
                            $oEntry.Choices[$sV] = [System.Collections.Generic.List[string]]::new()
                            $oEntry.Choices[$sV].Add($aPair[1].Trim())
                        }
                    }
                    $hDef[$sPath.ToLowerInvariant()] = $oEntry
                }
            }

            # Secondary source: sceregvl.inf, MERGED (not skipped) so its refs and its mnemonic name
            # key ("NoLMHash", ...) back up the registry when a resource id fails to resolve. Its
            # references are %StringKey% pointers resolved through the file's own [Strings] section.
            $sSce = "$env:windir\inf\sceregvl.inf"
            if (Test-Path $sSce) {
                $hStrings = @{}
                $aRaw = [System.Collections.Generic.List[string]]::new()
                $sSection = ''
                foreach ($sLine in (Get-Content -LiteralPath $sSce -Encoding Unicode -ErrorAction SilentlyContinue)) {
                    if ($sLine -match '^\s*\[(.+)\]\s*$') { $sSection = $Matches[1]; continue }
                    if ($sSection -eq 'Register Registry Values' -and $sLine -match '^\s*[A-Za-z]+\\') { $aRaw.Add($sLine) }
                    elseif ($sSection -eq 'Strings' -and $sLine -match '^\s*([^;=]+?)\s*=\s*(.+)$') { $hStrings[$Matches[1].Trim()] = $Matches[2].Trim() }
                }
                foreach ($sLine in $aRaw) {
                    $aF = $sLine.Split(',')
                    if ($aF.Count -lt 3) { continue }
                    $sPathL   = $aF[0].Trim().ToLowerInvariant()
                    $sNameKey = $aF[2].Trim('%', ' ')
                    $sNameRef = if ($hStrings.ContainsKey($sNameKey)) { $hStrings[$sNameKey] } else { $sNameKey }
                    if (-not $hDef.ContainsKey($sPathL)) {
                        $hDef[$sPathL] = @{ Names = [System.Collections.Generic.List[string]]::new(); NameKey = $sNameKey; Choices = @{} }
                    }
                    $oEntry = $hDef[$sPathL]
                    if ($sNameKey) { $oEntry.NameKey = $sNameKey }                      # prefer the mnemonic key
                    if ($oEntry.Names -notcontains $sNameRef) { $oEntry.Names.Add($sNameRef) }
                    for ($j = 4; $j -lt $aF.Count; $j++) {
                        $aPair = $aF[$j].Split('|')
                        if ($aPair.Count -eq 2 -and $aPair[0].Trim() -match '^\d+$') {
                            $sV    = $aPair[0].Trim()
                            $sCk   = $aPair[1].Trim('%', ' ')
                            $sCRef = if ($hStrings.ContainsKey($sCk)) { $hStrings[$sCk] } else { $sCk }
                            if (-not $oEntry.Choices.ContainsKey($sV)) { $oEntry.Choices[$sV] = [System.Collections.Generic.List[string]]::new() }
                            if ($oEntry.Choices[$sV] -notcontains $sCRef) { $oEntry.Choices[$sV].Add($sCRef) }
                        }
                    }
                }
            }

            # Try each candidate reference in turn; return the first that resolves to real text, and
            # fall back to $fallback (the mnemonic key / value) when none of the MUI resources exist.
            $fnLabel = {
                param($refs, [string]$fallback)
                foreach ($ref in @($refs)) {
                    if (-not $ref) { continue }
                    $r = & $fnRes $ref
                    if ($r -and $r -notlike '@*') { return $r }
                }
                return $fallback
            }

            # ---------- 3. Emit readable rows ----------
            foreach ($sPath in $hApplied.Keys) {
                $oA = $hApplied[$sPath]
                $oDef = $hDef[$sPath.ToLowerInvariant()]
                $sLeaf = ($sPath -split '\\')[-1]

                $sOption = if ($oDef) { & $fnLabel $oDef.Names $oDef.NameKey } else { $sLeaf }

                # Decode the value: drop-down choice label if defined, boolean Enabled/Disabled for a
                # plain 0/1 DWORD, else the raw value.
                $sSetting = if ($oDef -and $oDef.Choices.ContainsKey($oA.Value)) {
                    & $fnLabel $oDef.Choices[$oA.Value] $oA.Value
                } elseif ($oA.Type -eq 4 -and ($oA.Value -eq '0' -or $oA.Value -eq '1') -and (-not $oDef -or $oDef.Choices.Count -eq 0)) {
                    if ($oA.Value -eq '1') { 'Enabled' } else { 'Disabled' }
                } else {
                    $oA.Value
                }

                [PSCustomObject][ordered]@{
                    Option       = $sOption
                    Setting      = $sSetting
                    RegistryPath = $sPath
                    RawValue     = $oA.Value
                }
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

        if ($hRemote.Count -gt 0) {
            Invoke-Command @hRemote -ScriptBlock $oScriptBlock -ArgumentList $Language |
                Select-Object -Property * -ExcludeProperty RunspaceId, PSComputerName, PSShowComputerName
        } else {
            & $oScriptBlock $Language
        }
    }
}
