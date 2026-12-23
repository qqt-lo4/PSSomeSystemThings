function Get-LocalAdministrativeTemplate {
    <#
    .SYNOPSIS
        Reports the local GPO Administrative Templates of a host in human-readable form, decoded
        against the machine's own ADMX/ADML definitions (no hard-coded name table).

    .DESCRIPTION
        gpresult / RSoP frequently omits the *local* Group Policy Administrative Templates, yet
        those settings live on disk in the local GPO's registry.pol files:
            %windir%\System32\GroupPolicy\Machine\registry.pol   (Computer Configuration)
            %windir%\System32\GroupPolicy\User\registry.pol       (User Configuration)

        registry.pol is the binary "PReg" format (registry key / value / type / data). On its own
        it is unreadable (raw registry paths). This function decodes every entry into the friendly
        policy name by parsing the machine's Administrative Templates catalog:
            %windir%\PolicyDefinitions\*.admx            (policy -> key/valueName + value meaning)
            %windir%\PolicyDefinitions\<lang>\*.adml     (friendly display strings)

        Because the ADMX/ADML come from the target machine, coverage is complete and always current
        for whatever OS / installed products that host actually has - nothing is hard-coded here.

        Everything runs inside the target session (the files are read where they live), following
        the same self-contained-scriptblock pattern as Get-SecurityOption / Get-LocalPasswordPolicy.

    .PARAMETER ComputerName
        Remote computer name(s) to query.

    .PARAMETER Credential
        Credentials for remote execution.

    .PARAMETER Session
        Existing PSSession(s) for remote execution. Mutually exclusive with -ComputerName.

    .PARAMETER Language
        ADML language culture used to resolve friendly names (e.g. 'en-US', 'fr-FR'). Defaults to
        'en-US' - the canonical language for a CMMC audit. Falls back automatically to en-US, then
        to whatever language ships on the host, when the requested one is not installed.

    .OUTPUTS
        [PSCustomObject] one per configured policy value:
            Scope (Computer/User), Policy (friendly), Setting (Enabled/Disabled/value), Key, ValueName.

    .EXAMPLE
        Get-LocalAdministrativeTemplate -Session $oSession

    .NOTES
        Author  : Loic Ade
        Version : 1.0.0

        1.0.0 (2026-08-26) - Initial version. Dynamic ADMX/ADML resolution, read on the target host.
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
            # ---------- 1. Parse registry.pol (PReg binary) ----------
            function Read-Pol([string]$sPath, [string]$sScope) {
                if (-not (Test-Path -LiteralPath $sPath)) { return }
                $b = [System.IO.File]::ReadAllBytes($sPath)
                if ($b.Length -lt 8 -or [System.Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { return }
                $i = 8; $len = $b.Length
                $readStr = {
                    param([int]$start)
                    $s = $start
                    while ($s + 1 -lt $len -and -not ($b[$s] -eq 0 -and $b[$s + 1] -eq 0)) { $s += 2 }
                    [PSCustomObject]@{ V = [System.Text.Encoding]::Unicode.GetString($b, $start, $s - $start); N = $s + 2 }
                }
                while ($i + 1 -lt $len) {
                    if (-not ($b[$i] -eq 0x5B -and $b[$i + 1] -eq 0)) { $i += 2; continue }
                    $i += 2
                    $k = & $readStr $i; $i = $k.N
                    if ($i + 1 -lt $len -and $b[$i] -eq 0x3B -and $b[$i + 1] -eq 0) { $i += 2 }
                    $v = & $readStr $i; $i = $v.N
                    if ($i + 1 -lt $len -and $b[$i] -eq 0x3B -and $b[$i + 1] -eq 0) { $i += 2 }
                    if ($i + 4 -gt $len) { break }
                    $type = [BitConverter]::ToInt32($b, $i); $i += 4
                    if ($i + 1 -lt $len -and $b[$i] -eq 0x3B -and $b[$i + 1] -eq 0) { $i += 2 }
                    if ($i + 4 -gt $len) { break }
                    $size = [BitConverter]::ToInt32($b, $i); $i += 4
                    if ($i + 1 -lt $len -and $b[$i] -eq 0x3B -and $b[$i + 1] -eq 0) { $i += 2 }
                    $data = $null
                    if ($size -gt 0 -and $i + $size -le $len) {
                        switch ($type) {
                            1 { $data = [System.Text.Encoding]::Unicode.GetString($b, $i, $size).TrimEnd([char]0) }
                            2 { $data = [System.Text.Encoding]::Unicode.GetString($b, $i, $size).TrimEnd([char]0) }
                            4 { $data = [BitConverter]::ToUInt32($b, $i) }
                            7 { $data = @([System.Text.Encoding]::Unicode.GetString($b, $i, $size).Split([char]0) | Where-Object { $_ }) }
                            default { $data = ($b[$i..($i + $size - 1)] | ForEach-Object { $_.ToString('X2') }) -join ' ' }
                        }
                    }
                    $i += [Math]::Max(0, $size)
                    if ($i + 1 -lt $len -and $b[$i] -eq 0x5D -and $b[$i + 1] -eq 0) { $i += 2 }
                    [PSCustomObject]@{ Scope = $sScope; Key = $k.V; ValueName = $v.V; Type = $type; Data = $data }
                }
            }

            $aEntries = @()
            $aEntries += Read-Pol "$env:windir\System32\GroupPolicy\Machine\registry.pol" 'Computer'
            $aEntries += Read-Pol "$env:windir\System32\GroupPolicy\User\registry.pol"    'User'
            $aEntries = @($aEntries | Where-Object { $_ })
            if ($aEntries.Count -eq 0) { return }

            # Index the present entries by lowercase "key\valuename" (and by key alone for **del.).
            $hPresent = @{}
            foreach ($e in $aEntries) {
                $sVn = "$($e.ValueName)"
                $sVnClean = $sVn -replace '^\*\*del\.', '' -replace '^\*\*', ''
                $hPresent[("{0}\{1}" -f $e.Key, $sVnClean).ToLowerInvariant()] = $true
            }

            # ---------- 2. Parse ADMX -> map (key\valuename -> policy meta) ----------
            $sPD = "$env:windir\PolicyDefinitions"
            if (-not (Test-Path $sPD)) {
                # No catalog: still return raw entries so nothing is lost.
                foreach ($e in $aEntries) {
                    [PSCustomObject][ordered]@{
                        Scope = $e.Scope; Policy = ''; Setting = "$($e.Data)"; Key = $e.Key; ValueName = $e.ValueName
                    }
                }
                return
            }

            # Pick the ADML language: the requested one (default en-US for CMMC), else en-US,
            # else whatever ships on the host.
            $aLangDirs = @(Get-ChildItem $sPD -Directory -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
            $sLang = if ($aLangDirs -contains $Language) { $Language } elseif ($aLangDirs -contains 'en-US') { 'en-US' } elseif ($aLangDirs.Count) { $aLangDirs[0] } else { $null }

            # Only resolve policies whose key/valueName is actually present -> keep it light.
            # hMatch: lower "key\valuename" -> @{ File; Ref; Kind; Values(@{dataStr=labelRef}); Enabled; Disabled }
            $hMatch = @{}
            $aNeededFiles = @{}
            foreach ($fAdmx in (Get-ChildItem $sPD -Filter *.admx -ErrorAction SilentlyContinue)) {
                $x = $null
                try { $x = [xml](Get-Content -LiteralPath $fAdmx.FullName -Raw -Encoding UTF8) } catch { continue }
                $sBase = [System.IO.Path]::GetFileNameWithoutExtension($fAdmx.Name)
                foreach ($p in @($x.policyDefinitions.policies.policy)) {
                    if (-not $p) { continue }
                    $sPolKey = "$($p.key)"
                    if (-not $sPolKey) { continue }
                    $sRef = "$($p.displayName)" -replace '^\$\(string\.', '' -replace '\)$', ''

                    # (a) the policy's own toggle value
                    if ($p.valueName) {
                        $sIdx = ("{0}\{1}" -f $sPolKey, $p.valueName).ToLowerInvariant()
                        if ($hPresent.ContainsKey($sIdx)) {
                            $en = if ($p.enabledValue.decimal) { "$($p.enabledValue.decimal.value)" } elseif ($p.enabledValue.string) { "$($p.enabledValue.string)" } else { '1' }
                            $di = if ($p.disabledValue.decimal) { "$($p.disabledValue.decimal.value)" } elseif ($p.disabledValue.string) { "$($p.disabledValue.string)" } else { '0' }
                            $hMatch[$sIdx] = @{ File = $sBase; Ref = $sRef; Kind = 'toggle'; Enabled = $en; Disabled = $di }
                            $aNeededFiles[$sBase] = $true
                        }
                    }

                    # (b) element sub-settings (decimal / boolean / enum / text)
                    foreach ($el in @($p.elements.ChildNodes)) {
                        if (-not $el -or -not $el.valueName) { continue }
                        $sElKey = if ($el.key) { "$($el.key)" } else { $sPolKey }
                        $sIdx = ("{0}\{1}" -f $sElKey, $el.valueName).ToLowerInvariant()
                        if (-not $hPresent.ContainsKey($sIdx)) { continue }
                        $hInfo = @{ File = $sBase; Ref = $sRef; Kind = $el.LocalName }
                        if ($el.LocalName -eq 'enum') {
                            $hVals = @{}
                            foreach ($it in @($el.item)) {
                                $sVal = if ($it.value.decimal) { "$($it.value.decimal.value)" } elseif ($it.value.string) { "$($it.value.string)" } else { $null }
                                $sItRef = "$($it.displayName)" -replace '^\$\(string\.', '' -replace '\)$', ''
                                if ($null -ne $sVal) { $hVals[$sVal] = $sItRef }
                            }
                            $hInfo.Values = $hVals
                        }
                        $hMatch[$sIdx] = $hInfo
                        $aNeededFiles[$sBase] = $true
                    }
                }
            }

            # ---------- 3. Resolve ADML display strings for the needed files only ----------
            $hStr = @{}   # "file|ref" -> literal text
            if ($sLang) {
                foreach ($sFile in $aNeededFiles.Keys) {
                    $sAdml = Join-Path $sPD "$sLang\$sFile.adml"
                    if (-not (Test-Path $sAdml)) { continue }
                    $xa = $null
                    try { $xa = [xml](Get-Content -LiteralPath $sAdml -Raw -Encoding UTF8) } catch { continue }
                    foreach ($st in @($xa.policyDefinitionResources.resources.stringTable.string)) {
                        if ($st.id) { $hStr["$sFile|$($st.id)"] = ("$($st.'#text')").Trim() }
                    }
                }
            }
            $fnName = {
                param($file, $ref)
                if (-not $ref) { return '' }
                $k = "$file|$ref"
                if ($hStr.ContainsKey($k)) { $hStr[$k] } else { $ref }
            }

            # ---------- 4. Emit readable rows ----------
            foreach ($e in $aEntries) {
                $sVn = "$($e.ValueName)"
                $bDel = $sVn -match '^\*\*del\.'
                $sVnClean = $sVn -replace '^\*\*del\.', '' -replace '^\*\*', ''
                $sIdx = ("{0}\{1}" -f $e.Key, $sVnClean).ToLowerInvariant()
                $m = $hMatch[$sIdx]

                $sPolicy = if ($m) { & $fnName $m.File $m.Ref } else { '' }

                $sSetting = if ($bDel) {
                    'Disabled (value removed)'
                } elseif ($m -and $m.Kind -eq 'toggle') {
                    if ("$($e.Data)" -eq $m.Enabled) { 'Enabled' }
                    elseif ("$($e.Data)" -eq $m.Disabled) { 'Disabled' }
                    else { "$($e.Data)" }
                } elseif ($m -and $m.Kind -eq 'enum' -and $m.Values.ContainsKey("$($e.Data)")) {
                    (& $fnName $m.File $m.Values["$($e.Data)"])
                } elseif ($m -and $m.Kind -eq 'boolean') {
                    if ("$($e.Data)" -eq '1') { 'Enabled' } elseif ("$($e.Data)" -eq '0') { 'Disabled' } else { "$($e.Data)" }
                } else {
                    if ($e.Data -is [array]) { $e.Data -join '; ' } else { "$($e.Data)" }
                }

                [PSCustomObject][ordered]@{
                    Scope     = $e.Scope
                    Policy    = $sPolicy
                    Setting   = $sSetting
                    Key       = $e.Key
                    ValueName = $e.ValueName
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
