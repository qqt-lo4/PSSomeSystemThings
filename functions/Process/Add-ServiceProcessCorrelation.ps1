function Add-ServiceProcessCorrelation {
    <#
    .SYNOPSIS
        Cross-links a process snapshot, listening-port list and service list by process id.

    .DESCRIPTION
        Pure in-memory correlation (no remote query) that joins the three data sets a server
        audit already collects on their common ProcessId key, so the report can navigate
        between them:

            - Each process   gets a 'Service' property: the display names of the services
                              hosted by that process (a svchost.exe host may run several).
            - Each listening port gets a 'Service' property: the services of its owning
                              process (same PID), i.e. what is actually behind the port.

        The owning PID already lives on the port (ProcessId) and process (ProcessId) objects,
        so no extra column is invented there; only the service names are grafted on. Kept
        separate from the collection functions (Get-ProcessSnapshot / Get-ListeningPort) and
        from the HTML rendering so the join stays a testable data-manipulation step.

        Services with ProcessId 0 (stopped / not running) map to no process and are ignored.

    .PARAMETER Process
        Process snapshot objects (from Get-ProcessSnapshot). Each must carry ProcessId.
        Enriched in place with a 'Service' property (array of service display names).

    .PARAMETER ListeningPort
        Listening-port objects (from Get-ListeningPort). Each must carry ProcessId.
        Enriched in place with a 'Service' property (array of service display names).

    .PARAMETER Service
        Service objects. Each must carry ProcessId and DisplayName (Name is used as a
        fallback when DisplayName is empty).

    .PARAMETER PassThru
        Emit the (same, now-enriched) Process and ListeningPort objects to the pipeline.
        By default the function enriches its inputs in place and returns nothing.

    .OUTPUTS
        None by default; with -PassThru the enriched Process and ListeningPort objects.

    .EXAMPLE
        Add-ServiceProcessCorrelation -Process $aProc -ListeningPort $aPorts -Service $aSvc

    .NOTES
        Author  : Loic Ade
        Version : 1.0.0

        1.0.0 (2026-08-20) - Initial version
    #>
    [CmdletBinding()]
    Param(
        [AllowNull()]
        [object[]]$Process,

        [AllowNull()]
        [object[]]$ListeningPort,

        [AllowNull()]
        [object[]]$Service,

        [switch]$PassThru
    )

    Process {
        # PID -> sorted, de-duplicated service display names. Only running
        # services (ProcessId > 0) map to a live process.
        $hPidToServices = @{}
        foreach ($oSvc in $Service) {
            if (-not $oSvc) { continue }
            $iPid = 0
            if ($null -ne $oSvc.ProcessId) { [void][int]::TryParse("$($oSvc.ProcessId)", [ref]$iPid) }
            if ($iPid -le 0) { continue }

            $sLabel = if ($oSvc.DisplayName) { $oSvc.DisplayName } else { $oSvc.Name }
            if (-not $sLabel) { continue }

            if (-not $hPidToServices.ContainsKey($iPid)) {
                $hPidToServices[$iPid] = [System.Collections.Generic.List[string]]::new()
            }
            if ($hPidToServices[$iPid] -notcontains $sLabel) { $hPidToServices[$iPid].Add($sLabel) }
        }

        # Helper: attach the service-name array for an object's own ProcessId.
        $fnAttach = {
            Param($oItem)
            if (-not $oItem) { return }
            $iPid = 0
            if ($null -ne $oItem.ProcessId) { [void][int]::TryParse("$($oItem.ProcessId)", [ref]$iPid) }
            $aNames = if ($iPid -gt 0 -and $hPidToServices.ContainsKey($iPid)) {
                @($hPidToServices[$iPid] | Sort-Object)
            } else {
                @()
            }
            $oItem | Add-Member -NotePropertyName 'Service' -NotePropertyValue $aNames -Force
        }

        foreach ($oProc in $Process)     { & $fnAttach $oProc }
        foreach ($oPort in $ListeningPort) { & $fnAttach $oPort }

        if ($PassThru) {
            @($Process) | Where-Object { $_ }
            @($ListeningPort) | Where-Object { $_ }
        }
    }
}
