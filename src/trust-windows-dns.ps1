[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ConfigPath
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$domain = [string]$config.domain
$server = [string]$config.server
$hostPattern = '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'
if ($domain -cnotmatch $hostPattern -or $server -cnotmatch $hostPattern -or
    -not $server.EndsWith(".$domain", [StringComparison]::Ordinal)) {
    throw 'Use the enrolled Windows DNS server and AD domain.'
}
if ($config.autoDiscover -isnot [bool] -or @($config.zones).Count -gt 16) {
    throw 'Use a valid Windows DNS collection configuration.'
}
$hostIdentity = Get-CimInstance -ClassName Win32_ComputerSystem
$localServer = ('{0}.{1}' -f $hostIdentity.DNSHostName, $hostIdentity.Domain).ToLowerInvariant()
if (-not $hostIdentity.PartOfDomain -or $localServer -cne $server -or $hostIdentity.Domain -ine $domain) {
    throw 'Run the Windows DNS collector on the enrolled domain member.'
}

$requested = [ordered]@{}
foreach ($entry in @($config.zones)) {
    $name = [string]$entry.name
    $scope = $entry.scope
    if ($name -cnotmatch $hostPattern -or ($name -cne $domain -and -not $name.EndsWith(".$domain", [StringComparison]::Ordinal)) -or
        ($null -ne $scope -and $scope -cnotmatch '^[a-z0-9_.-]{1,80}$')) {
        throw 'Use a zone within the enrolled domain and its exact Windows DNS scope.'
    }
    $requested["$name|$scope"] = @{ name = $name; scope = $scope }
}

$zones = [System.Collections.Generic.List[object]]::new()
$state = 'current'
try {
    Import-Module DnsServer -ErrorAction Stop
    $available = @{}
    foreach ($zone in @(Get-DnsServerZone -ErrorAction Stop)) {
        $name = ([string]$zone.ZoneName).TrimEnd('.').ToLowerInvariant()
        if ($name -cnotmatch $hostPattern -or ($name -cne $domain -and -not $name.EndsWith(".$domain", [StringComparison]::Ordinal)) -or
            $zone.IsReverseLookupZone -or $zone.ZoneType -ne 'Primary' -or $zone.IsPaused -or $zone.IsShutdown) { continue }
        $available[$name] = $zone
    }
    if ($config.autoDiscover) {
        foreach ($name in @($available.Keys | Sort-Object)) {
            if (-not $available[$name].IsDsIntegrated) { continue }
            if (-not $requested.Contains("$name|")) {
                if ($requested.Count -ge 16) { $state = 'partial'; break }
                $requested["$name|"] = @{ name = $name; scope = $null }
            }
            try {
                foreach ($entry in @(Get-DnsServerZoneScope -ZoneName $name -ErrorAction Stop | Sort-Object ZoneScope)) {
                    $scope = ([string]$entry.ZoneScope).ToLowerInvariant()
                    if ($scope -ceq $name) { continue }
                    if ($scope -cnotmatch '^[a-z0-9_.-]{1,80}$') { $state = 'partial'; continue }
                    if ($requested.Contains("$name|$scope")) { continue }
                    if ($requested.Count -ge 16) { $state = 'partial'; break }
                    $requested["$name|$scope"] = @{ name = $name; scope = $scope }
                }
            } catch {
                $state = 'partial'
                Write-Verbose 'Windows DNS zone scopes could not be listed.'
            }
        }
    }

    $remaining = 1500
    foreach ($entry in $requested.Values) {
        $records = [System.Collections.Generic.List[object]]::new()
        $zone = $available[$entry.name]
        $zoneState = 'unverified'
        if ($null -ne $zone) {
            $query = @{ ZoneName = $entry.name; ErrorAction = 'Stop' }
            if ($null -ne $entry.scope) { $query.ZoneScope = $entry.scope }
            try {
                foreach ($record in @(Get-DnsServerResourceRecord @query |
                        Where-Object { $_.RecordType -in @('A', 'AAAA', 'CNAME', 'NS', 'CAA') } | Select-Object -First ($remaining + 1))) {
                    if ($records.Count -ge $remaining) { break }
                    $type = [string]$record.RecordType
                    $relative = ([string]$record.HostName).TrimEnd('.').ToLowerInvariant()
                    $owner = if ($relative -eq '@') { $entry.name } else { "$relative.$($entry.name)" }
                    $data = $record.RecordData
                    $value = switch ($type) {
                        'A' { [string]$data.IPv4Address }
                        'AAAA' { [string]$data.IPv6Address }
                        'CNAME' { [string]$data.HostNameAlias }
                        'NS' { [string]$data.NameServer }
                        'CAA' { '{0} {1} {2}' -f $data.Flags, $data.Tag, $data.Value }
                    }
                    $projected = @{ name = $owner; type = $type; value = $value; ttl = [int]$record.TimeToLive.TotalSeconds }
                    if ($type -in @('A', 'AAAA')) {
                        $projected.static = $null -eq $record.Timestamp -or [string]$record.Timestamp -ceq '0'
                    }
                    $records.Add([pscustomobject]$projected)
                }
                $zoneState = if ($records.Count -ge $remaining) { 'partial' } else { 'current' }
            } catch {
                $records.Clear()
                Write-Verbose 'Windows DNS could not return the enrolled zone scope.'
            }
        }
        $remaining -= $records.Count
        if ($zoneState -ne 'current') { $state = 'partial' }
        $zones.Add([pscustomobject]@{ name = $entry.name; scope = $entry.scope; state = $zoneState;
            adIntegrated = [bool]$zone.IsDsIntegrated; signed = [bool]$zone.IsSigned; records = @($records.ToArray()) })
    }
} catch {
    $zones.Clear()
    $state = 'unverified'
    Write-Verbose 'Windows DNS inventory is unavailable on the enrolled host.'
}
[pscustomobject]@{ domain = $domain; server = $server; state = $state; zones = @($zones.ToArray()) } |
    ConvertTo-Json -Depth 6 -Compress
