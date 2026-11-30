[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$intent = [Console]::In.ReadToEnd() | ConvertFrom-Json
$proposal = $intent.proposal
$domain = [string]$proposal.windows.domain
$server = [string]$proposal.windows.server
$zoneName = [string]$proposal.zoneName
$zoneScope = $proposal.windows.scope
$name = [string]$proposal.name
$type = [string]$proposal.type
$hostPattern = '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'
if ($intent.operation -cnotin @('apply', 'inspect') -or $type -cnotin @('A', 'AAAA') -or
    @($proposal.before).Count -ne 1 -or @($proposal.after).Count -ne 1 -or
    $domain -cnotmatch $hostPattern -or $server -cnotmatch $hostPattern -or $zoneName -cnotmatch $hostPattern -or $name -cnotmatch $hostPattern -or
    -not $server.EndsWith(".$domain", [StringComparison]::Ordinal) -or
    ($zoneName -cne $domain -and -not $zoneName.EndsWith(".$domain", [StringComparison]::Ordinal)) -or
    ($name -cne $zoneName -and -not $name.EndsWith(".$zoneName", [StringComparison]::Ordinal)) -or
    ($null -ne $zoneScope -and $zoneScope -cnotmatch '^[a-z0-9_.-]{1,80}$')) {
    throw 'Use an approved static address change on the enrolled Windows DNS scope.'
}
$hostIdentity = Get-CimInstance -ClassName Win32_ComputerSystem
$localServer = ('{0}.{1}' -f $hostIdentity.DNSHostName, $hostIdentity.Domain).ToLowerInvariant()
if (-not $hostIdentity.PartOfDomain -or $localServer -cne $server -or $hostIdentity.Domain -ine $domain) {
    throw 'Run the change on the enrolled domain member.'
}
Import-Module DnsServer -ErrorAction Stop
$zone = Get-DnsServerZone -Name $zoneName -ErrorAction Stop
if (-not $zone.IsDsIntegrated -or $zone.ZoneType -ne 'Primary' -or $zone.IsReverseLookupZone -or $zone.IsPaused -or $zone.IsShutdown) {
    throw 'Choose an active AD-integrated primary forward zone.'
}

$zoneQuery = @{ ZoneName = $zoneName; ErrorAction = 'Stop' }
if ($null -ne $zoneScope) { $zoneQuery.ZoneScope = $zoneScope }
$relative = if ($name -ceq $zoneName) { '@' } else { $name.Substring(0, $name.Length - $zoneName.Length - 1) }
$field = if ($type -ceq 'A') { 'IPv4Address' } else { 'IPv6Address' }
function Is-Static($record) { return $null -eq $record.Timestamp -or [string]$record.Timestamp -ceq '0' }
function Read-ScopeState {
    $records = [System.Collections.Generic.List[object]]::new()
    $delegated = $false
    foreach ($record in @(Get-DnsServerResourceRecord @zoneQuery)) {
        $owner = ([string]$record.HostName).TrimEnd('.').ToLowerInvariant()
        if ($record.RecordType -ceq 'NS' -and $owner -cne '@' -and
            ($relative -ceq $owner -or $relative.EndsWith(".$owner", [StringComparison]::Ordinal))) { $delegated = $true }
        if ($owner -ceq $relative -and $record.RecordType -ceq $type -and $records.Count -lt 33) { $records.Add($record) }
    }
    return @{ records = @($records.ToArray()); delegated = $delegated }
}
function Read-ApprovedAddress($row) {
    if ($row.name -cne $name -or $row.type -cne $type -or [double]$row.ttl -lt 0 -or [double]$row.ttl -gt [int]::MaxValue -or
        [double]$row.ttl -ne [math]::Floor([double]$row.ttl)) { throw 'The record differs from the approved name, type, or TTL.' }
    $address = [System.Net.IPAddress]::Parse([string]$row.content)
    $family = if ($type -ceq 'A') { 'InterNetwork' } else { 'InterNetworkV6' }
    if ([string]$address.AddressFamily -cne $family) { throw 'Use the approved address family.' }
    return $address
}

$execution = 'read-only'
if ($intent.operation -ceq 'apply') {
    $expected = Read-ApprovedAddress $proposal.before[0]
    $replacement = Read-ApprovedAddress $proposal.after[0]
    $preflight = Read-ScopeState
    $records = $preflight.records
    $execution = 'held'
    if (-not $preflight.delegated -and $records.Count -eq 1 -and (Is-Static $records[0]) -and
        $expected.Equals([System.Net.IPAddress]$records[0].RecordData.$field) -and
        $records[0].TimeToLive.TotalSeconds -eq $proposal.before[0].ttl) {
        $oldRecord = $records[0]
        $newRecord = [Microsoft.Management.Infrastructure.CimInstance]::new($oldRecord)
        $recordData = [Microsoft.Management.Infrastructure.CimInstance]::new($oldRecord.RecordData)
        $recordData.$field = $replacement
        $newRecord.RecordData = $recordData
        $newRecord.TimeToLive = [TimeSpan]::FromSeconds($proposal.after[0].ttl)
        try {
            Set-DnsServerResourceRecord @zoneQuery -OldInputObject $oldRecord -NewInputObject $newRecord -Confirm:$false | Out-Null
            $execution = 'returned'
        } catch { $execution = 'uncertain' }
    }
}
$current = Read-ScopeState
$readback = $null
if (-not $current.delegated) {
    $rows = @($current.records | ForEach-Object { @{ content = [string]$_.RecordData.$field; ttl = [int]$_.TimeToLive.TotalSeconds;
        static = (Is-Static $_) } })
    $readback = @{ server = $server; domain = $domain; zoneName = $zoneName; scope = $zoneScope; rows = $rows }
}
@{ execution = $execution; readback = $readback } |
    ConvertTo-Json -Depth 5 -Compress
