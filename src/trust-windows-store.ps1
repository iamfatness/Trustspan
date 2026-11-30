param(
    [ValidateRange(1, 100)]
    [int] $MaximumPerStore = 100
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$network = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
$machine = $network.HostName.TrimEnd('.').ToLowerInvariant()
$suffix = $network.DomainName.Trim('.').ToLowerInvariant()
if ($suffix -and -not $machine.Contains('.')) { $machine = "$machine.$suffix" }

$stores = foreach ($name in @('My', 'Root')) {
    try {
        $all = @(Get-ChildItem -LiteralPath "Cert:\LocalMachine\$name" | Sort-Object NotAfter -Descending)
        $items = @($all | Select-Object -First $MaximumPerStore | ForEach-Object { [Convert]::ToBase64String($_.RawData) })
        [pscustomobject]@{ name = $name; state = $(if ($all.Count -gt $items.Count) { 'partial' } else { 'current' }); certificates = $items }
    } catch {
        [pscustomobject]@{ name = $name; state = 'unverified'; certificates = @() }
    }
}

[pscustomobject]@{ host = $machine; stores = @($stores) } | ConvertTo-Json -Depth 5 -Compress
