param(
    [ValidateRange(1, 100)]
    [int] $MaximumPerStore = 100,

    [switch] $InspectIis,
    [switch] $ProbeIis,

    [ValidateRange(1, 64)]
    [int] $MaximumListeners = 32,

    [ValidateRange(1, 64)]
    [int] $MaximumProbes = 12,

    [ValidateLength(1, 160)]
    [string] $IisSite,

    [ValidateLength(1, 253)]
    [string] $IisHostname
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

function Read-IisListeners {
    $assembly = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
    if (-not (Test-Path -LiteralPath $assembly)) { return @{ state = 'unavailable'; bindings = @() } }
    $manager = $null
    try {
        Add-Type -Path $assembly
        $manager = [Microsoft.Web.Administration.ServerManager]::new()
        if ($ProbeIis -and -not ('Trustspan.LocalTlsObservation' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Threading;

namespace Trustspan {
    public static class LocalTlsObservation {
        public static string Read(string address, int port, string serverName) {
            if (!IPAddress.TryParse(address, out IPAddress ip)) return null;
            if (!IPAddress.IsLoopback(ip) && !NetworkInterface.GetAllNetworkInterfaces().Any(nic =>
                nic.GetIPProperties().UnicastAddresses.Any(item => item.Address.Equals(ip)))) return null;
            using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2)))
            using (var client = new TcpClient(ip.AddressFamily)) {
                try {
                    client.ConnectAsync(ip, port, timeout.Token).AsTask().GetAwaiter().GetResult();
                    // Record the leaf presented by IIS without evaluating client trust.
                    using (var stream = new SslStream(client.GetStream(), false, (sender, cert, chain, errors) => true)) {
                        stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = serverName },
                            timeout.Token).GetAwaiter().GetResult();
                        return stream.RemoteCertificate == null ? null : Convert.ToBase64String(stream.RemoteCertificate.GetRawCertData());
                    }
                } catch (Exception ex) when (ex is SocketException || ex is System.IO.IOException ||
                    ex is System.Security.Authentication.AuthenticationException || ex is OperationCanceledException) {
                    return null;
                }
            }
        }
    }
}
'@
        }
        $rows = [System.Collections.Generic.List[object]]::new()
        $state = if ($IisSite -or $IisHostname) { 'partial' } else { 'current' }
        $probed = 0
        $storesByName = @{}
        foreach ($site in $manager.Sites) {
            if ($IisSite -and $site.Name -cne $IisSite) { continue }
            foreach ($binding in $site.Bindings) {
                if ($binding.Protocol -ne 'https') { continue }
                if ($rows.Count -ge $MaximumListeners) {
                    return @{ state = 'partial'; bindings = $rows.ToArray() }
                }
                if ($binding.BindingInformation -notmatch '^(.*):([0-9]{1,5}):([^:]*)$') { $state = 'partial'; continue }
                $ip = $Matches[1].Trim('[', ']')
                $port = [int]$Matches[2]
                $hostname = $Matches[3].TrimEnd('.').ToLowerInvariant()
                if ($IisHostname -and $hostname -cne $IisHostname) { continue }
                if ($port -lt 1 -or $port -gt 65535 -or $ip.Contains('%') -or
                    ($hostname -and ($hostname.Length -gt 253 -or $hostname -notmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'))) {
                    $state = 'partial'
                    continue
                }
                if (-not $ip -or $ip -eq '0.0.0.0' -or $ip -eq '::') { $ip = '*' }
                $parsedIp = $null
                if ($ip -ne '*' -and -not [Net.IPAddress]::TryParse($ip, [ref]$parsedIp)) { $state = 'partial'; continue }
                $flags = [int]$binding.SslFlags
                $mode = if ($flags -band 2) { 'central' } elseif ($flags -band 1) { 'sni' } else { 'ip' }
                $store = $null
                $configured = $null
                try {
                    if ($mode -ne 'central') {
                        $name = [string]$binding.CertificateStoreName
                        $bytes = $binding.CertificateHash
                        if ($name -match '^[a-zA-Z0-9_-]{1,64}$') {
                            $store = $name
                            if ($bytes -and $bytes.Length -eq 20) {
                                $thumbprint = [Convert]::ToHexString($bytes)
                                if (-not $storesByName.ContainsKey($name)) {
                                    $installed = @{}
                                    foreach ($item in @(Get-ChildItem -LiteralPath "Cert:\LocalMachine\$name")) {
                                        $installed[$item.Thumbprint] = [Convert]::ToBase64String($item.RawData)
                                    }
                                    $storesByName[$name] = $installed
                                }
                                $configured = $storesByName[$name][$thumbprint]
                            }
                        }
                    }
                } catch {
                    $state = 'partial'
                }
                $local = $null
                if ($ProbeIis -and $site.State -eq 'Started' -and $probed -lt $MaximumProbes -and ($mode -eq 'ip' -or $hostname)) {
                    $probed++
                    $address = if ($ip -eq '*') { '127.0.0.1' } else { $ip }
                    $serverName = if ($hostname) { $hostname } else { $address }
                    $local = [Trustspan.LocalTlsObservation]::Read($address, $port, $serverName)
                    if (-not $local -and $ip -eq '*') {
                        $serverName = if ($hostname) { $hostname } else { '::1' }
                        $local = [Trustspan.LocalTlsObservation]::Read('::1', $port, $serverName)
                    }
                }
                $rows.Add([pscustomobject]@{ site = [string]$site.Name; ip = $ip; port = $port; hostname = $hostname;
                    mode = $mode; store = $store; configured = $configured; local = $local })
            }
        }
        return @{ state = $state; bindings = $rows.ToArray() }
    } catch {
        Write-Verbose 'IIS configuration or local TLS observation could not be inspected.'
        return @{ state = 'unverified'; bindings = @() }
    } finally {
        if ($manager) { $manager.Dispose() }
    }
}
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

$inventory = [ordered]@{ host = $machine; stores = @($stores) }
if ($InspectIis -or $ProbeIis) { $inventory.Add('iis', (Read-IisListeners)) }
[pscustomobject]$inventory | ConvertTo-Json -Depth 7 -Compress
