param(
    [ValidateRange(1, 100)]
    [int] $MaximumPerStore = 100,

    [switch] $InspectIis,
    [switch] $ProbeIis,
    [switch] $InspectWinRm,
    [switch] $ProbeWinRm,
    [switch] $ProbeAdDs,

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

function Initialize-LocalTlsObservation {
    if (-not ('Trustspan.LocalTlsObservation' -as [type])) {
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
                    // Record the leaf presented by the local listener without evaluating client trust.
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
}

function Read-NtdsPersonalStore {
    if (-not ('Trustspan.NtdsPersonalStore' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace Trustspan {
    public static class NtdsPersonalStore {
        private static readonly IntPtr SystemProvider = new IntPtr(10);
        private const uint Services = 0x00050000;
        private const uint OpenExisting = 0x00004000;
        private const uint ReadOnly = 0x00008000;
        private const int CryptNotFound = unchecked((int)0x80092004);

        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr cryptProvider, uint flags, string store);
        [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CertEnumCertificatesInStore(IntPtr store, IntPtr previous);
        [DllImport("crypt32.dll", ExactSpelling = true)]
        private static extern bool CertFreeCertificateContext(IntPtr certificate);
        [DllImport("crypt32.dll", ExactSpelling = true)]
        private static extern bool CertCloseStore(IntPtr store, uint flags);

        public static string[] Read(int limit) {
            IntPtr store = CertOpenStore(SystemProvider, 0, IntPtr.Zero, Services | OpenExisting | ReadOnly, @"NTDS\My");
            if (store == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastPInvokeError());
            IntPtr current = IntPtr.Zero;
            var certificates = new List<string>();
            try {
                while (certificates.Count < limit) {
                    current = CertEnumCertificatesInStore(store, current);
                    if (current == IntPtr.Zero) {
                        int error = Marshal.GetLastPInvokeError();
                        if (error != CryptNotFound) throw new Win32Exception(error);
                        break;
                    }
                    using (var certificate = new X509Certificate2(current)) {
                        certificates.Add(Convert.ToBase64String(certificate.RawData));
                    }
                }
                return certificates.ToArray();
            } finally {
                if (current != IntPtr.Zero) CertFreeCertificateContext(current);
                CertCloseStore(store, 0);
            }
        }
    }
}
'@
    }
    try {
        $certificates = @([Trustspan.NtdsPersonalStore]::Read($MaximumPerStore + 1))
        return @{ name = 'NTDS-My'; state = $(if ($certificates.Count -gt $MaximumPerStore) { 'partial' } else { 'current' });
            certificates = @($certificates | Select-Object -First $MaximumPerStore) }
    } catch {
        Write-Verbose 'The NTDS Personal certificate store could not be read.'
        return @{ name = 'NTDS-My'; state = 'unverified'; certificates = @() }
    }
}

function Read-AdDsTls {
    param([string] $Hostname, [bool] $Running)
    Initialize-LocalTlsObservation
    $rows = foreach ($endpoint in @(@{ site = 'AD DS LDAPS'; port = 636 }, @{ site = 'AD DS Global Catalog'; port = 3269 })) {
        $local = $null
        $probeAddress = $null
        if ($Running) {
            foreach ($address in @('127.0.0.1', '::1')) {
                $local = [Trustspan.LocalTlsObservation]::Read($address, $endpoint.port, $Hostname)
                if ($local) { $probeAddress = $address; break }
            }
        }
        [pscustomobject]@{ site = $endpoint.site; ip = '*'; port = $endpoint.port; hostname = $Hostname; mode = 'ip';
            store = $null; configured = $null; local = $local; probeAddress = $probeAddress }
    }
    return @{ state = $(if ($rows[0].local -and $rows[1].local) { 'current' } else { 'partial' }); bindings = @($rows) }
}

function Read-IisListeners {
    $assembly = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
    if (-not (Test-Path -LiteralPath $assembly)) { return @{ state = 'unavailable'; bindings = @() } }
    $manager = $null
    try {
        Add-Type -Path $assembly
        $manager = [Microsoft.Web.Administration.ServerManager]::new()
        if ($ProbeIis) { Initialize-LocalTlsObservation }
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
function Read-WinRmListeners {
    if (-not (Get-Command Get-WSManInstance -ErrorAction SilentlyContinue)) {
        return @{ state = 'unavailable'; bindings = @() }
    }
    try {
        $listeners = @(Get-WSManInstance -ResourceURI 'winrm/config/listener' -Enumerate)
        if ($ProbeWinRm) { Initialize-LocalTlsObservation }
        $rows = [System.Collections.Generic.List[object]]::new()
        $state = 'current'
        $probed = 0
        foreach ($listener in $listeners) {
            if ([string]$listener.Transport -ne 'HTTPS') { continue }
            if ($rows.Count -ge $MaximumListeners) { return @{ state = 'partial'; bindings = $rows.ToArray() } }
            $address = ([string]$listener.Address) -replace '^IP:', ''
            $ip = $null
            if ($address -ne '*') {
                if ($address.Contains('%') -or -not [Net.IPAddress]::TryParse($address, [ref]$ip)) { $state = 'partial'; continue }
                $address = $ip.ToString()
            }
            $port = 0
            $enabled = $false
            $hostname = ([string]$listener.Hostname).TrimEnd('.').ToLowerInvariant()
            if (-not [int]::TryParse([string]$listener.Port, [ref]$port) -or $port -lt 1 -or $port -gt 65535 -or
                -not [bool]::TryParse([string]$listener.Enabled, [ref]$enabled) -or
                ($hostname -and ($hostname.Length -gt 253 -or $hostname -notmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'))) {
                $state = 'partial'
                continue
            }
            $configured = $null
            $thumbprint = ([string]$listener.CertificateThumbprint).Trim()
            if ($thumbprint -match '^[a-fA-F0-9]{40}$') {
                try {
                    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$thumbprint"
                    $configured = [Convert]::ToBase64String($cert.RawData)
                } catch {
                    $state = 'partial'
                }
            } elseif ($enabled) {
                $state = 'partial'
            }
            $local = $null
            $probeAddress = $null
            if ($ProbeWinRm -and $enabled) {
                $reported = foreach ($value in @($listener.ListeningOn)) {
                    $parsed = $null
                    $candidate = [string]$value
                    if (-not $candidate.Contains('%') -and [Net.IPAddress]::TryParse($candidate, [ref]$parsed)) {
                        $normalized = $parsed.ToString()
                        if ($address -eq '*' -or $address -eq $normalized) { $normalized }
                    }
                }
                $addresses = @($reported | Sort-Object -Unique -Property @{ Expression = { $_ -notin @('127.0.0.1', '::1') } }, @{ Expression = { $_ } })
                foreach ($candidate in $addresses) {
                    if ($probed -ge $MaximumProbes) { break }
                    $probed++
                    $serverName = if ($hostname) { $hostname } else { $candidate }
                    $local = [Trustspan.LocalTlsObservation]::Read($candidate, $port, $serverName)
                    if ($local) { $probeAddress = $candidate; break }
                }
                if (-not $local) { $state = 'partial' }
            }
            $rows.Add([pscustomobject]@{ site = 'WinRM HTTPS'; ip = $address; port = $port; hostname = $hostname; enabled = $enabled;
                mode = 'ip'; store = 'My'; configured = $configured; local = $local; probeAddress = $probeAddress })
        }
        return @{ state = $state; bindings = $rows.ToArray() }
    } catch {
        Write-Verbose 'WinRM HTTPS listener configuration or local TLS could not be inspected.'
        return @{ state = 'unverified'; bindings = @() }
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
if ($InspectWinRm -or $ProbeWinRm) { $inventory.Add('winrm', (Read-WinRmListeners)) }
if ($ProbeAdDs) {
    $ntds = Get-Service -Name NTDS -ErrorAction SilentlyContinue
    $ldaps = @{ state = 'unavailable'; bindings = @() }
    $store = @{ name = 'NTDS-My'; state = 'unverified'; certificates = @() }
    if ($ntds) {
        $store = Read-NtdsPersonalStore
        $ldaps = if ($machine.Contains('.')) { Read-AdDsTls -Hostname $machine -Running ($ntds.Status -eq 'Running') }
            else { @{ state = 'unverified'; bindings = @() } }
    }
    $inventory.stores += $store
    $inventory.Add('ldaps', $ldaps)
}
[pscustomobject]$inventory | ConvertTo-Json -Depth 7 -Compress
