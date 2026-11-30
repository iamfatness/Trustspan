[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Console]::InputEncoding
$intent = [Console]::In.ReadToEnd() | ConvertFrom-Json
$phase = 'held'
$manager = $null
$file = $null

function Read-Hostname {
    $properties = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $machine = $properties.HostName.TrimEnd('.').ToLowerInvariant()
    $suffix = $properties.DomainName.Trim('.').ToLowerInvariant()
    if ($suffix -and -not $machine.Contains('.')) { return "$machine.$suffix" }
    return $machine
}

function Find-LocalCertificate([string] $Digest) {
    $matches = @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My' | Where-Object {
        $_.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant() -ceq $Digest
    })
    if ($matches.Count -eq 1) { return $matches[0] }
    return $null
}

function Read-ApprovedBinding($Server) {
    $socket = $intent.binding
    $candidates = @(
        foreach ($site in $Server.Sites) {
            foreach ($binding in $site.Bindings) {
                if ($binding.Protocol -ne 'https' -or $binding.BindingInformation -notmatch '^(.*):([0-9]{1,5}):([^:]*)$') { continue }
                $address = $Matches[1].Trim('[', ']')
                $port = [int]$Matches[2]
                $name = $Matches[3].TrimEnd('.').ToLowerInvariant()
                if ($port -ne $socket.port -or $name -cne $socket.hostname) { continue }
                if (-not $address -or $address -eq '0.0.0.0' -or $address -eq '::') { $address = '*' }
                [pscustomobject]@{ site = $site; binding = $binding; address = $address }
            }
        }
    )
    if ($candidates.Count -ne 1 -or $candidates[0].site.Name -cne $socket.site -or
        $candidates[0].site.State -ne 'Started' -or $candidates[0].address -cne $socket.ip) {
        throw 'The HTTPS listener changed or shares its hostname and port with another IIS site.'
    }
    $current = $candidates[0].binding
    if (([int]$current.SslFlags -band 3) -ne 1 -or $current.CertificateStoreName -ine 'My') {
        throw 'The listener must use SNI and the local machine My certificate store.'
    }
    $predecessor = Find-LocalCertificate $intent.before
    if (-not $predecessor -or [Convert]::ToHexString($current.CertificateHash) -cne $predecessor.Thumbprint.ToUpperInvariant()) {
        throw 'The IIS binding no longer uses the approved predecessor.'
    }
    return $current
}

try {
    if ($intent.hostname -cne (Read-Hostname) -or $intent.before -notmatch '^[a-f0-9]{64}$' -or
        $intent.after -notmatch '^[a-f0-9]{64}$' -or $intent.after -ceq $intent.before -or
        $intent.action -notin @('deploy', 'rollback') -or $intent.binding.mode -cne 'sni' -or
        $intent.binding.store -ine 'My' -or $intent.certificate -notmatch '^[A-Za-z0-9+/]+={0,2}$' -or
        $intent.certificate.Length -gt 22000) {
        throw 'The deployment is outside this host or the approved Windows certificate scope.'
    }
    $bytes = [Convert]::FromBase64String($intent.certificate)
    $intended = [Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
    try {
        if ($intended.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant() -cne $intent.after -or
            $intended.NotBefore -gt [DateTime]::Now -or $intended.NotAfter -le [DateTime]::Now) {
            throw 'The public certificate differs from the approved leaf or has expired.'
        }
    } finally {
        $intended.Dispose()
    }
    Add-Type -Path (Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll')
    $manager = [Microsoft.Web.Administration.ServerManager]::new()
    [void](Read-ApprovedBinding $manager)
    $manager.Dispose()
    $manager = $null
    $installed = Find-LocalCertificate $intent.after
    if (-not $installed -or -not $installed.HasPrivateKey) {
        if ($intent.action -eq 'rollback') { throw 'The rollback certificate and its private key must still be installed.' }
        $file = Join-Path ([System.IO.Path]::GetTempPath()) ('trustspan-' + [guid]::NewGuid() + '.cer')
        [System.IO.File]::WriteAllBytes($file, $bytes)
        $certreq = Join-Path $env:windir 'System32\certreq.exe'
        $phase = 'uncertain'
        & $certreq -q -accept -machine $file | Out-Null
        $installed = Find-LocalCertificate $intent.after
        if (-not $installed -or -not $installed.HasPrivateKey) { throw 'A matching machine private key could not be attached.' }
    }
    $manager = [Microsoft.Web.Administration.ServerManager]::new()
    $binding = Read-ApprovedBinding $manager
    $phase = 'uncertain'
    $binding.CertificateHash = $installed.GetCertHash()
    $manager.CommitChanges()
    $phase = 'returned'
} catch {
    Write-Verbose 'The Windows certificate installation or IIS binding could not be completed.'
} finally {
    if ($manager) { $manager.Dispose() }
    if ($file) { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
}
ConvertTo-Json -InputObject @{ execution = $phase } -Compress
