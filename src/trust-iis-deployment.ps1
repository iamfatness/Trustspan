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

function Read-ApprovedWinRmBinding {
    $socket = $intent.binding
    $matches = @(Get-WSManInstance -ResourceURI 'winrm/config/listener' -Enumerate | Where-Object {
        [string]$_.Transport -eq 'HTTPS' -and [string]$_.Port -eq '5986'
    })
    if ($matches.Count -ne 1) { throw 'Choose the only WinRM HTTPS listener on port 5986.' }
    $current = $matches[0]
    $selector = [string]$current.Address
    $address = $selector -replace '^IP:', ''
    if ($address -ne '*') {
        $ip = $null
        if ($address.Contains('%') -or -not [Net.IPAddress]::TryParse($address, [ref]$ip)) { throw 'Invalid WinRM address.' }
        $address = $ip.ToString()
    }
    if ($address -cne $socket.ip -or ([string]$current.Hostname).TrimEnd('.').ToLowerInvariant() -cne $socket.hostname -or
        [string]$current.Enabled -ne 'true' -or $current.Source -eq 'GPO') {
        throw 'The enabled WinRM HTTPS listener differs from the approved address or name, or is managed by policy.'
    }
    $assembly = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
    if (Test-Path -LiteralPath $assembly) {
        Add-Type -Path $assembly
        $iis = [Microsoft.Web.Administration.ServerManager]::new()
        try {
            foreach ($site in $iis.Sites) {
                foreach ($binding in $site.Bindings) {
                    if ($binding.Protocol -eq 'https' -and $binding.BindingInformation -match ':5986:[^:]*$') {
                        throw 'An IIS HTTPS binding also uses this port.'
                    }
                }
            }
        } finally {
            $iis.Dispose()
        }
    }
    $predecessor = Find-LocalCertificate $intent.before
    if (-not $predecessor -or [string]$current.CertificateThumbprint -ine $predecessor.Thumbprint) {
        throw 'The WinRM binding no longer uses the approved predecessor.'
    }
    return $selector
}

$winrm = $intent.binding.listener -ceq 'winrm'
try {
    if ($intent.hostname -cne (Read-Hostname) -or $intent.before -notmatch '^[a-f0-9]{64}$' -or
        $intent.after -notmatch '^[a-f0-9]{64}$' -or $intent.after -ceq $intent.before -or
        $intent.action -notin @('deploy', 'rollback') -or
        ($winrm -and ($intent.binding.mode -cne 'ip' -or $intent.binding.site -cne 'WinRM HTTPS' -or $intent.binding.port -ne 5986)) -or
        (-not $winrm -and ($intent.binding.listener -or $intent.binding.mode -cne 'sni')) -or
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
    if ($winrm) {
        [void](Read-ApprovedWinRmBinding)
    } else {
        Add-Type -Path (Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll')
        $manager = [Microsoft.Web.Administration.ServerManager]::new()
        [void](Read-ApprovedBinding $manager)
        $manager.Dispose()
        $manager = $null
    }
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
    if ($winrm) {
        $selector = Read-ApprovedWinRmBinding
        $phase = 'uncertain'
        Set-WSManInstance -ResourceURI 'winrm/config/listener' -SelectorSet @{ Address = $selector; Transport = 'HTTPS' } `
            -ValueSet @{ CertificateThumbprint = $installed.Thumbprint } | Out-Null
    } else {
        $manager = [Microsoft.Web.Administration.ServerManager]::new()
        $binding = Read-ApprovedBinding $manager
        $phase = 'uncertain'
        $binding.CertificateHash = $installed.GetCertHash()
        $manager.CommitChanges()
    }
    $phase = 'returned'
} catch {
    Write-Verbose 'The Windows certificate installation or listener binding could not be completed.'
} finally {
    if ($manager) { $manager.Dispose() }
    if ($file) { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
}
ConvertTo-Json -InputObject @{ execution = $phase } -Compress
