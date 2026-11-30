[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = $OutputEncoding
[Console]::OutputEncoding = $OutputEncoding
$intent = [Console]::In.ReadToEnd() | ConvertFrom-Json
if ($intent.ca -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.-]*\\[^\\\x00-\x1f]{1,100}$' -or
    $intent.template -notmatch '^[a-zA-Z0-9_-]{1,100}$' -or $intent.issuer -notmatch '^[a-f0-9]{64}$') {
    throw 'Use the approved AD CS authority and published template.'
}

$request = New-Object -ComObject CertificateAuthority.Request
try {
    if ($intent.mode -eq 'submit') {
        if ($intent.csr -notmatch '^[A-Za-z0-9+/]+={0,2}$' -or $intent.csr.Length -gt 22000) {
            throw 'The authorized request does not contain a bounded PKCS #10 CSR.'
        }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            # Request the current CA signing certificate as raw base64.
            $signingCA = [Convert]::FromBase64String($request.GetCACertificate(0, [string]$intent.ca, 1))
            $issuer = [BitConverter]::ToString($sha.ComputeHash($signingCA)).Replace('-', '').ToLowerInvariant()
            if ($issuer -cne $intent.issuer) { throw 'The current CA signing certificate differs from enrollment.' }
        } catch {
            ConvertTo-Json -InputObject @{ status = 'blocked'; requestId = $null; certificate = $null } -Compress
            return
        } finally {
            $sha.Dispose()
        }
        # CR_IN_BASE64 | CR_IN_PKCS10
        $disposition = $request.Submit(0x101, [string]$intent.csr, "CertificateTemplate:$($intent.template)", [string]$intent.ca)
        $id = [int]$request.GetRequestId()
    } elseif ($intent.mode -eq 'retrieve') {
        if ($intent.requestId -notmatch '^[1-9][0-9]{0,9}$') { throw 'Enter an existing CA request ID.' }
        $id = [int]$intent.requestId
        $disposition = $request.RetrievePending($id, [string]$intent.ca)
    } else {
        throw 'Choose submission or read-only retrieval.'
    }
    $result = [ordered]@{ status = 'uncertain'; requestId = $null; certificate = $null }
    if ($id -gt 0) { $result.requestId = $id.ToString([Globalization.CultureInfo]::InvariantCulture) }
    switch ($disposition) {
        2 { $result.status = 'denied' }
        3 {
            # CR_OUT_BASE64HEADER
            $result.certificate = [string]$request.GetCertificate(0)
            $result.status = 'issued'
        }
        5 { $result.status = 'pending' }
    }
    ConvertTo-Json -InputObject $result -Compress
} finally {
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($request)
}
