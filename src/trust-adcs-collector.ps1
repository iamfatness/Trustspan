[CmdletBinding(DefaultParameterSetName = 'Collect')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Discover')]
    [switch] $Discover,

    [Parameter(Mandatory, ParameterSetName = 'Collect')]
    [ValidateLength(3, 180)]
    [string] $CAConfig,

    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 2147483647)]
    [int] $MinimumRequestId = 1,

    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 80)]
    [int] $MaximumPerDisposition = 60
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

function Get-EnterpriseCA {
    $root = [ADSI]'LDAP://RootDSE'
    $configuration = [string]$root.Properties['configurationNamingContext'].Value
    if (-not $configuration) { throw 'The AD configuration naming context is unavailable.' }
    $base = [ADSI]("LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$configuration")
    $search = [System.DirectoryServices.DirectorySearcher]::new($base)
    try {
        $search.Filter = '(objectClass=pKIEnrollmentService)'
        $search.SearchScope = [System.DirectoryServices.SearchScope]::OneLevel
        $search.SizeLimit = 250
        foreach ($name in @('cn', 'dnsHostName', 'certificateTemplates')) {
            [void]$search.PropertiesToLoad.Add($name)
        }
        $results = $search.FindAll()
        try {
            foreach ($result in $results) {
                $name = [string]@($result.Properties['cn'])[0]
                $hostName = [string]@($result.Properties['dnshostname'])[0]
                if ($name -and $hostName) {
                    [pscustomobject]@{ ca = "$hostName\$name"; templates = @($result.Properties['certificatetemplates'] | Sort-Object -Unique) }
                }
            }
        } finally {
            $results.Dispose()
        }
    } finally {
        $search.Dispose()
        $base.Dispose()
        $root.Dispose()
    }
}

function Read-ADCSRows([string] $Configuration, [int] $Disposition, [int] $Limit, [int] $Minimum) {
    $view = New-Object -ComObject CertificateAuthority.View
    $rows = $null
    try {
        $view.OpenConnection($Configuration)
        $requested = [ordered]@{
            RequestID = $true
            Disposition = $true
            RawCertificate = $true
            CertificateTemplate = $false
            RevokedWhen = $false
            RevokedReason = $false
        }
        $indexes = [ordered]@{}
        foreach ($column in $requested.Keys) {
            try {
                $index = $view.GetColumnIndex($false, $column)
                if ($index -lt 0) { throw "Unavailable CA database column $column." }
                $indexes.Add($column, $index)
            } catch {
                if ($requested[$column]) { throw }
            }
        }
        $view.SetResultColumnCount($indexes.Count)
        foreach ($index in $indexes.Values) { $view.SetResultColumn($index) }
        $view.SetRestriction($indexes['Disposition'], 1, 0, $Disposition)
        $view.SetRestriction($indexes['RequestID'], 8, 2, $Minimum)
        $rows = $view.OpenView()
        $records = [System.Collections.Generic.List[object]]::new()
        $complete = $true
        while ($rows.Next() -ne -1) {
            if ($records.Count -ge $Limit) {
                $complete = $false
                break
            }
            $data = @{}
            $columns = $rows.EnumCertViewColumn()
            try {
                while (($position = $columns.Next()) -ne -1) {
                    $name = [string]$columns.GetName()
                    if ($name.StartsWith('Request.')) { $name = $name.Substring(8) }
                    if ($requested.Contains($name)) {
                        $format = if ($name -eq 'RawCertificate') { 1 } else { 0 }
                        $data[$name] = $columns.GetValue($format)
                    }
                }
            } finally {
                [void][Runtime.InteropServices.Marshal]::ReleaseComObject($columns)
            }
            if (-not $data['RawCertificate'] -or -not $data['RequestID'] -or [int]$data['Disposition'] -ne $Disposition) {
                throw 'The CA returned incomplete or inconsistent certificate data.'
            }
            $certificate = ([string]$data['RawCertificate']) -replace '\s', ''
            $template = if ($data['CertificateTemplate']) { [string]$data['CertificateTemplate'] } else { $null }
            $revokedAt = if ($data['RevokedWhen'] -is [datetime]) { $data['RevokedWhen'].ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'") } else { $null }
            $reason = if ($null -ne $data['RevokedReason']) { [int]$data['RevokedReason'] } else { $null }
            $records.Add([pscustomobject]@{ certificate = $certificate; requestId = [int]$data['RequestID']; template = $template;
                disposition = $(if ($Disposition -eq 20) { 'issued' } else { 'revoked' }); revokedAt = $revokedAt; revocationReason = $reason })
        }
        [pscustomobject]@{ complete = $complete; records = $records.ToArray() }
    } finally {
        if ($null -ne $rows) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($rows) }
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($view)
    }
}

if ($Discover) {
    ConvertTo-Json -InputObject @(Get-EnterpriseCA) -Depth 4 -Compress
    return
}

if ($CAConfig -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.-]*\\[^\\\x00-\x1f]{1,100}$') {
    throw 'Supply the enrolled CA as machine\CA name.'
}
$issued = Read-ADCSRows $CAConfig 20 $MaximumPerDisposition $MinimumRequestId
$revoked = Read-ADCSRows $CAConfig 21 $MaximumPerDisposition $MinimumRequestId
$directory = 'unverified'
$templates = @()
try {
    $discovered = @(Get-EnterpriseCA | Where-Object { $_.ca -eq $CAConfig })
    if ($discovered.Count -eq 1) {
        $directory = 'observed'
        $templates = @($discovered[0].templates)
    }
} catch {
    Write-Verbose 'AD directory templates could not be inspected with this connection.'
}

[pscustomobject]@{
    ca = $CAConfig
    directory = $directory
    templates = $templates
    complete = ($MinimumRequestId -eq 1 -and $issued.complete -and $revoked.complete)
    records = @($issued.records) + @($revoked.records)
} | ConvertTo-Json -Depth 5 -Compress
