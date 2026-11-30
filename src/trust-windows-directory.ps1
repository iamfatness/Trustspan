[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateLength(3, 253)]
    [string] $Domain,

    [Parameter(Mandatory)]
    [ValidateLength(5, 600)]
    [string] $SearchBase,

    [ValidateRange(1, 500)]
    [int] $MaximumHosts = 500
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$Domain = $Domain.ToLowerInvariant()
$SearchBase = $SearchBase.ToLowerInvariant()
$hostPattern = '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'
if ($Domain -notmatch $hostPattern -or
    $SearchBase -notmatch '^(?:(?:ou|cn)=[a-z0-9 _.-]{1,80},)*(?:dc=[a-z0-9-]{1,63},)+dc=[a-z0-9-]{1,63}$') {
    throw 'Use the enrolled Windows DNS domain and search base.'
}
$namingContext = (($Domain -split '\.') | ForEach-Object { "dc=$_" }) -join ','
if ((($SearchBase -split ',') | Where-Object { $_.StartsWith('dc=') }) -join ',' -ne $namingContext) {
    throw 'The search base is outside the enrolled domain.'
}
$state = 'unverified'
$names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$root = $null
$base = $null
$search = $null
$rows = $null
try {
    $auth = [System.DirectoryServices.AuthenticationTypes]::Secure -bor
        [System.DirectoryServices.AuthenticationTypes]::Signing -bor [System.DirectoryServices.AuthenticationTypes]::Sealing
    $root = [System.DirectoryServices.DirectoryEntry]::new('LDAP://RootDSE', $null, $null, $auth)
    $current = [string]$root.Properties['defaultNamingContext'].Value
    if ($current -ine $namingContext) { throw 'The runner is outside the enrolled Windows domain.' }
    $base = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$SearchBase", $null, $null, $auth)
    $search = [System.DirectoryServices.DirectorySearcher]::new($base)
    $search.Filter = '(&(objectCategory=computer)(dNSHostName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'
    $search.ReferralChasing = [System.DirectoryServices.ReferralChasingOption]::None
    $search.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
    $search.PageSize = 100
    $search.SizeLimit = $MaximumHosts + 1
    $search.ClientTimeout = [TimeSpan]::FromSeconds(20)
    $search.ServerTimeLimit = [TimeSpan]::FromSeconds(15)
    [void]$search.PropertiesToLoad.Add('dNSHostName')
    $rows = $search.FindAll()
    $state = 'current'
    $count = 0
    foreach ($row in $rows) {
        $count++
        if ($count -gt $MaximumHosts) { $state = 'partial'; break }
        $hostName = ([string]@($row.Properties['dnshostname'])[0]).TrimEnd('.').ToLowerInvariant()
        if ($hostName.Length -gt 253 -or $hostName -notmatch $hostPattern -or -not $hostName.EndsWith(".$Domain")) {
            $state = 'partial'
            continue
        }
        if (-not $names.Add($hostName)) { $state = 'partial' }
    }
    if ($count -ge $MaximumHosts) { $state = 'partial' }
} catch {
    $names.Clear()
    $state = 'unverified'
    Write-Verbose 'Active Directory discovery failed for the enrolled domain or search base.'
} finally {
    foreach ($resource in @($rows, $search, $base, $root)) {
        if ($null -ne $resource) { $resource.Dispose() }
    }
}
[pscustomobject]@{ domain = $Domain; searchBase = $SearchBase; state = $state; hosts = @($names | Sort-Object) } |
    ConvertTo-Json -Depth 4 -Compress
