param([string] $ExpectedServicingKb)

function Read-Ledgerful0549BoundedBytes {
    param([IO.Stream] $Stream, [int] $Limit)

    $buffer = [byte[]]::new($Limit + 1)
    $length = 0
    while ($length -le $Limit) {
        $count = $Stream.Read($buffer, $length, $buffer.Length - $length)
        if ($count -eq 0) { break }
        $length += $count
    }
    if ($length -lt 1 -or $length -gt $Limit) { throw 'Invalid input size' }
    $bytes = [byte[]]::new($length)
    [Array]::Copy($buffer, $bytes, $length)
    return ,$bytes
}

function Read-Ledgerful0549PinnedModule {
    param([string] $Path, [string] $Sha256)

    $attributes = [IO.File]::GetAttributes($Path)
    if ($attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) {
        throw 'Invalid module file'
    }
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
    try { $bytes = Read-Ledgerful0549BoundedBytes $stream 65536 }
    finally { $stream.Dispose() }
    $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    if ($digest -cne $Sha256) { throw 'Invalid module digest' }
    return [scriptblock]::Create([Text.UTF8Encoding]::new($false, $true).GetString($bytes))
}

function ConvertTo-Ledgerful0549HostJson {
    param([Collections.IDictionary] $Value)

    # The wire request needs ordinal key order. The pinned projection supplies the
    # fixed insertion order for the receipt, whose digest is over its exact bytes.
    return (ConvertTo-Json -InputObject $Value -Depth 5 -Compress -EscapeHandling EscapeNonAscii) + "`n"
}

function Read-Ledgerful0549HostRequest {
    param([byte[]] $Bytes, [string] $ExpectedServicingKb)

    if ($ExpectedServicingKb -cnotmatch '\AKB[1-9][0-9]{5,8}\z') { throw 'Invalid servicing pin' }
    if ($Bytes.Length -lt 1 -or $Bytes.Length -gt 4096) { throw 'Invalid request size' }
    foreach ($byte in $Bytes) {
        if ($byte -gt 127) { throw 'Invalid request encoding' }
    }
    $raw = [Text.Encoding]::ASCII.GetString($Bytes)
    $parsed = ConvertFrom-Json -InputObject $raw -AsHashtable -Depth 4 -ErrorAction Stop
    if ($parsed -isnot [Collections.IDictionary] -or $parsed.Count -ne 2) { throw 'Invalid request fields' }

    $validated = [ordered]@{}
    $fields = @('image_version', 'name', 'published_nt_build', 'release_commit', 'release_prerelease', 'release_tag')
    foreach ($key in @('expected_runner_release', 'verified_runner_release')) {
        if (@($parsed.Keys) -cnotcontains $key) { throw 'Invalid request key' }
        $release = $parsed[$key]
        if ($release -isnot [Collections.IDictionary] -or $release.Count -ne $fields.Count) {
            throw 'Invalid release fields'
        }
        $validatedRelease = [ordered]@{}
        foreach ($field in $fields) {
            if (@($release.Keys) -cnotcontains $field) { throw 'Invalid release key' }
            $value = $release[$field]
            if ($field -ceq 'release_prerelease') {
                if ($value -isnot [bool]) { throw 'Invalid prerelease value' }
            } elseif ($value -isnot [string] -or $value -cnotmatch '\A[A-Za-z0-9./_-]{1,128}\z') {
                throw 'Invalid release value'
            }
            $validatedRelease[$field] = $value
        }
        $validated[$key] = $validatedRelease
    }
    if ((ConvertTo-Ledgerful0549HostJson $validated) -cne $raw) { throw 'Invalid request representation' }
    return $validated
}

function Invoke-Ledgerful0549HostBridge {
    param([Collections.IDictionary] $Request, [string] $ExpectedServicingKb, [scriptblock] $ReadHost)

    $arguments = @{
        ExpectedRunnerRelease = $Request['expected_runner_release']
        VerifiedRunnerRelease = $Request['verified_runner_release']
        ExpectedServicingKb = $ExpectedServicingKb
        ReadHost = $ReadHost
    }
    $records = @(Invoke-Ledgerful0549HostDiscovery @arguments *>&1)
    if ($records.Count -ne 1 -or $records[0] -isnot [Collections.IDictionary]) { throw 'Invalid host receipt' }
    $json = ConvertTo-Ledgerful0549HostJson $records[0]
    $response = [Text.Encoding]::UTF8.GetBytes($json)
    if ($response.Length -gt 4096) { throw 'Invalid receipt size' }
    return ,$response
}

# Dot sourcing defines the boundary functions for fabricated tests.
if ($MyInvocation.InvocationName -eq '.') { return }

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$refusal = 2
try {
    $native = Read-Ledgerful0549PinnedModule (Join-Path $PSScriptRoot 'WindowsImageIdentity.ps1') `
        '0efb1006e51338594a8aa45d6db428082ce061ae9f9274a87e897c01b467a174'
    $projection = Read-Ledgerful0549PinnedModule (Join-Path $PSScriptRoot 'HostDiscovery.ps1') `
        '04e9e6cc7b402058529291cfca6a021606b3e5bef49aeffdea58f107db35ca61'
    $nativeOutput = @(. $native *>&1)
    $projectionOutput = @(. $projection *>&1)
    if ($nativeOutput.Count -ne 0 -or $projectionOutput.Count -ne 0) { throw 'Unexpected module output' }

    $inputStream = [Console]::OpenStandardInput()
    $requestBytes = Read-Ledgerful0549BoundedBytes $inputStream 4096
    $request = Read-Ledgerful0549HostRequest $requestBytes $ExpectedServicingKb
    $refusal = 3
    $receipt = Invoke-Ledgerful0549HostBridge -Request $request -ExpectedServicingKb $ExpectedServicingKb -ReadHost {
        param($servicingKb)
        Get-Ledgerful0549WindowsHostReadback -ExpectedServicingKb $servicingKb -ErrorAction Stop
    }
    [Console]::OpenStandardOutput().Write($receipt, 0, $receipt.Length)
    exit 0
} catch {
    [Console]::Error.WriteLine('Windows generated host discovery refused')
    exit $refusal
}
