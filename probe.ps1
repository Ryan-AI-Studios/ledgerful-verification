param(
    [Parameter(Mandatory)][string] $Archive,
    [Parameter(Mandatory)][string] $Work,
    [Parameter(Mandatory)][string] $Observer,
    [Parameter(Mandatory)][string] $Receipt
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64' -or -not [Environment]::Is64BitProcess) {
    throw 'This probe requires a hosted Windows x64 run.'
}

$archiveHash = '04f937e1f0918b17b9be6f2294cb2bb66e96e1d9832d1c298e2de088a1d0e668'
if ((Get-Item -LiteralPath $Archive).Length -ne 39989839 -or
    (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $archiveHash) {
    throw 'MinGit archive size or digest differs from the fixed pin.'
}

$members = [ordered]@{
    'git.exe'             = 4422544
    'libiconv-2.dll'       = 1143148
    'libintl-8.dll'        = 298731
    'libpcre2-8-0.dll'     = 717955
    'libwinpthread-1.dll'  = 65442
    'zlib1.dll'            = 128488
}

if ((Test-Path -LiteralPath $Work) -or (Test-Path -LiteralPath $Receipt)) {
    throw 'The staging and result destinations must be fresh.'
}
[void][IO.Directory]::CreateDirectory($Work)
$zip = [IO.Compression.ZipFile]::OpenRead($Archive)
try {
    foreach ($name in $members.Keys) {
        $entries = @($zip.Entries | Where-Object FullName -CEQ "mingw64/bin/$name")
        if ($entries.Count -ne 1 -or $entries[0].Length -ne $members[$name]) {
            throw 'The fixed MinGit member selection changed.'
        }
        $entry = $entries[0].Open()
        try {
            $target = [IO.File]::Open((Join-Path $Work $name), 'CreateNew', 'Write', 'None')
            try { $entry.CopyTo($target) } finally { $target.Dispose() }
        } finally { $entry.Dispose() }
    }
} finally { $zip.Dispose() }

$empty = [IO.File]::Open((Join-Path $Work 'probe.stdin'), 'CreateNew', 'Write', 'None')
$empty.Dispose()
$report = @(& $Observer ([IO.Path]::GetFullPath($Work)))
$exit = $LASTEXITCODE
if ($exit -ne 0 -or $report.Count -ne 1) {
    throw 'The original Git child did not produce the six-member debug event witness.'
}
$match = [regex]::Match($report[0], '\Averified MinGit event files: 6; other image loads without identity: (0|[1-9][0-9]{0,2})\z')
if (-not $match.Success) { throw 'The debug event witness format changed.' }
$unknown = [int]$match.Groups[1].Value
if ($unknown -gt 506) { throw 'The native observation exceeded the event bound.' }
$result = [ordered]@{
    schema = 'ledgerful-generated-mingit-debug-file-identity-v1'
    runtime = 'windows-x64-hosted'
    filesystem = 'NTFS'
    package_archive_sha256 = $archiveHash
    verified_main_image = 'git.exe'
    verified_dll_images = [string[]]@($members.Keys | Where-Object { $_ -cne 'git.exe' })
    unidentified_other_image_loads = $unknown
    git_empty_blob_sha1 = 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391'
    observation = 'debug_event_file_ids_match_held_readers'
}
[IO.File]::WriteAllText($Receipt, (($result | ConvertTo-Json -Depth 3) + "`n"))
