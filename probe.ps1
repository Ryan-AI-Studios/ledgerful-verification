param(
    [Parameter(Mandatory)][string] $Archive,
    [Parameter(Mandatory)][string] $Work,
    [Parameter(Mandatory)][string] $Receipt
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64' -or -not [Environment]::Is64BitProcess) {
    throw 'This probe requires an original Windows x64 hosted run.'
}

$expectedArchiveHash = '04f937e1f0918b17b9be6f2294cb2bb66e96e1d9832d1c298e2de088a1d0e668'
if ((Get-Item -LiteralPath $Archive).Length -ne 39989839 -or
    (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedArchiveHash) {
    throw 'MinGit archive size or digest differs from the published pin.'
}

$expected = [ordered]@{
    'git.exe'             = @(4422544, 'cab4c4eea1d869cf9f7be73868dc9a90ad2df1b1b673e5f8c8714a576c25ea96')
    'libiconv-2.dll'       = @(1143148, '7a282a854e01be726c6cccfe46f548c716aa45b3014818468253aaa4efbcd067')
    'libintl-8.dll'        = @(298731,  '0537c3dd2378218508ebe3cc416d72a99ee2d24ae1c5525e23458f32544ef861')
    'libpcre2-8-0.dll'     = @(717955,  'c135a87ed0f11eae8ffc4cb469671ff0b3f5d71fab5fb024e9b1e7241ca25b52')
    'libwinpthread-1.dll'  = @(65442,   '851f61482ad5b6aac7c6abc54bbe31d24f89e0ca683a75fcec2d47f86b2d2242')
    'zlib1.dll'            = @(128488,  '93e9243a44c29200eeacaf9658efe2558581770e4b11ca4b500e18e424a6e3b5')
}

function Read-Pin($stream, $pin) {
    $stream.Position = 0
    $sha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()
    if ($stream.Length -ne $pin[0] -or $sha -cne $pin[1]) {
        throw 'MinGit reader bytes differ from the staged pin.'
    }
}

function Read-ModulePaths($process) {
    $process.Refresh()
    if ($process.WaitForExit(0)) { throw 'The original probe process exited during observation.' }
    $modules = @($process.Modules)
    if ($modules.Count -gt 256) { throw 'Module census exceeded the probe bound.' }
    $paths = [string[]]@($modules | ForEach-Object { $_.FileName })
    if ($process.WaitForExit(0) -or @($paths | Where-Object { [string]::IsNullOrEmpty($_) }).Count -ne 0) {
        throw 'The original process or a module path became unavailable.'
    }
    [Array]::Sort($paths, [StringComparer]::OrdinalIgnoreCase)
    return ,$paths
}

if (Test-Path -LiteralPath $Work) { throw 'The probe directory must be fresh.' }
[void][IO.Directory]::CreateDirectory($Work)
$paths = [ordered]@{}
$readers = [ordered]@{}
$process = $null
$launched = $false
try {
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        foreach ($name in $expected.Keys) {
            $select = @($zip.Entries | Where-Object FullName -CEQ "mingw64/bin/$name")
            $pin = $expected[$name]
            if ($select.Count -ne 1 -or $select[0].Length -ne $pin[0]) {
                throw 'The fixed MinGit member selection changed.'
            }
            $path = [IO.Path]::GetFullPath((Join-Path $Work $name))
            $paths[$name] = $path
            $member = $select[0].Open()
            try {
                $out = [IO.File]::Open($path, 'CreateNew', 'Write', 'None')
                try { $member.CopyTo($out) } finally { $out.Dispose() }
            } finally { $member.Dispose() }
            $readers[$name] = [IO.File]::Open($path, 'Open', 'Read', 'Read')
            Read-Pin $readers[$name] $pin
        }
    } finally { $zip.Dispose() }

    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $paths['git.exe']
    $start.WorkingDirectory = $Work
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.ArgumentList.Add('hash-object')
    $start.ArgumentList.Add('-t')
    $start.ArgumentList.Add('blob')
    $start.ArgumentList.Add('--stdin')
    $start.Environment.Clear()
    $start.Environment['SystemRoot'] = $env:SystemRoot
    $start.Environment['PATH'] = Join-Path $env:SystemRoot 'System32'
    $start.Environment['GIT_CONFIG_NOSYSTEM'] = '1'
    $start.Environment['GIT_CONFIG_GLOBAL'] = 'NUL'
    $start.Environment['GIT_CEILING_DIRECTORIES'] = $Work
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    if (-not $process.Start()) { throw 'Could not start the original Git probe.' }
    $launched = $true
    $original = $process.SafeHandle
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()

    $clock = [Diagnostics.Stopwatch]::StartNew()
    $stable = $null
    $previous = $null
    while ($clock.Elapsed.TotalSeconds -lt 10) {
        $observed = Read-ModulePaths $process
        if ($original.IsClosed -or $original.IsInvalid -or -not [Object]::ReferenceEquals($process.SafeHandle, $original)) {
            throw 'The original process handle was lost.'
        }
        $seen = @{}
        foreach ($path in $observed) {
            $name = [IO.Path]::GetFileName($path)
            if (-not $paths.Contains($name)) { continue }
            if ($seen.ContainsKey($name) -or -not [StringComparer]::OrdinalIgnoreCase.Equals($path, $paths[$name])) {
                throw 'A package module path did not match the held staging path.'
            }
            $seen[$name] = $true
        }
        if ($clock.Elapsed.TotalSeconds -ge 10) { break }
        if ($seen.Count -eq $expected.Count) {
            $signature = $observed -join ([string][char]0)
            if ($signature -ceq $previous) { $stable = $observed; break }
            $previous = $signature
        } else {
            $previous = $null
        }
        Start-Sleep -Milliseconds 30
    }
    if ($null -eq $stable) { throw 'The package module paths did not stabilize inside the deadline.' }

    $expectedBlob = 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391'
    $process.StandardInput.Close()
    if (-not $process.WaitForExit(5000) -or $process.ExitCode -ne 0 -or
        -not $stdout.Wait(1000) -or -not $stderr.Wait(1000) -or $stderr.Result -cne '' -or
        $stdout.Result -cnotin @("$expectedBlob`n", "$expectedBlob`r`n")) {
        throw 'The original Git process did not complete the empty-input control.'
    }
    foreach ($name in $expected.Keys) { Read-Pin $readers[$name] $expected[$name] }
    $result = [ordered]@{
        schema = 'ledgerful-generated-mingit-share-probe-v1'
        archive_sha256 = $expectedArchiveHash
        runtime = 'windows-x64-hosted'
        powershell_version = $PSVersionTable.PSVersion.ToString()
        read_share = 'FileShare.Read'
        held_members = [string[]]@($expected.Keys)
        matched_package_modules = [string[]]@($expected.Keys | Where-Object { $seen.ContainsKey($_) })
        stable_module_count = $stable.Count
        git_empty_blob_sha1 = $expectedBlob
        observation = 'loader_paths_with_six_open_readers'
    }
    [IO.File]::WriteAllText($Receipt, (($result | ConvertTo-Json -Depth 3) + "`n"))
} finally {
    try {
        if ($null -ne $process) {
            try {
                if ($launched -and -not $process.HasExited) {
                    $process.Kill()
                    if (-not $process.WaitForExit(3000)) { throw 'The owned child did not terminate.' }
                }
            } finally { $process.Dispose() }
        }
    } finally {
        foreach ($reader in $readers.Values) { $reader.Dispose() }
    }
}
