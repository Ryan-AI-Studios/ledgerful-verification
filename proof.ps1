$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$runtime = Join-Path $env:RUNNER_TEMP 'engine-dead-code-260efab-runtime'
$evidence = Join-Path $env:RUNNER_TEMP 'engine-dead-code-260efab-evidence'
try {
  New-Item -ItemType Directory -Path $runtime, $evidence | Out-Null
} catch {
  throw 'Public proof scratch unavailable'
}
$targetDirectory = Join-Path $runtime 'target'
$cargoHome = Join-Path $runtime 'cargo-home'
$out = Join-Path $runtime 'temporary.stdout'
$err = Join-Path $runtime 'temporary.stderr'
$terminal = 'runner-context'
$harness = $null
$proofTree = $null
$runnerObservation = $null
$proofRepo = 'Ryan-AI-Studios/ledgerful-verification'
$proofRef = 'refs/heads/proof/engine-dead-code-same-process-260efab'
$workflowPath = '.github/workflows/engine-dead-code-public-libtest.yml'
$remote = 'https://github.com/Ryan-AI-Studios/Ledgerful.git'
$base = '260efabbf54a02d81fd797e8c208b13de004efc4'
$baseTree = '4dca0ed8d31db519e31597c9bc7e77320bad8988'
$baseBlob = '5a3ba24cb6d3fd0d8763d7b878d686b2adbed43b'
$tree = '92a7e81f5b93303dce25618d3a1a830f0a259ebe'
$testPath = 'tests/integration/cli_dead_code.rs'
$blob = 'b5361370f953a3a5904b441cc1513cbb83c94018'
$patchPath = 'fixtures/dead-code-fixture-isolation.patch'
$patchBlob = 'f6793a670cd90cabdc30db04318ae943111b06d7'
$patchSha256 = 'ec81a77ec6bbd84910d2074ad494613a731674aef3b71374825f1c02d00df5f8'
$patch = Join-Path $PSScriptRoot $patchPath
try {
  if ($env:GITHUB_REPOSITORY -cne $proofRepo -or $env:GITHUB_REPOSITORY_ID -cne '1493979590' -or
      $env:GITHUB_EVENT_NAME -cne 'push' -or $env:GITHUB_REF -cne $proofRef -or
      $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_ARCH -cne 'X64' -or
      $env:RUNNER_OS -cne $env:PROOF_RUNNER_OS -or
      (($env:PROOF_RUNNER_IMAGE -cne 'windows-2025' -or $env:RUNNER_OS -cne 'Windows') -and
       ($env:PROOF_RUNNER_IMAGE -cne 'ubuntu-24.04' -or $env:RUNNER_OS -cne 'Linux')) -or
      $env:GITHUB_WORKFLOW_SHA -cne $env:GITHUB_SHA -or
      $env:GITHUB_SHA -cnotmatch '^[a-f0-9]{40}$' -or
      $env:GITHUB_RUN_ID -cnotmatch '^[0-9]{1,20}$' -or
      $env:ImageOS -cnotmatch '^[A-Za-z0-9._-]{1,40}$' -or $env:ImageVersion -cnotmatch '^[0-9.]{1,40}$' -or
      $env:GITHUB_WORKFLOW_REF -cne "$proofRepo/$workflowPath@$proofRef") {
    throw 'Public hosted proof context required'
  }
  $event = Get-Content -LiteralPath $env:GITHUB_EVENT_PATH -Raw | ConvertFrom-Json
  if ($event.created -isnot [bool] -or $event.created -ne $true -or
      $event.deleted -isnot [bool] -or $event.deleted -ne $false -or
      $event.forced -isnot [bool] -or $event.forced -ne $false -or
      $event.before -cne ('0' * 40) -or $event.repository.id -ne 1493979590 -or
      $event.repository.private -isnot [bool] -or $event.repository.private -or
      $event.repository.owner.id -ne 156494218 -or
      $event.after -cne $env:GITHUB_SHA -or $event.ref -cne $env:GITHUB_REF -or
      $env:GITHUB_RUN_ATTEMPT -cne '1') { throw 'Initial branch push required' }
  $runnerObservation = [ordered]@{
    label = $env:PROOF_RUNNER_IMAGE; os = $env:RUNNER_OS; arch = $env:RUNNER_ARCH
    image_os = $env:ImageOS; image_version = $env:ImageVersion
  }
  $terminal = 'toolchain'
  if ($env:TOOLCHAIN_OUTCOME -cne 'success') { throw 'toolchain' }
  $terminal = 'source-binding'
  $git = (Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1).Path
  if (![IO.Path]::IsPathFullyQualified($git)) { throw 'Native Git path is absent' }
  $env:GIT_CONFIG_GLOBAL = if ($IsWindows) { 'NUL' } else { '/dev/null' }
  $env:GIT_CONFIG_NOSYSTEM = '1'
  $env:GIT_CONFIG_COUNT = '0'
  $env:GIT_TERMINAL_PROMPT = '0'
  $env:GCM_INTERACTIVE = 'Never'
  $source = Join-Path $runtime 'source'
  New-Item -ItemType Directory -Path $source, $targetDirectory, $cargoHome | Out-Null

  function Invoke-ProofGit {
    param([string[]] $GitArguments, [string] $Repository = $source)
    $lines = @(& $git -C $Repository -c credential.helper= -c core.autocrlf=false -c core.eol=lf -c http.followRedirects=false @GitArguments 2>$null)
    $nativeExit = $global:LASTEXITCODE
    if ($null -eq $nativeExit -or $nativeExit -ne 0) { throw "Fixed public source Git step failed ($($GitArguments[0]))" }
    return $lines
  }

  function Assert-One {
    param([object[]] $Lines, [string] $Expected)
    if ($Lines.Count -ne 1 -or $Lines[0] -cne $Expected) { throw 'Exact Git source observation differs' }
  }

  function Assert-ProofPatch {
    Assert-One @(Invoke-ProofGit @('rev-parse',"HEAD:$patchPath") $PSScriptRoot) $patchBlob
    Assert-One @(Invoke-ProofGit @('hash-object','--no-filters','--',$patchPath) $PSScriptRoot) $patchBlob
    if ((Get-FileHash -LiteralPath $patch -Algorithm SHA256).Hash.ToLowerInvariant() -cne $patchSha256) {
      throw 'Patch digest differs'
    }
  }

  function Assert-Candidate {
    Assert-One @(Invoke-ProofGit @('rev-parse','HEAD')) $base
    Assert-One @(Invoke-ProofGit @('write-tree')) $tree
    Assert-One @(Invoke-ProofGit @('rev-parse',":$testPath")) $blob
    Assert-One @(Invoke-ProofGit @('hash-object','--no-filters','--',$testPath)) $blob
    Assert-One @(Invoke-ProofGit @('status','--porcelain=v1','--untracked-files=all')) "M  $testPath"
    Assert-One @(Invoke-ProofGit @('diff','--cached','--name-only','--no-ext-diff','--no-renames',$base,'--')) $testPath
    $null = Invoke-ProofGit @('diff','--cached','--check',$base,'--')
  }

  $terminal = 'proof-checkout'
  Assert-One @(Invoke-ProofGit @('rev-parse','HEAD') $PSScriptRoot) $env:GITHUB_SHA
  # Use raw commit headers because shallow checkout can hide parent objects.
  $commit = @(Invoke-ProofGit @('cat-file','commit',$env:GITHUB_SHA) $PSScriptRoot)
  $headerEnd = [Array]::IndexOf($commit, '')
  if ($headerEnd -le 0 -or @($commit[0..($headerEnd - 1)] | Where-Object { $_ -cmatch '^parent ' }).Count -ne 0) {
    throw 'Original proof must be a root commit'
  }
  $proofTree = @(Invoke-ProofGit @('rev-parse','HEAD^{tree}') $PSScriptRoot)
  if ($proofTree.Count -ne 1 -or $proofTree[0] -cnotmatch '^[0-9a-f]{40}$') { throw 'Proof tree unavailable' }
  $proofTree = $proofTree[0]
  Assert-ProofPatch

  $terminal = 'product-base'
  $null = Invoke-ProofGit -GitArguments @('init', '--quiet', '--object-format=sha1')
  $null = Invoke-ProofGit @('fetch','--quiet','--no-tags','--depth=1',$remote,$base)
  Assert-One @(Invoke-ProofGit @('rev-parse','FETCH_HEAD')) $base
  Assert-One @(Invoke-ProofGit @('rev-parse','FETCH_HEAD^{tree}')) $baseTree
  Assert-One @(Invoke-ProofGit @('rev-parse',"FETCH_HEAD:$testPath")) $baseBlob
  $null = Invoke-ProofGit @('checkout','--quiet','--detach',$base)
  Assert-One @(Invoke-ProofGit @('hash-object','--no-filters','--',$testPath)) $baseBlob
  if (@(Invoke-ProofGit -GitArguments @('status','--porcelain=v1','--untracked-files=all')).Count -ne 0) {
    throw 'Initial public source checkout is dirty'
  }
  $terminal = 'candidate-patch'
  $null = Invoke-ProofGit @('apply','--index','--check','--whitespace=error-all',$patch)
  $null = Invoke-ProofGit @('apply','--index','--whitespace=error-all',$patch)
  Assert-Candidate

  $terminal = 'toolchain'
  $cargoApp = Get-Command cargo -CommandType Application -ErrorAction Stop | Select-Object -First 1
  if (![IO.Path]::IsPathFullyQualified($cargoApp.Path)) { throw 'Native Cargo path is absent' }
  $cargo = $cargoApp.Path
  $version = @(& $cargo '+1.98.1' '--version' 2>$null)
  if ($LASTEXITCODE -ne 0 -or $version.Count -ne 1 -or $version[0] -cnotmatch '^cargo 1\.98\.1 \(') {
    throw 'Exact proof Cargo release required'
  }
  $wanted = @('cli_dead_code::dead_code_trait_impl_analyze_not_unreachable_unused_stays__slow',
              'cli_dead_code::dead_code_explain_indexed_empty_findings_copy__slow')
  $testArgs = @('+1.98.1','test','--locked','--package','ledgerful','--test','integration',
                '--all-features','--','--exact','--test-threads=2') + $wanted
  function Invoke-ScrubbedCargo {
    param([string[]] $Arguments)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $cargo
    $start.WorkingDirectory = $source
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    # Preserve RUNNER_TRACKING_ID for hosted cleanup of Cargo descendants.
    # Remove credential and workflow channels from the child environment.
    foreach ($key in @($start.Environment.Keys)) {
      if ($key -imatch '^(ACTIONS_|GITHUB_|GH_|GL_|CARGO_|RUSTC_WRAPPER$|RUSTC_WORKSPACE_WRAPPER$|RUSTFLAGS$|RUSTDOCFLAGS$|RUSTUP_TOOLCHAIN$)' -or
          $key -imatch '(^|_)(TOKEN|PASSWORD|SECRET|CREDENTIAL|API_KEY)(_|$)') {
        $null = $start.Environment.Remove($key)
      }
    }
    $start.Environment['CARGO_HOME'] = $cargoHome
    $start.Environment['CARGO_TARGET_DIR'] = $targetDirectory
    $start.Environment['CARGO_TERM_COLOR'] = 'never'
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    $stdout = $null
    $stderr = $null
    try {
      $stdout = [IO.File]::Create($out)
      $stderr = [IO.File]::Create($err)
      if (!$process.Start()) { throw 'cargo-start' }
      $copyOut = $process.StandardOutput.BaseStream.CopyToAsync($stdout)
      $copyErr = $process.StandardError.BaseStream.CopyToAsync($stderr)
      $process.WaitForExit()
      $null = $copyOut.GetAwaiter().GetResult()
      $null = $copyErr.GetAwaiter().GetResult()
      return $process.ExitCode
    } finally {
      if ($null -ne $stdout) { $stdout.Dispose() }
      if ($null -ne $stderr) { $stderr.Dispose() }
      $process.Dispose()
    }
  }
  $harnessRuns = @()
  foreach ($iteration in 1..3) {
    $terminal = "cargo-exit-$iteration"
    $cargoExit = Invoke-ScrubbedCargo $testArgs
    if ($null -eq $cargoExit -or $cargoExit -ne 0) { throw 'cargo-exit' }
    $terminal = "stream-bounds-$iteration"
    $bytesOut = (Get-Item -LiteralPath $out).Length
    $bytesErr = (Get-Item -LiteralPath $err).Length
    if ($bytesOut -gt 2MB -or $bytesErr -gt 8MB) { throw 'Proof stream exceeds retained evidence limit' }
    $terminal = "harness-output-$iteration"
    $rows = @([IO.File]::ReadLines($out) | Where-Object { $_ -cmatch '^test \S+ \.\.\. ' })
    $running = @([IO.File]::ReadLines($out) | Where-Object { $_ -cmatch '^running [0-9]+ tests?$' })
    $footer = @([IO.File]::ReadLines($out) | Where-Object { $_ -cmatch '^test result: ' })
    if ($rows.Count -ne 2 -or $running.Count -ne 1 -or $running[0] -cne 'running 2 tests' -or
        $footer.Count -ne 1 -or
        $footer[0] -cnotmatch '^test result: ok\. 2 passed; 0 failed; 0 ignored; 0 measured; [0-9]{1,10} filtered out; finished in [0-9]{1,10}\.[0-9]{1,6}s$') {
      throw 'harness'
    }
    $allowlisted = @(foreach ($name in $wanted) {
      $line = "test $name ... ok"
      if (@($rows | Where-Object { $_ -ceq $line }).Count -ne 1) { throw 'case' }
      $line
    })
    $harnessRuns += [ordered]@{ iteration = $iteration; banner = $running[0]; rows = $allowlisted; footer = $footer[0] }
  }
  $terminal = 'source-readback'
  Assert-ProofPatch
  Assert-Candidate
  $harness = $harnessRuns
  $terminal = 'passed'
} catch {
  # Report the fixed stage only, never an exception or native stream.
  $harness = $null
} finally {
  try {
    foreach ($path in @($out, $err)) {
      if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -ErrorAction Stop }
    }
  } catch {
    if ($terminal -ceq 'passed') { $terminal = 'capture-cleanup' }
    $harness = $null
  }
}
$receipt = [ordered]@{
  schema = 'ledgerful-engine-dead-code-same-process-v2'
  result = if ($terminal -ceq 'passed') { 'PASS' } else { 'STOP' }
  terminal = $terminal
  source = [ordered]@{ repository = 'Ryan-AI-Studios/Ledgerful'; base = $base; base_tree = $baseTree
    base_blob = $baseBlob; candidate_tree = $tree; path = $testPath; candidate_blob = $blob
    patch_blob = $patchBlob; patch_sha256 = $patchSha256 }
  proof = [ordered]@{ repository = $proofRepo; ref = $proofRef; workflow = $workflowPath
    tree = $proofTree; runner = $runnerObservation
    run_id = if ($env:GITHUB_RUN_ID -cmatch '^[0-9]{1,20}$') { $env:GITHUB_RUN_ID } else { $null }
    workflow_sha = if ($env:GITHUB_SHA -cmatch '^[a-f0-9]{40}$') { $env:GITHUB_SHA } else { $null }
    attempt = 1 }
}
if ($terminal -ceq 'passed') {
  $receipt['cargo_argv'] = $testArgs
  $receipt['harness'] = $harness
  $receipt['terminal_source_readback'] = $true
}
$receiptPath = Join-Path $evidence 'receipt.json'
try {
  $receipt | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $receiptPath -Encoding utf8NoBOM
  $size = (Get-Item -LiteralPath $receiptPath).Length
  if ($size -le 0 -or $size -gt 16KB) { throw 'receipt-size' }
  Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value 'evidence_ready=true' -Encoding utf8NoBOM
} catch {
  throw 'Public proof receipt unavailable'
}
if ($receipt.result -cne 'PASS') { throw "Public proof stopped at $terminal" }
