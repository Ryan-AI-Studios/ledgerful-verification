# Public projection for an explicitly injected, approved Windows host reader.

function Test-Ledgerful0549DiscoveryInteger {
    param($Value)
    return $Value -is [int] -or $Value -is [long] -or $Value -is [uint32]
}

function Invoke-Ledgerful0549HostDiscovery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $ExpectedRunnerRelease,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $VerifiedRunnerRelease,
        [Parameter(Mandatory)] [string] $ExpectedServicingKb,
        [Parameter(Mandatory)] [scriptblock] $ReadHost
    )

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    if ($ExpectedServicingKb -cnotmatch '\AKB[1-9][0-9]{5,8}\z') {
        throw 'Expected servicing KB is outside the public schema'
    }
    $imagePatterns = [ordered]@{
        name = '\Awindows-[0-9a-z-]{1,60}\z'
        image_version = '\A[0-9]{8}(\.[0-9]{1,10}){1,3}\z'
        release_tag = '\A[a-z0-9-]+/[0-9]{8}(\.[0-9]{1,10}){1,3}\z'
        release_commit = '\A[0-9a-f]{40}\z'
        published_nt_build = '\A10\.0\.[1-9][0-9]{3,8}\.[0-9]{1,9}\z'
    }
    foreach ($field in $imagePatterns.Keys) {
        if ($ExpectedRunnerRelease[$field] -isnot [string] -or
            $ExpectedRunnerRelease[$field] -cnotmatch $imagePatterns[$field] -or
            $VerifiedRunnerRelease[$field] -isnot [string] -or
            $VerifiedRunnerRelease[$field] -cne $ExpectedRunnerRelease[$field]) {
            throw 'Authenticated runner release differs from its independently selected pin'
        }
    }
    if ($ExpectedRunnerRelease['release_prerelease'] -isnot [bool] -or
        $VerifiedRunnerRelease['release_prerelease'] -isnot [bool] -or
        $VerifiedRunnerRelease['release_prerelease'] -cne $ExpectedRunnerRelease['release_prerelease']) {
        throw 'Authenticated runner release prerelease state differs from its pin'
    }

    try {
        # Capture redirectable reader streams. Only one dictionary is admissible.
        $observations = @(& $ReadHost $ExpectedServicingKb *>&1)
    } catch {
        throw 'Approved host reader failed'
    }
    if ($observations.Count -ne 1 -or $observations[0] -isnot [System.Collections.IDictionary]) {
        throw 'Approved host reader returned an ambiguous observation'
    }
    $observed = $observations[0]
    if ($observed.Kind -isnot [string] -or $observed.Kind -cne 'windows-host-readback' -or
        $observed.Registry -isnot [System.Collections.IDictionary] -or
        $observed.Cim -isnot [System.Collections.IDictionary] -or
        $observed.Runtime -isnot [System.Collections.IDictionary]) {
        throw 'Host observation shape is incomplete'
    }
    $registry = $observed.Registry
    $cim = $observed.Cim
    $runtime = $observed.Runtime

    if ($runtime.OsArchitecture -isnot [string] -or $runtime.OsArchitecture -cne 'X64' -or
        $runtime.ProcessArchitecture -isnot [string] -or $runtime.ProcessArchitecture -cne 'X64') {
        throw 'Native x64 host and process roles are required'
    }
    $parts = $VerifiedRunnerRelease['published_nt_build'].Split('.')
    $build = $parts[2]
    $ubr = [int] $parts[3]
    $ntVersion = "10.0.$build"
    if (!(Test-Ledgerful0549DiscoveryInteger $registry.Major) -or $registry.Major -ne 10 -or
        !(Test-Ledgerful0549DiscoveryInteger $registry.Minor) -or $registry.Minor -ne 0 -or
        !(Test-Ledgerful0549DiscoveryInteger $registry.Ubr) -or $registry.Ubr -ne $ubr -or
        $registry.Build -isnot [string] -or $registry.Build -cne $build -or
        $cim.Build -isnot [string] -or $cim.Build -cne $build -or
        $cim.NtVersion -isnot [string] -or $cim.NtVersion -cne $ntVersion -or
        $runtime.NtVersion -isnot [string] -or $runtime.NtVersion -cne $ntVersion) {
        throw 'Registry, CIM and runtime build identity disagrees with the authenticated image'
    }
    if ($cim.ServicingKbs -isnot [array] -or $cim.ServicingKbs.Count -ne 1 -or
        $cim.ServicingKbs[0] -isnot [string] -or $cim.ServicingKbs[0] -cne $ExpectedServicingKb) {
        throw 'CIM does not report the selected servicing KB exactly once'
    }
    if (!(Test-Ledgerful0549DiscoveryInteger $cim.ProductType) -or $cim.ProductType -ne 3 -or
        !(Test-Ledgerful0549DiscoveryInteger $cim.Sku) -or $cim.Sku -ne 8 -or
        $registry.EditionId -isnot [string] -or $registry.EditionId -cne 'ServerDatacenter' -or
        $registry.InstallationType -isnot [string] -or $registry.InstallationType -cne 'Server') {
        throw 'Registry and CIM do not identify the reviewed Datacenter role'
    }

    $directories = @(
        ,@($registry.WindowsDirectory, 'C:\Windows')
        ,@($cim.WindowsDirectory, 'C:\Windows')
        ,@($runtime.WindowsDirectory, 'C:\Windows')
        ,@($cim.SystemDirectory, 'C:\Windows\System32')
        ,@($runtime.SystemDirectory, 'C:\Windows\System32')
    )
    foreach ($directory in $directories) {
        if ($directory[0] -isnot [string] -or $directory[0] -ine $directory[1]) {
            throw 'Reported Windows directories are outside the expected default roles'
        }
    }
    if ($runtime.DirectoriesPresent -isnot [bool] -or !$runtime.DirectoriesPresent) {
        throw 'Default Windows directory roles were not observed'
    }

    # These are public Windows release/build-lab tokens, not free-form host strings.
    $branchPattern = 'ge_release(?:_svc_(?:prod[1-9]|ltp))?'
    $buildLabPattern = '\A' + [regex]::Escape($build) + '\.[0-9]{1,9}\.amd64fre\.' +
                       $branchPattern + '\.[0-9]{6}-[0-9]{4}\z'
    if ($registry.BuildBranch -isnot [string] -or $registry.BuildBranch -cnotmatch ('\A' + $branchPattern + '\z') -or
        $registry.BuildLabEx -isnot [string] -or $registry.BuildLabEx -cnotmatch $buildLabPattern) {
        throw 'Registry release tokens are outside the generated discovery schema'
    }

    return [ordered]@{
        schema = 'ledgerful-0549-public-host-discovery-v1'
        provider_image = [ordered]@{
            name = $VerifiedRunnerRelease['name']
            image_version = $VerifiedRunnerRelease['image_version']
            release_tag = $VerifiedRunnerRelease['release_tag']
            release_commit = $VerifiedRunnerRelease['release_commit']
            release_prerelease = $VerifiedRunnerRelease['release_prerelease']
            published_nt_build = $VerifiedRunnerRelease['published_nt_build']
        }
        registry = [ordered]@{
            major = 10; minor = 0; build = [int] $build; ubr = $ubr
            build_lab_ex = $registry.BuildLabEx; build_branch = $registry.BuildBranch
            edition_id = 'ServerDatacenter'; installation_type = 'Server'
        }
        cim = [ordered]@{
            nt_version = $ntVersion; build = [int] $build; sku = 8; product_type = 3
            installed_servicing_kb = $ExpectedServicingKb
        }
        runtime = [ordered]@{
            nt_version = $ntVersion; os_architecture = 'X64'; process_architecture = 'X64'
            windows_directory_role = 'windows-default'; system_directory_role = 'system32-default'
        }
    }
}
