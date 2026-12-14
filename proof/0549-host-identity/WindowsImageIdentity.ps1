# Dot-sourcing defines the reader and validator. It performs no host reads.

function Get-Ledgerful0549WindowsHostReadback {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('\AKB[1-9][0-9]{5,8}\z')]
        [string] $ExpectedServicingKb
    )

    if (![Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
            [Runtime.InteropServices.OSPlatform]::Windows)) {
        throw 'Windows host readback requires Windows'
    }
    $osArchitecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    $processArchitecture = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()
    if ($osArchitecture -cne 'X64' -or $processArchitecture -cne 'X64') {
        throw 'Windows host readback requires a native x64 process on x64 Windows'
    }
    if ($ExpectedServicingKb -cnotmatch '\AKB[1-9][0-9]{5,8}\z') {
        throw 'Expected servicing KB must use canonical uppercase spelling'
    }

    $localMachine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
    )
    $currentVersion = $null
    try {
        $currentVersion = $localMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion', $false)
        if ($null -eq $currentVersion -or
            $currentVersion.GetValueKind('UBR') -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            throw 'Windows servicing revision is unavailable from the native registry view'
        }
        $registry = [ordered]@{
            Build = $currentVersion.GetValue('CurrentBuildNumber')
            Major = $currentVersion.GetValue('CurrentMajorVersionNumber')
            Minor = $currentVersion.GetValue('CurrentMinorVersionNumber')
            Ubr = $currentVersion.GetValue('UBR')
            BuildLabEx = $currentVersion.GetValue('BuildLabEx')
            BuildBranch = $currentVersion.GetValue('BuildBranch')
            EditionId = $currentVersion.GetValue('EditionID')
            InstallationType = $currentVersion.GetValue('InstallationType')
            WindowsDirectory = $currentVersion.GetValue('SystemRoot')
        }
    } finally {
        if ($null -ne $currentVersion) { $currentVersion.Dispose() }
        $localMachine.Dispose()
    }

    $systems = @(Get-CimInstance -ClassName Win32_OperatingSystem -Property @(
        'Version', 'BuildNumber', 'OperatingSystemSKU', 'ProductType', 'WindowsDirectory', 'SystemDirectory'
    ) -ErrorAction Stop)
    if ($systems.Count -ne 1) { throw 'Windows OS CIM identity is ambiguous' }
    # Query only the frozen KB. The response is installed-update evidence from CIM.
    $updates = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -Property HotFixID -Filter "HotFixID = '$ExpectedServicingKb'" -ErrorAction Stop)
    $windowsDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
    $systemDirectory = [Environment]::SystemDirectory

    return [ordered]@{
        Kind = 'windows-host-readback'
        Registry = $registry
        Cim = [ordered]@{
            NtVersion = $systems[0].Version
            Build = $systems[0].BuildNumber
            Sku = $systems[0].OperatingSystemSKU
            ProductType = $systems[0].ProductType
            WindowsDirectory = $systems[0].WindowsDirectory
            SystemDirectory = $systems[0].SystemDirectory
            ServicingKbs = @($updates | ForEach-Object { $_.HotFixID })
        }
        Runtime = [ordered]@{
            OsArchitecture = $osArchitecture
            ProcessArchitecture = $processArchitecture
            NtVersion = [Environment]::OSVersion.Version.ToString(3)
            WindowsDirectory = $windowsDirectory
            SystemDirectory = $systemDirectory
            DirectoriesPresent = [IO.Directory]::Exists($windowsDirectory) -and [IO.Directory]::Exists($systemDirectory)
        }
    }
}

function Assert-Ledgerful0549IdentityText {
    param(
        [System.Collections.IDictionary] $Values,
        [System.Collections.IDictionary] $Patterns,
        [string] $Scope
    )
    if ($null -eq $Values) { throw "$Scope identity is missing" }
    foreach ($name in $Patterns.Keys) {
        if ($Values[$name] -isnot [string] -or $Values[$name] -cnotmatch $Patterns[$name]) {
            throw "$Scope identity has missing or invalid $name"
        }
    }
}

function Assert-Ledgerful0549PinnedIdentity {
    param(
        [System.Collections.IDictionary] $Expected,
        [System.Collections.IDictionary] $Observed,
        [System.Collections.IDictionary] $Patterns,
        [string] $Scope
    )
    Assert-Ledgerful0549IdentityText $Expected $Patterns "Expected $Scope"
    Assert-Ledgerful0549IdentityText $Observed $Patterns "Observed $Scope"
    foreach ($name in $Patterns.Keys) {
        if ($Observed[$name] -cne $Expected[$name]) { throw "$Scope identity changed at $name" }
    }
}

function Test-Ledgerful0549Integer {
    param($Value)
    return $Value -is [int] -or $Value -is [long] -or $Value -is [uint32]
}

function Assert-Ledgerful0549WindowsImageIdentity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Pin,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $ExpectedJob,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $ProviderReadback,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $WindowsReadback
    )

    $ErrorActionPreference = 'Stop'
    if ($Pin.Provider -isnot [System.Collections.IDictionary] -or
        $Pin.Windows -isnot [System.Collections.IDictionary]) {
        throw 'Frozen provider or Windows pin is missing or invalid'
    }

    # ProviderReadback is supplied by the separate authenticated provider reader.
    # This function only checks the evidence boundary and frozen values.
    if ($ProviderReadback.Kind -isnot [string] -or $ProviderReadback.Kind -cne 'github-actions-setup-job' -or
        $ProviderReadback.Job -isnot [System.Collections.IDictionary] -or
        $ProviderReadback.Image -isnot [System.Collections.IDictionary] -or
        $ProviderReadback.SetupLogSha256 -isnot [string] -or
        $ProviderReadback.SetupLogSha256 -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'Provider setup-job evidence is missing'
    }
    Assert-Ledgerful0549PinnedIdentity $ExpectedJob $ProviderReadback.Job ([ordered]@{
        Repository = '\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z'
        RunId = '\A[1-9][0-9]{0,19}\z'
        RunAttempt = '\A[1-9][0-9]{0,8}\z'
        JobId = '\A[1-9][0-9]{0,19}\z'
        HeadSha = '\A[0-9a-f]{40}\z'
    }) 'GitHub job'
    Assert-Ledgerful0549PinnedIdentity $Pin.Provider $ProviderReadback.Image ([ordered]@{
        Name = '\Awindows-[0-9a-z-]{1,60}\z'
        ImageVersion = '\A[0-9]{8}(\.[0-9]{1,10}){1,3}\z'
        ReleaseTag = '\A[a-z0-9-]+/[0-9]{8}(\.[0-9]{1,10}){1,3}\z'
        ReleaseCommit = '\A[0-9a-f]{40}\z'
        PublishedNtBuild = '\A10\.0\.[1-9][0-9]{3,8}\.[0-9]{1,9}\z'
    }) 'runner image'
    if ($Pin.Provider.ReleasePrerelease -isnot [bool] -or
        $ProviderReadback.Image.ReleasePrerelease -isnot [bool] -or
        $ProviderReadback.Image.ReleasePrerelease -cne $Pin.Provider.ReleasePrerelease) {
        throw 'Runner image release prerelease flag is missing or changed'
    }

    $expected = $Pin.Windows
    Assert-Ledgerful0549IdentityText $expected ([ordered]@{
        NtVersion = '\A10\.0\.[1-9][0-9]{3,8}\z'
        BuildLabEx = '\A[0-9A-Za-z_.-]{1,128}\z'
        BuildBranch = '\A[0-9A-Za-z_.-]{1,128}\z'
        EditionId = '\A[0-9A-Za-z_.-]{1,80}\z'
        InstallationType = '\A[0-9A-Za-z _.()-]{1,80}\z'
        WindowsDirectory = '\A[A-Za-z]:\\[Ww][Ii][Nn][Dd][Oo][Ww][Ss]\z'
        SystemDirectory = '\A[A-Za-z]:\\[Ww][Ii][Nn][Dd][Oo][Ww][Ss]\\[Ss][Yy][Ss][Tt][Ee][Mm]32\z'
        ServicingKb = '\AKB[1-9][0-9]{5,8}\z'
    }) 'Expected Windows'
    if ($WindowsReadback.Kind -isnot [string] -or $WindowsReadback.Kind -cne 'windows-host-readback' -or
        $WindowsReadback.Registry -isnot [System.Collections.IDictionary] -or
        $WindowsReadback.Cim -isnot [System.Collections.IDictionary] -or
        $WindowsReadback.Runtime -isnot [System.Collections.IDictionary]) {
        throw 'Independent Windows registry, CIM and runtime readback is incomplete'
    }

    $registry = $WindowsReadback.Registry
    $cim = $WindowsReadback.Cim
    $runtime = $WindowsReadback.Runtime
    if ($runtime.OsArchitecture -isnot [string] -or $runtime.OsArchitecture -cne 'X64' -or
        $runtime.ProcessArchitecture -isnot [string] -or $runtime.ProcessArchitecture -cne 'X64') {
        throw 'Windows or process architecture is ambiguous or outside native x64 scope'
    }

    $build = $expected.NtVersion.Split('.')[2]
    if (!(Test-Ledgerful0549Integer $registry.Major) -or $registry.Major -ne 10 -or
        !(Test-Ledgerful0549Integer $registry.Minor) -or $registry.Minor -ne 0 -or
        $registry.Build -isnot [string] -or $registry.Build -cne $build -or
        $cim.Build -isnot [string] -or $cim.Build -cne $build -or
        $runtime.NtVersion -isnot [string] -or $runtime.NtVersion -cne $expected.NtVersion -or
        $cim.NtVersion -isnot [string] -or $cim.NtVersion -cne $expected.NtVersion) {
        throw 'Windows NT build differs across the expected, registry, CIM or runtime identity'
    }
    if (!(Test-Ledgerful0549Integer $expected.Ubr) -or $expected.Ubr -lt 0 -or
        !(Test-Ledgerful0549Integer $registry.Ubr) -or $registry.Ubr -ne $expected.Ubr) {
        throw 'Windows Update Build Revision is missing or changed'
    }
    if ($Pin.Provider.PublishedNtBuild -cne ($expected.NtVersion + '.' + $expected.Ubr)) {
        throw 'Published runner NT build disagrees with the separately pinned Windows build and revision'
    }
    foreach ($name in 'BuildLabEx', 'BuildBranch', 'EditionId', 'InstallationType') {
        if ($registry[$name] -isnot [string] -or $registry[$name] -cne $expected[$name]) {
            throw "Windows registry identity changed at $name"
        }
    }
    if (!(Test-Ledgerful0549Integer $expected.Sku) -or $expected.Sku -le 0 -or
        !(Test-Ledgerful0549Integer $cim.Sku) -or $cim.Sku -ne $expected.Sku -or
        !(Test-Ledgerful0549Integer $cim.ProductType) -or $cim.ProductType -ne 3) {
        throw 'Windows Server product or SKU identity is ambiguous'
    }
    $directories = @($runtime.WindowsDirectory, $registry.WindowsDirectory, $cim.WindowsDirectory,
                     $runtime.SystemDirectory, $cim.SystemDirectory)
    if ($expected.SystemDirectory -ine ($expected.WindowsDirectory + '\System32') -or
        @($directories | Where-Object { $_ -isnot [string] }).Count -ne 0 -or
        $runtime.DirectoriesPresent -isnot [bool] -or !$runtime.DirectoriesPresent -or
        $runtime.WindowsDirectory -ine $expected.WindowsDirectory -or
        $registry.WindowsDirectory -ine $expected.WindowsDirectory -or
        $cim.WindowsDirectory -ine $expected.WindowsDirectory -or
        $runtime.SystemDirectory -ine $expected.SystemDirectory -or
        $cim.SystemDirectory -ine $expected.SystemDirectory) {
        throw 'The native Windows or System32 directory identity does not match'
    }
    if ($cim.ServicingKbs -isnot [array] -or $cim.ServicingKbs.Count -ne 1 -or
        $cim.ServicingKbs[0] -isnot [string] -or $cim.ServicingKbs[0] -cne $expected.ServicingKb) {
        throw 'Expected servicing KB was not independently observed exactly once'
    }

    return [ordered]@{
        Result = 'identity-matched'
        ProviderImageVersion = $ProviderReadback.Image.ImageVersion
        ProviderReleasePrerelease = $ProviderReadback.Image.ReleasePrerelease
        NtVersion = $cim.NtVersion
        Ubr = $registry.Ubr
        ServicingKb = $cim.ServicingKbs[0]
    }
}
