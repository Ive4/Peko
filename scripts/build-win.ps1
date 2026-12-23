[CmdletBinding()]
param(
    [ValidateSet('x64', 'arm64')]
    [string]$Arch,
    [string]$Proxy = '',
    [string]$MeowSourceDir = '',
    [string]$TargetDir = '',
    [switch]$CleanTarget,
    [switch]$OnlyMeow,
    [switch]$SkipResources,
    [switch]$SkipInstaller,
    [switch]$DryRun,
    [switch]$NoInstallToolchain
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $Arch) {
    $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    $Arch = if ($osArch -eq [System.Runtime.InteropServices.Architecture]::Arm64) { 'arm64' } else { 'x64' }
}

$pythonExe = $null
$pythonPrefix = @()
if (Get-Command python -ErrorAction SilentlyContinue) {
    $pythonExe = 'python'
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    $pythonExe = 'py'
    $pythonPrefix = @('-3')
} else {
    throw 'Python 3 is required to run scripts/windows_gnu.py.'
}

$scriptsDir = Join-Path $repoRoot 'scripts'
if (-not (Get-Command ninja -ErrorAction SilentlyContinue)) {
    $ninjaCandidates = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (Test-Path $vswhere -PathType Leaf) {
            foreach ($installPath in @(& $vswhere -all -products * -property installationPath)) {
                if (-not [string]::IsNullOrWhiteSpace($installPath)) {
                    $ninjaCandidates.Add((Join-Path $installPath 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe'))
                }
            }
        }
    }
    foreach ($programRoot in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if (-not [string]::IsNullOrWhiteSpace($programRoot)) {
            $pattern = Join-Path $programRoot 'Microsoft Visual Studio\*\*\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe'
            foreach ($match in @(Get-Item -Path $pattern -ErrorAction SilentlyContinue)) {
                $ninjaCandidates.Add($match.FullName)
            }
        }
    }
    $ninjaExe = $ninjaCandidates | Where-Object { Test-Path $_ -PathType Leaf } | Select-Object -First 1
    if ($ninjaExe) {
        $env:PATH = (Split-Path -Parent $ninjaExe) + [System.IO.Path]::PathSeparator + $env:PATH
    }
}

$defaultLibclang = if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
    Join-Path $env:ProgramFiles 'LLVM\bin\libclang.dll'
} else {
    ''
}
if ([string]::IsNullOrWhiteSpace($env:LIBCLANG_PATH) -and (-not $defaultLibclang -or -not (Test-Path $defaultLibclang -PathType Leaf))) {
    $localAppRoots = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $localAppRoots.Add($env:LOCALAPPDATA)
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
        foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
            if ($drive.DriveType -eq [System.IO.DriveType]::Fixed -and $drive.IsReady) {
                $candidate = Join-Path $drive.RootDirectory.FullName "Users\$($env:USERNAME)\AppData\Local"
                if (-not ($localAppRoots -contains $candidate)) {
                    $localAppRoots.Add($candidate)
                }
            }
        }
    }
    $libclangExe = $null
    foreach ($appRoot in $localAppRoots) {
        $toolsDir = Join-Path $appRoot 'rust-build-tools'
        if (Test-Path $toolsDir -PathType Container) {
            foreach ($pattern in @('libclang*\libclang.dll', 'libclang*\bin\libclang.dll')) {
                $found = @(Get-Item -Path (Join-Path $toolsDir $pattern) -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)
                if ($found.Length -gt 0) {
                    $libclangExe = $found[0].FullName
                    break
                }
            }
            if ($libclangExe) {
                break
            }
        }
    }
    if ($libclangExe) {
        $env:LIBCLANG_PATH = Split-Path -Parent $libclangExe
    }
}

if (-not $DryRun -and -not $NoInstallToolchain) {
    $null = Get-Command rustup -ErrorAction Stop
    $rustVersion = (& $pythonExe @pythonPrefix -X utf8 -c "import sys; sys.path.insert(0, sys.argv[1]); import build_inputs; print(build_inputs.tool_versions()['rust'])" $scriptsDir).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($rustVersion)) {
        throw 'Failed to read pinned Rust version from scripts/build_inputs.py.'
    }
    $rustTarget = if ($Arch -eq 'arm64') { 'aarch64-pc-windows-gnullvm' } else { 'x86_64-pc-windows-gnullvm' }
    $toolchain = "$rustVersion-$rustTarget"

    $previousErrorAction = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & rustup which --toolchain $toolchain rustc *> $null
    $toolchainExit = $LASTEXITCODE
    $ErrorActionPreference = $previousErrorAction

    if ($toolchainExit -ne 0) {
        Write-Host "Installing pinned Rust toolchain $toolchain..."
        & rustup toolchain install $toolchain --profile minimal --component clippy --component rustfmt
        if ($LASTEXITCODE -ne 0) {
            exit $LASTEXITCODE
        }
    }
}

$packageArgs = @('package', '--arch', $Arch)
if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
    $packageArgs += @('--proxy', $Proxy)
}
if (-not [string]::IsNullOrWhiteSpace($MeowSourceDir)) {
    $packageArgs += @('--meow-source-dir', $MeowSourceDir)
}
if (-not [string]::IsNullOrWhiteSpace($TargetDir)) {
    $packageArgs += @('--target-dir', $TargetDir)
}
if ($CleanTarget) {
    $packageArgs += '--clean-target'
}
if ($OnlyMeow) {
    $packageArgs += '--only-meow'
}
if ($SkipResources) {
    $packageArgs += '--skip-resources'
}
if ($SkipInstaller) {
    $packageArgs += '--skip-installer'
}
if ($DryRun) {
    $packageArgs += '--dry-run'
}

& $pythonExe @pythonPrefix -X utf8 (Join-Path $scriptsDir 'windows_gnu.py') @packageArgs
exit $LASTEXITCODE
