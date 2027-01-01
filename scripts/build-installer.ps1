[CmdletBinding()]
param(
    [string]$Configuration = "Release",
    [string]$Version = "",
    [ValidateSet("All", "Standalone", "FrameworkDependent")]
    [string]$Edition = "All",
    [bool]$CreateZip = $true,
    [bool]$CreateInstaller = $true,
    [string]$IsccPath = "C:\Users\Mahmoodi\AppData\Local\Programs\Inno Setup 6\ISCC.exe",
    [string]$DotnetRoot = "C:\Users\Mahmoodi\AppData\Local\Microsoft\dotnet",
    [string]$OutputDir = "",
    [string]$WinDivertDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$issPath = Join-Path $repoRoot "installer\Ratewall.iss"
$csprojPath = Join-Path $repoRoot "src\Ratewall.App\Ratewall.App.csproj"
$propsPath = Join-Path $repoRoot "Directory.Build.props"

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "artifacts"
}
if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path

if ([string]::IsNullOrWhiteSpace($WinDivertDir)) {
    $WinDivertDir = Join-Path $repoRoot "artifacts\Ratewall"
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    [xml]$propsXml = Get-Content -LiteralPath $propsPath
    $Version = ($propsXml.Project.PropertyGroup.Version | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1).Trim()
    if ([string]::IsNullOrWhiteSpace($Version)) {
        throw "Could not determine <Version> from $propsPath."
    }
}

if ($CreateInstaller -and -not (Test-Path -LiteralPath $IsccPath)) {
    throw "Inno Setup compiler not found at: $IsccPath"
}
if ($CreateInstaller -and -not (Test-Path -LiteralPath $issPath)) {
    throw "Inno Setup script not found at: $issPath"
}

$dotnetExe = Join-Path $DotnetRoot "dotnet.exe"
if (-not (Test-Path -LiteralPath $dotnetExe)) {
    throw ".NET SDK not found at: $dotnetExe"
}

$env:DOTNET_ROOT = $DotnetRoot
$env:PATH = "$DotnetRoot;$env:PATH"

$stageRoot = Join-Path $env:TEMP ("RatewallReleaseStage_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $stageRoot -Force | Out-Null

function Assert-NoWinDivert {
    param([string]$Directory)
    $found = @(Get-ChildItem -LiteralPath $Directory -Recurse -File -Filter "WinDivert*" -ErrorAction SilentlyContinue)
    if ($found.Count -gt 0) {
        $names = ($found | ForEach-Object { $_.FullName }) -join ", "
        throw "Forbidden WinDivert binaries found in dotnet publish staging folder: $names"
    }
}

function Assert-ValidWinDivertBinaries {
    param([string]$Directory)
    $expectedDll = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"
    $expectedSys = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"
    $dllPath = Join-Path $Directory "WinDivert.dll"
    $sysPath = Join-Path $Directory "WinDivert64.sys"
    $licPath = Join-Path $repoRoot "LICENSE-WinDivert.txt"

    foreach ($req in @($dllPath, $sysPath, $licPath)) {
        if (-not (Test-Path -LiteralPath $req)) {
            throw "Required WinDivert file not found: $req"
        }
    }

    $dllHash = (Get-FileHash -LiteralPath $dllPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $sysHash = (Get-FileHash -LiteralPath $sysPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne $expectedDll) {
        throw "WinDivert.dll SHA-256 mismatch. Expected $expectedDll, got $dllHash."
    }
    if ($sysHash -ne $expectedSys) {
        throw "WinDivert64.sys SHA-256 mismatch. Expected $expectedSys, got $sysHash."
    }
    Write-Host "==> Verified official WinDivert 2.2.2-A SHA-256 hashes."
}

function Copy-PackageExtras {
    param([string]$TargetDir)
    Copy-Item -LiteralPath (Join-Path $repoRoot "LICENSE") -Destination $TargetDir -Force
    Copy-Item -LiteralPath (Join-Path $repoRoot "README.md") -Destination $TargetDir -Force
    Copy-Item -LiteralPath (Join-Path $repoRoot "THIRD_PARTY_NOTICES.md") -Destination $TargetDir -Force
    Copy-Item -LiteralPath (Join-Path $repoRoot "LICENSE-WinDivert.txt") -Destination $TargetDir -Force
    Copy-Item -LiteralPath (Join-Path $WinDivertDir "WinDivert.dll") -Destination $TargetDir -Force
    Copy-Item -LiteralPath (Join-Path $WinDivertDir "WinDivert64.sys") -Destination $TargetDir -Force
}

function Invoke-EditionBuild {
    param(
        [string]$Label,
        [string]$SetupBaseName,
        [string]$ZipFileName,
        [bool]$SelfContained
    )

    $publishDir = Join-Path $stageRoot $Label
    New-Item -ItemType Directory -Path $publishDir -Force | Out-Null

    Write-Host "==> Publishing $Label edition (v$Version, $Configuration) to $publishDir ..."
    $publishArgs = @(
        "publish", $csprojPath,
        "-c", $Configuration,
        "-r", "win-x64",
        "-p:DebugType=none",
        "-p:DebugSymbols=false",
        "-o", $publishDir
    )

    if ($SelfContained) {
        # Keep PublishSingleFile=true so GitHubReleaseUpdater.DetectFlavorStatic
        # identifies Standalone installs reliably (no loose Ratewall.dll / Ratewall.deps.json).
        $publishArgs += @(
            "--self-contained", "true",
            "-p:PublishSingleFile=true",
            "-p:IncludeNativeLibrariesForSelfExtract=true"
        )
    }
    else {
        $publishArgs += @("--self-contained", "false")
    }

    & $dotnetExe @publishArgs
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet publish failed for $Label with exit code $LASTEXITCODE."
    }

    Assert-NoWinDivert -Directory $publishDir

    if ($CreateInstaller) {
        Write-Host "==> Compiling Inno Setup installer: $SetupBaseName.exe (IncludeWinDivert=1) ..."
        & $IsccPath `
            "/DAppVersion=$Version" `
            "/DSourceDir=$publishDir" `
            "/DOutputDir=$OutputDir" `
            "/DOutputBaseFilename=$SetupBaseName" `
            "/DEditionLabel=$Label" `
            "/DIncludeWinDivert=1" `
            "/DWinDivertDir=$WinDivertDir" `
            $issPath
        if ($LASTEXITCODE -ne 0) {
            throw "ISCC.exe failed for $Label with exit code $LASTEXITCODE."
        }
    }

    if ($CreateZip) {
        $zipStage = Join-Path $stageRoot ("zip_" + $Label)
        New-Item -ItemType Directory -Path $zipStage -Force | Out-Null
        Copy-Item -Path (Join-Path $publishDir "*") -Destination $zipStage -Recurse -Force
        Copy-PackageExtras -TargetDir $zipStage

        $zipPath = Join-Path $OutputDir $ZipFileName
        if (Test-Path -LiteralPath $zipPath) {
            Remove-Item -LiteralPath $zipPath -Force
        }
        Write-Host "==> Creating portable archive: $ZipFileName ..."
        Compress-Archive -Path (Join-Path $zipStage "*") -DestinationPath $zipPath -CompressionLevel Optimal
    }
}

try {
    Assert-ValidWinDivertBinaries -Directory $WinDivertDir

    if ($Edition -in @("All", "Standalone")) {
        Invoke-EditionBuild `
            -Label "Standalone" `
            -SetupBaseName "Ratewall-v$Version-win-x64-standalone-setup" `
            -ZipFileName "Ratewall-v$Version-win-x64-standalone-portable.zip" `
            -SelfContained $true
    }

    if ($Edition -in @("All", "FrameworkDependent")) {
        Invoke-EditionBuild `
            -Label "Framework-Dependent" `
            -SetupBaseName "Ratewall-v$Version-win-x64-setup" `
            -ZipFileName "Ratewall-v$Version-win-x64-portable.zip" `
            -SelfContained $false
    }

    $expectedNames = @(
        "Ratewall-v$Version-win-x64-standalone-setup.exe",
        "Ratewall-v$Version-win-x64-setup.exe",
        "Ratewall-v$Version-win-x64-standalone-portable.zip",
        "Ratewall-v$Version-win-x64-portable.zip"
    )

    $sumLines = New-Object System.Collections.Generic.List[string]
    Write-Host ""
    Write-Host "=== Built Release Packages ==="
    foreach ($name in $expectedNames) {
        $filePath = Join-Path $OutputDir $name
        if (Test-Path -LiteralPath $filePath) {
            $file = Get-Item -LiteralPath $filePath
            $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $sumLines.Add("$hash  $($file.Name)")
            $sizeMb = [Math]::Round($file.Length / 1MB, 2)
            Write-Host ("{0}  ({1:N0} bytes / {2} MB)  SHA256={3}" -f $file.Name, $file.Length, $sizeMb, $hash)
        }
    }

    if ($sumLines.Count -eq 0) {
        throw "No release artifacts found in $OutputDir."
    }

    $sumsPath = Join-Path $OutputDir "SHA256SUMS.txt"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($sumsPath, $sumLines, $utf8NoBom)
    Write-Host "Wrote checksums to: $sumsPath"
}
finally {
    if (Test-Path -LiteralPath $stageRoot) {
        Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
