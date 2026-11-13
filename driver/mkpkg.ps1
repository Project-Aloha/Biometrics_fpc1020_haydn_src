param(
    [string]$Configuration = "Release"
)

# WinFPC build-time packager: renders the INF and stages driver,
# engine adapter, their PDBs, the package catalog and its test
# signature into out\WinFpcDriver. Idempotent; artifacts that are
# not built yet are skipped, so the package completes whichever
# project builds last.

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path   # driver
$root = Split-Path -Parent $here
$arch = 'ARM64'
$suffix = ''
if ($Configuration -eq 'Debug') { $suffix = '-Debug' }
$outDir = Join-Path $root ("out\WinFpcDriver" + $suffix)
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

# INF: strip the BOM, substitute the WDK arch placeholder, write back.
$inx = Join-Path $here 'WinFpcDriver.inx'
$bytes = [IO.File]::ReadAllBytes($inx)
$text = [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
$text = $text.Replace('$ARCH$', $arch)
[IO.File]::WriteAllBytes((Join-Path $outDir 'WinFpcDriver.inf'),
    [byte[]](0xFF, 0xFE) + [Text.Encoding]::Unicode.GetBytes($text))
Write-Host "mkpkg: wrote WinFpcDriver.inf ($arch)"

function Copy-Artifact([string[]]$srcDirs, [string]$name) {
    $dst = Join-Path $outDir "$name.dll"
    $srcDir = $srcDirs | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $srcDir) {
        Write-Host "mkpkg: skip $name (not built)"
        return
    }
    $dll = Join-Path $srcDir "$name.dll"
    $exe = Join-Path $srcDir "$name.exe"
    if (Test-Path $dll) {
        Copy-Item $dll $dst -Force
    } elseif (Test-Path $exe) {
        # toolset quirk: the link output carries the DLL flag but an
        # .exe name; the bytes are the driver image.
        Copy-Item $exe $dst -Force
    } else {
        Write-Host "mkpkg: skip $name (no image)"
        return
    }
    Write-Host "mkpkg: staged $name.dll"
    $pdb = Join-Path $srcDir "$name.pdb"
    if (Test-Path $pdb) {
        Copy-Item $pdb (Join-Path $outDir "$name.pdb") -Force
        Write-Host "mkpkg: staged $name.pdb"
    }
}

# IntDir follows TargetName, so the image lands directly under the
# project; the second candidate covers the legacy nested layout.
Copy-Artifact @((Join-Path $here (Join-Path $arch $Configuration))) 'WinFpcDriver'
Copy-Artifact @(
    (Join-Path $root "adapters\engine_adapter\$arch\$Configuration"),
    (Join-Path $root "adapters\engine_adapter\EngineAdapter\$arch\$Configuration")
) 'EngineAdapter'

$kits = 'D:\Windows Kits\10'

# Catalog: hash the staged package. The WDK inf2cat handles every
# architecture; the ARM64 OS marker carries an RS-level suffix (bare
# "10_ARM64" is not accepted by the tool).
$inf2cat = Get-ChildItem (Join-Path $kits 'bin') -Recurse -Filter Inf2Cat.exe |
    Sort-Object FullName -Descending | Select-Object -First 1
if ($inf2cat) {
    & $inf2cat.FullName /driver:$outDir /os:10_RS4_ARM64 | Out-Null
    Write-Host "mkpkg: catalog generated"
} else {
    Write-Host "mkpkg: Inf2Cat.exe not found - catalog skipped"
}

# Test signature: signs the catalog when driver\certs\winfpc-test.pfx
# exists. Deploy the matching certificate to the target (or run with
# test signing enabled) before installing.
$pfx = Join-Path $here 'certs\winfpc-test.pfx'
$cat = Join-Path $outDir 'winfpcdriver.cat'
if ((Test-Path $pfx) -and (Test-Path $cat)) {
    $signtool = Get-ChildItem (Join-Path $kits 'bin') -Recurse -Filter signtool.exe |
        Where-Object { $_.FullName -match '\\x64\\' } |
        Sort-Object FullName -Descending | Select-Object -First 1
    if ($signtool) {
        & $signtool.FullName sign /fd SHA256 /f $pfx /p winfpc $cat | Out-Null
        Write-Host "mkpkg: catalog signed"
    }
} else {
    Write-Host "mkpkg: catalog unsigned (no test pfx)"
}

Write-Host "mkpkg: package at $outDir"
