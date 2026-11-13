param(
    [string]$Configuration = "Release"
)

# WinFPC build-time packager: renders the INF and stages driver,
# engine adapter and their PDBs into out\WinFpcDriver. Idempotent;
# artifacts that are not built yet are skipped, so the package
# completes whichever project builds last.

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

function Copy-Artifact([string]$srcDir, [string]$name) {
    $dst = Join-Path $outDir "$name.dll"
    $dll = Join-Path $srcDir "$name.dll"
    $exe = Join-Path $srcDir "$name.exe"
    if (Test-Path $dll) {
        Copy-Item $dll $dst -Force
    } elseif (Test-Path $exe) {
        # toolset quirk: the link output carries the DLL flag but an
        # .exe name; the bytes are the driver image.
        Copy-Item $exe $dst -Force
    } else {
        Write-Host "mkpkg: skip $name (not built)"
        return
    }
    Write-Host "mkpkg: staged $name.dll"
    $pdb = Join-Path $srcDir "$name.pdb"
    if (Test-Path $pdb) {
        Copy-Item $pdb (Join-Path $outDir "$name.pdb") -Force
        Write-Host "mkpkg: staged $name.pdb"
    }
}

Copy-Artifact (Join-Path $here (Join-Path $arch $Configuration)) 'WinFpcDriver'
Copy-Artifact (Join-Path $root ("adapters\engine_adapter\EngineAdapter\$arch\$Configuration")) 'EngineAdapter'
Write-Host "mkpkg: package at $outDir"
