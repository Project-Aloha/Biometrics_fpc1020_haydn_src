param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = "Release",
    [Parameter(Mandatory = $true)]
    [string]$DriverOutputDir,
    [Parameter(Mandatory = $true)]
    [string]$EngineOutputDir,
    [Parameter(Mandatory = $true)]
    [string]$KitBinDir
)

# WinFPC build-time packager: renders the INF and stages driver,
# engine adapter, their PDBs, the package catalog and its test
# signature into out\WinFpcDriver after both projects have built.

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
    if (-not (Test-Path $dll)) { throw "Required image missing: $dll" }
    Copy-Item $dll $dst -Force
    Write-Host "mkpkg: staged $name.dll"
    $pdb = Join-Path $srcDir "$name.pdb"
    if (-not (Test-Path $pdb)) { throw "Required symbols missing: $pdb" }
    Copy-Item $pdb (Join-Path $outDir "$name.pdb") -Force
    Write-Host "mkpkg: staged $name.pdb"
}

Copy-Artifact $DriverOutputDir 'WinFpcDriver'
Copy-Artifact $EngineOutputDir 'EngineAdapter'

$engine = Join-Path $outDir 'EngineAdapter.dll'
$reader = [IO.BinaryReader]::new([IO.File]::OpenRead($engine))
try {
    if ($reader.ReadUInt16() -ne 0x5A4D) { throw 'EngineAdapter is not a PE image' }
    $reader.BaseStream.Position = 0x3C
    $peOffset = $reader.ReadInt32()
    if ($peOffset -lt 0x40 -or $peOffset -gt $reader.BaseStream.Length - 96) {
        throw 'EngineAdapter PE header is outside the image'
    }
    $reader.BaseStream.Position = $peOffset
    if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0xAA64) {
        throw 'EngineAdapter must be an ARM64 PE image'
    }
    $reader.BaseStream.Position = $peOffset + 24
    if ($reader.ReadUInt16() -ne 0x20B) { throw 'EngineAdapter must use PE32+' }
    $reader.BaseStream.Position = $peOffset + 24 + 70
    if (($reader.ReadUInt16() -band 0x80) -eq 0) {
        throw 'EngineAdapter is missing FORCE_INTEGRITY. Link with /INTEGRITYCHECK.'
    }
} finally {
    $reader.Dispose()
}

$pfx = Join-Path $here 'certs\winfpc-test.pfx'
$signtool = Join-Path $KitBinDir 'x64\signtool.exe'
if (Test-Path $pfx) {
    if (-not (Test-Path $signtool)) { throw 'SignTool.exe not found' }
    & $signtool sign /fd SHA256 /ph /f $pfx /p winfpc $engine
    if ($LASTEXITCODE -ne 0) { throw "EngineAdapter signing failed: $LASTEXITCODE" }
    Write-Host 'mkpkg: engine embedded signature generated with page hashes'
} else {
    throw 'WinBio engine signing certificate missing: certs\winfpc-test.pfx'
}

# Catalog: hash the staged package. The WDK inf2cat handles every
# architecture; the ARM64 OS marker carries an RS-level suffix (bare
# "10_ARM64" is not accepted by the tool).
$inf2cat = Join-Path $KitBinDir 'x86\Inf2Cat.exe'
if (Test-Path $inf2cat) {
    $oldCat = Join-Path $outDir 'winfpcdriver.cat'
    if (Test-Path $oldCat) { Remove-Item $oldCat -Force }
    & $inf2cat /driver:$outDir /os:10_RS4_ARM64
    if ($LASTEXITCODE -ne 0) { throw "Inf2Cat failed: $LASTEXITCODE" }
    if (-not (Test-Path $oldCat)) { throw 'Inf2Cat did not produce the catalog' }
    Write-Host "mkpkg: catalog generated"
} else {
    throw 'Inf2Cat.exe not found'
}

# Target certificate trust and signing policy must also be configured.
$cat = Join-Path $outDir 'winfpcdriver.cat'
& $signtool sign /fd SHA256 /f $pfx /p winfpc $cat
if ($LASTEXITCODE -ne 0) { throw "SignTool failed: $LASTEXITCODE" }
Write-Host "mkpkg: catalog signed"

Write-Host "mkpkg: package at $outDir"
