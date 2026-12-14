@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
set "__BUILD_SCRIPT=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$raw = [System.IO.File]::ReadAllText($env:__BUILD_SCRIPT); $idx = $raw.IndexOf([string][char]10 + '#PS_MAIN'); $code = $raw.Substring($raw.IndexOf([char]10, $idx + 1) + 1); & ([ScriptBlock]::Create($code)) @args" %*
exit /b %ERRORLEVEL%
#PS_MAIN
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$noPause    = $args -contains '--no-pause'
$filledChar = [char]0x2588
$emptyChar  = [char]0x2591

function Draw-Bar([int]$pct) {
    if ($pct -lt 0)   { $pct = 0 }
    if ($pct -gt 100) { $pct = 100 }
    $filled = [int]([math]::Floor(50 * $pct / 100))
    $empty  = 50 - $filled
    $bar    = ([string]$filledChar * $filled) + ([string]$emptyChar * $empty)
    [Console]::Write("`r$bar $pct%   ")
}

function Print-BuildErrors([string[]]$lines, [string]$step, [int]$code) {
    [Console]::WriteLine()
    $printed = 0
    foreach ($raw in $lines) {
        if ($null -eq $raw) { continue }
        $line = $raw.Trim()
        if (-not $line) { continue }
        if ($line -match '^(Cyclone|Int|IntMod|SECP256K1)\.cpp$') { continue }
        if ($line -match '^(Generating code|Finished generating code|All \d+ functions|Previous IPDB)') { continue }
        if ($line -match '(?i)(error\s+[A-Z]+\d+|fatal error|unresolved external|cannot open)') {
            [Console]::WriteLine("Error: $line")
            $printed++
        }
    }
    if ($printed -eq 0) {
        $fallback = $lines | Where-Object { $_ -and $_.Trim() -ne '' } | Select-Object -First 5
        if ($fallback) {
            foreach ($f in $fallback) { [Console]::WriteLine("Error: $($f.Trim())") }
        } else {
            [Console]::WriteLine("Error: Build failed at $step (exit code $code)")
        }
    }
}

function Exit-Build([int]$code) {
    if (-not $noPause) {
        [Console]::Write("`nPress Enter to exit...")
        [void][Console]::In.ReadLine()
    }
    exit $code
}

$srcs    = @('Int.cpp', 'IntMod.cpp', 'SECP256K1.cpp', 'Cyclone.cpp')
$headers = @('Int.h', 'Point.h', 'SECP256K1.h', 'SecpField256.h', 'Hash160Avx2.h')
$objDir  = '.build'
$target  = 'Cyclone.exe'

Draw-Bar 0
Draw-Bar 5

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) {
    [Console]::WriteLine()
    [Console]::WriteLine("Error: vswhere.exe not found. Install Microsoft Visual Studio with C++ Desktop tools.")
    Exit-Build 1
}

$vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath) | Select-Object -First 1
if (-not $vsPath) {
    [Console]::WriteLine()
    [Console]::WriteLine("Error: Visual Studio C++ x64 build tools not found.")
    Exit-Build 1
}

$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) {
    [Console]::WriteLine()
    [Console]::WriteLine("Error: vcvars64.bat not found at '$vcvars'.")
    Exit-Build 1
}

Draw-Bar 12

$missing = @()
foreach ($f in ($headers + $srcs)) {
    if (-not (Test-Path $f)) { $missing += "$f is missing" }
}
if ($missing.Count -gt 0) {
    [Console]::WriteLine()
    foreach ($m in $missing) { [Console]::WriteLine("Error: $m") }
    Exit-Build 1
}

$envDump = cmd.exe /c "`"$vcvars`" >nul && set"
if ($LASTEXITCODE -ne 0) {
    [Console]::WriteLine()
    [Console]::WriteLine("Error: Failed to initialize Visual Studio x64 environment.")
    Exit-Build 1
}
foreach ($line in $envDump) {
    $idx = $line.IndexOf('=')
    if ($idx -gt 0) {
        [System.Environment]::SetEnvironmentVariable($line.Substring(0, $idx), $line.Substring($idx + 1), 'Process')
    }
}

Draw-Bar 20

if (-not (Test-Path $objDir)) {
    [void](New-Item -ItemType Directory -Path $objDir -Force)
}

$clFlags = @(
    '/nologo', '/c', '/W3', '/O2', '/Ob2', '/Oi', '/Ot', '/GL', '/MD', '/EHsc', '/GS-', '/Gy',
    '/arch:AVX2', '/openmp', '/std:c++17', '/permissive',
    '/DWIN64', '/DNOMINMAX', '/Dmy_rdtsc=__rdtsc', '/DNDEBUG', '/D_CONSOLE', '/D_CRT_SECURE_NO_WARNINGS',
    '/FIintrin.h', '/FIstdlib.h', '/I.'
)

$objs = @()
$idx  = 0
foreach ($src in $srcs) {
    $base = [System.IO.Path]::GetFileNameWithoutExtension($src)
    $obj  = Join-Path $objDir "$base.obj"
    $objs += $obj

    $out = & cl.exe @clFlags "/Fo$obj" $src 2>&1 | ForEach-Object { "$_" }
    $rc  = $LASTEXITCODE
    if ($rc -ne 0) {
        Print-BuildErrors $out $src $rc
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $objDir
        Exit-Build $rc
    }

    $idx++
    $pct = 20 + [int]([math]::Floor(52 * $idx / $srcs.Count))
    Draw-Bar $pct
}

$curPct = 75
Draw-Bar $curPct

$linkLog = Join-Path $objDir 'link.log'
$linkArgStr = (@(
    '/NOLOGO', '/SUBSYSTEM:CONSOLE', '/OPT:REF', '/OPT:ICF', '/LTCG',
    '/STACK:16777216,1048576', "`"/OUT:$target`""
) + ($objs | ForEach-Object { "`"$_`"" })) -join ' '

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = 'link.exe'
$psi.Arguments = $linkArgStr
$psi.WorkingDirectory = (Get-Location).Path
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true

$proc = [System.Diagnostics.Process]::Start($psi)
$stdoutTask = $proc.StandardOutput.ReadToEndAsync()
$stderrTask = $proc.StandardError.ReadToEndAsync()

while (-not $proc.WaitForExit(700)) {
    if ($curPct -lt 98) {
        $curPct += 2
        if ($curPct -gt 98) { $curPct = 98 }
        Draw-Bar $curPct
    }
}
$proc.WaitForExit()
$linkRc = [int]$proc.ExitCode
$linkLines = @()
if ($stdoutTask.Result) { $linkLines += ($stdoutTask.Result -split "\r?\n") }
if ($stderrTask.Result) { $linkLines += ($stderrTask.Result -split "\r?\n") }

Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $objDir
Remove-Item -Force -ErrorAction SilentlyContinue 'Cyclone.exp', 'Cyclone.lib', 'Cyclone.iobj', 'Cyclone.ipdb'

if ($linkRc -ne 0) {
    Print-BuildErrors $linkLines 'link' $linkRc
    Exit-Build $linkRc
}

Draw-Bar 100
[Console]::WriteLine()
[Console]::WriteLine("Done! Built $target.")
Exit-Build 0
