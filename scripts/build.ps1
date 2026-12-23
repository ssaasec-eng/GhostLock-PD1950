param([string]$Ndk = $env:ANDROID_NDK_HOME)
$ErrorActionPreference = "Stop"
if (-not $Ndk) { throw "Set ANDROID_NDK_HOME or pass -Ndk <ndk-root>" }
$Root = Split-Path -Parent $PSScriptRoot
$Out = Join-Path $Root "build"
New-Item -ItemType Directory -Force $Out | Out-Null
$Cc = Get-ChildItem (Join-Path $Ndk "toolchains\llvm\prebuilt") -Recurse -Filter "aarch64-linux-android29-clang.cmd" |
      Select-Object -First 1 -ExpandProperty FullName
if (-not $Cc) { throw "aarch64-linux-android29-clang.cmd not found under $Ndk" }
& $Cc -O2 -g0 -Wall -Wextra -fPIE -pie -pthread (Join-Path $Root "src\gl12_pd1950.c") -o (Join-Path $Out "ghostlock-pd1950")
if ($LASTEXITCODE -ne 0) { throw "exploit build failed" }
& $Cc -O2 -g0 -Wall -Wextra -fPIE -pie -pthread (Join-Path $Root "tools\stackprobe_nex.c") -o (Join-Path $Out "stackprobe_nex")
if ($LASTEXITCODE -ne 0) { throw "stackprobe build failed" }
Write-Host "[+] built into $Out"
