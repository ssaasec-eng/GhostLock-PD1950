param(
    [string]$Adb = "",
    [string]$Serial = "",
    [switch]$SkipReboot,
    [int]$BootTimeoutSeconds = 240,
    [int]$ModuleTimeoutSeconds = 120,
    [int]$GrantUid = 10226,
    [string]$GrantKey = "com.sukisu.nova",
    [int]$DeniedUid = 10248
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

if (-not $Adb) {
    if (Test-Path "D:\adb\adb.exe") { $Adb = "D:\adb\adb.exe" } else { $Adb = "adb" }
}

$Payloads = @(
    @{ Local = (Join-Path $Root "bin\ghostlock-pd1950");                    Remote = "/data/local/tmp/gl12_nex";            Mode = "755"; Sha = "04494c582bc2413ccb417c1fa5964973bd4be629a6baa90a4ba6fc691c7401f3" },
    @{ Local = (Join-Path $Root "bin\ksu_handoff.so");                      Remote = "/data/local/tmp/ksu_handoff.so";      Mode = "755"; Sha = "bcc93b035160e9da6126bf3be5596c2c8aec40f850b2f0e1ce685045abeb18e4" },
    @{ Local = (Join-Path $Root "bin\ksud");                                Remote = "/data/local/tmp/ksud";                Mode = "755"; Sha = "726f2b42d4c092c3e0222ca9c484e91c0ba71f03690f2ffe5a2041d8f230e187" },
    @{ Local = (Join-Path $Root "lkm\sukisu\kernelsu-pd1950-v3.0.0-ksu.ko"); Remote = "/data/local/tmp/kernelsu.ko";         Mode = "644"; Sha = "6f233837031abb6f6a10dcca801fda6ac74e9a6884612117bd78e12ac165b988" },
    @{ Local = (Join-Path $Root "bin\ksu-su");                              Remote = "/data/local/tmp/ksu-su";              Mode = "755"; Sha = "b34449b4e96e6257657e4fe4c7ed2500be1c2c4cdeae10983cd0cb5f2f958cf2" },
    @{ Local = (Join-Path $Root "bin\execsu");                              Remote = "/data/local/tmp/execsu";              Mode = "755"; Sha = "12679c02ec9233c6603e1e1c641073f58028cb246d502bde5c70f984b544477a" },
    @{ Local = (Join-Path $Root "bin\ksu_appctl");                          Remote = "/data/local/tmp/ksu_appctl";          Mode = "755"; Sha = "14be4b3a5deac7b7ed8f52d565be237d81558cf97b7cff9a16b1264d85595ef0" },
    @{ Local = (Join-Path $Root "scripts\apply_ksu_policy.sh");             Remote = "/data/local/tmp/apply_ksu_policy.sh"; Mode = "755"; Sha = "46230cbf7565ffca22168616151f1ef6b22a54ba8238f6b1c500063515625a95" },
    @{ Local = (Join-Path $Root "scripts\ksu_verify.sh");                   Remote = "/data/local/tmp/ksu_verify.sh";       Mode = "755"; Sha = "6fe28e69e0e339fb27b12a8e1e25bfc1dcae565d4f33fd6ca9fe80384f5dd1f0" }
)

$AdbBase = @()
if ($Serial) { $AdbBase = @("-s", $Serial) }

function Invoke-Adb {
    param([string[]]$ArgList)
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $lines = & $Adb @($AdbBase + $ArgList) 2>&1
    $rc = $LASTEXITCODE
    $ErrorActionPreference = $old
    return @{ Code = $rc; Out = (($lines | Out-String).Trim()) }
}

function Write-Step([string]$Message) {
    Write-Host ("[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $Message)
}

function Wait-Online {
    $deadline = (Get-Date).AddSeconds($BootTimeoutSeconds)
    $polls = 0
    while ((Get-Date) -lt $deadline) {
        $state = Invoke-Adb @("get-state")
        if ($state.Code -eq 0 -and $state.Out.Trim() -eq "device") {
            $boot = Invoke-Adb @("shell", "getprop sys.boot_completed")
            if ($boot.Code -eq 0 -and $boot.Out.Trim() -eq "1") { return $true }
        }
        $polls++
        if ($polls -in @(8, 22, 45, 80)) {
            Invoke-Adb @("kill-server") | Out-Null
            Start-Sleep -Seconds 1
            Invoke-Adb @("start-server") | Out-Null
        }
        Start-Sleep -Milliseconds 1500
    }
    return $false
}

function Deploy-Payloads {
    foreach ($p in $Payloads) {
        if (-not (Test-Path $p.Local)) { throw "missing local payload: $($p.Local)" }
        $localHash = (Get-FileHash $p.Local -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($localHash -ne $p.Sha) {
            throw ("refusing to deploy: hash mismatch for {0}`n  got  {1}`n  want {2}" -f $p.Local, $localHash, $p.Sha)
        }
        $r = Invoke-Adb @("push", $p.Local, $p.Remote)
        if ($r.Code -ne 0 -or $r.Out -notmatch "1 file pushed") { throw "adb push failed for $($p.Remote): $($r.Out)" }
        $r = Invoke-Adb @("shell", "chmod $($p.Mode) $($p.Remote)")
        if ($r.Code -ne 0) { throw "chmod failed for $($p.Remote): $($r.Out)" }
        $r = Invoke-Adb @("shell", "sha256sum $($p.Remote)")
        $remoteHash = ($r.Out -split "\s+")[0].ToLowerInvariant()
        if ($r.Code -ne 0 -or $remoteHash -ne $localHash) {
            throw "remote hash mismatch for $($p.Remote): $remoteHash vs $localHash"
        }
    }
    $r = Invoke-Adb @("shell", "echo 44 > /data/local/tmp/stop_at; ln -sf ksu_handoff.so /data/local/tmp/h.so; setprop security.perf_harden 0; rm -f /data/local/tmp/ksu_handoff.log /data/local/tmp/ksud_test.log")
    if ($r.Code -ne 0) { throw "device preparation failed: $($r.Out)" }
}

function Start-KernelModule {
    $r = Invoke-Adb @("shell", "cd /data/local/tmp; LD_PRELOAD=/data/local/tmp/h.so nohup ./gl12_nex fullroot >/data/local/tmp/ksu_exp_run.out 2>&1 & echo started")
    if ($r.Code -ne 0) { throw "GhostLock launch failed: $($r.Out)" }
    $deadline = (Get-Date).AddSeconds($ModuleTimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 800
        $mods = (Invoke-Adb @("shell", "grep '^kernelsu ' /proc/modules")).Out.Trim()
        if ($mods -match " Live ") { return $mods }
    }
    throw "kernel module did not reach Live within $ModuleTimeoutSeconds s"
}

function Invoke-Root([string]$Command) {
    return Invoke-Adb @("shell", ("echo {0} | timeout 20 /data/local/tmp/ksud debug su" -f $Command))
}

function Set-SelinuxPolicy {
    $r = Invoke-Root "/data/local/tmp/apply_ksu_policy.sh"
    if ($r.Out -notmatch "TYPE_RC=0") { throw "type ksu domain rejected: $($r.Out)" }
    if ($r.Out -notmatch "PERM_RC=0") { throw "permissive ksu rejected: $($r.Out)" }
}

function Grant-AppProfile {
    $cmd = "/data/local/tmp/ksu_appctl grant $GrantUid $GrantKey /data/adb/ksu/.allowlist"
    $r = Invoke-Root $cmd
    if ($r.Out -notmatch "ret=0") { throw "set app profile failed: $($r.Out)" }
    if ($r.Out -notmatch "granted=1") { throw "kernel did not report granted=1 for uid $GrantUid" }
}

function Invoke-Verify {
    return Invoke-Adb @("shell", ("/data/local/tmp/ksu_verify.sh {0} {1} {2}" -f $GrantUid, $DeniedUid, $GrantKey))
}

Write-Step "PD1950 SukiSU one-click: LKM + SELinux ksu domain + allowlist"
Write-Step "adb=$Adb grant_uid=$GrantUid denied_uid=$DeniedUid"

if (-not $SkipReboot) {
    Write-Step "rebooting to a clean boot before module load"
    Invoke-Adb @("reboot") | Out-Null
    Start-Sleep -Seconds 4
}

if (-not (Wait-Online)) { throw "device did not finish booting within $BootTimeoutSeconds s" }
Write-Step "device online and boot_completed=1"

Deploy-Payloads
Write-Step "payloads deployed and hash-verified on device"

$mods = Start-KernelModule
Write-Step "module live: $mods"

Set-SelinuxPolicy
Write-Step "SELinux policy applied: type ksu domain + permissive ksu"

Grant-AppProfile
Write-Step "app profile granted for uid $GrantUid ($GrantKey), allowlist written"

$verify = Invoke-Verify
Write-Host $verify.Out
if ($verify.Out -notmatch "SUMMARY failures=0") {
    throw "acceptance checks failed; see output above"
}

Write-Step "SUCCESS: uid $GrantUid reaches u:r:ksu:s0, uid $DeniedUid refused, allowlist persisted"
