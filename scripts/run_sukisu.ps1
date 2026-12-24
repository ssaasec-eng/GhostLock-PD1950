param(
    [string]$Adb = "",
    [string]$Serial = "",
    [int]$Attempts = 8,
    [int]$MonitorSeconds = 240,
    [int]$BootTimeoutSeconds = 240
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

if (-not $Adb) {
    if (Test-Path "D:\adb\adb.exe") { $Adb = "D:\adb\adb.exe" } else { $Adb = "adb" }
}

$Payloads = @(
    @{ Local = (Join-Path $Root "bin\ghostlock-pd1950"); Remote = "/data/local/tmp/gl12_nex"; Mode = "755"; Sha = "04494c582bc2413ccb417c1fa5964973bd4be629a6baa90a4ba6fc691c7401f3" },
    @{ Local = (Join-Path $Root "bin\ksu_handoff.so"); Remote = "/data/local/tmp/ksu_handoff.so"; Mode = "755"; Sha = "bcc93b035160e9da6126bf3be5596c2c8aec40f850b2f0e1ce685045abeb18e4" },
    @{ Local = (Join-Path $Root "bin\ksud"); Remote = "/data/local/tmp/ksud"; Mode = "755"; Sha = "726f2b42d4c092c3e0222ca9c484e91c0ba71f03690f2ffe5a2041d8f230e187" },
    @{ Local = (Join-Path $Root "lkm\sukisu\kernelsu-pd1950-v3.0.0.ko"); Remote = "/data/local/tmp/kernelsu.ko"; Mode = "644"; Sha = "19a646fd2f0cca38170cbfb1f7bbf80de024d3f15dffbc9566d93a22380cfb8c" }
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
        if ($localHash -ne $p.Sha) { throw "refusing to deploy: hash mismatch for $($p.Local)`n  got  $localHash`n  want $($p.Sha)" }
        $r = Invoke-Adb @("push", $p.Local, $p.Remote)
        if ($r.Code -ne 0) { throw "adb push failed for $($p.Remote): $($r.Out)" }
        $r = Invoke-Adb @("shell", "chmod $($p.Mode) $($p.Remote)")
        if ($r.Code -ne 0) { throw "chmod failed for $($p.Remote): $($r.Out)" }
        $r = Invoke-Adb @("shell", "sha256sum $($p.Remote)")
        $remoteHash = ($r.Out -split "\s+")[0].ToLowerInvariant()
        if ($r.Code -ne 0 -or $remoteHash -ne $p.Sha) { throw "remote hash mismatch for $($p.Remote): $remoteHash" }
    }
    $r = Invoke-Adb @("shell", "echo 44 > /data/local/tmp/stop_at; ln -sf ksu_handoff.so /data/local/tmp/h.so; setprop security.perf_harden 0; rm -f /data/local/tmp/gl12.log /data/local/tmp/gl12.out /data/local/tmp/ksu_handoff.log /data/local/tmp/ksud_test.log; mkdir -p /data/local/tmp/ksumnt")
    if ($r.Code -ne 0) { throw "device preparation failed: $($r.Out)" }
}

function Get-HandoffLog {
    $r = Invoke-Adb @("shell", "strings /data/local/tmp/ksu_handoff.log 2>/dev/null")
    return $r.Out
}

function Test-RootShell {
    for ($i = 0; $i -lt 12; $i++) {
        $r = Invoke-Adb @("shell", "echo id | timeout 8 /data/local/tmp/ksud debug su")
        if ($r.Out -match "uid=0\(root\)" -and $r.Out -match "context=u:r:shell:s0") {
            return @{ Ok = $true; Out = $r.Out }
        }
        Start-Sleep -Milliseconds 500
    }
    return @{ Ok = $false; Out = $r.Out }
}

$gl12 = $Payloads[0].Local
if (-not (Test-Path $gl12)) { throw "missing $gl12" }
Write-Step "GhostLock + SukiSU PD1950 one-click PoC"
Write-Step "adb=$Adb attempts=$Attempts monitor=${MonitorSeconds}s"

for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
    Write-Step ("===== attempt {0}/{1}: waiting for boot =====" -f $attempt, $Attempts)
    if (-not (Wait-Online)) { throw "device did not finish booting within $BootTimeoutSeconds s" }
    Deploy-Payloads
    Write-Step "payloads deployed and hash-verified; launching GhostLock"

    $r = Invoke-Adb @("shell", "cd /data/local/tmp; LD_PRELOAD=/data/local/tmp/h.so nohup ./gl12_nex fullroot >/dev/null 2>&1 & echo started")
    if ($r.Code -ne 0) { Write-Step "launch command returned error: $($r.Out)" }

    $deadline = (Get-Date).AddSeconds($MonitorSeconds)
    $lastProgress = ""
    $lastLog = ""
    $outcome = "timeout"
    $liveLine = ""
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 600
        $state = Invoke-Adb @("get-state")
        if ($state.Out.Trim() -ne "device") { $outcome = "device_lost"; break }

        $prog = (Invoke-Adb @("shell", "cat /proc/sys/kernel/perf_event_paranoid")).Out.Trim()
        if ($prog -and $prog -ne $lastProgress) { $lastProgress = $prog }

        $mods = (Invoke-Adb @("shell", "grep '^kernelsu ' /proc/modules")).Out.Trim()
        if ($mods) {
            Write-Step "MODULE $mods"
            $liveDeadline = (Get-Date).AddSeconds(150)
            while ((Get-Date) -lt $liveDeadline) {
                Start-Sleep -Milliseconds 500
                $mods = (Invoke-Adb @("shell", "grep '^kernelsu ' /proc/modules")).Out.Trim()
                if ($mods -match " Live ") { $outcome = "live"; $liveLine = $mods; break }
            }
            if ($outcome -ne "live") { $outcome = "stuck_loading" }
            break
        }

        $ho = Get-HandoffLog
        if ($ho -ne $lastLog) {
            $old = @($lastLog -split "`r?`n" | Where-Object { $_.Trim() })
            $new = @($ho -split "`r?`n" | Where-Object { $_.Trim() })
            for ($i = $old.Count; $i -lt $new.Count; $i++) { Write-Step ("LOG " + $new[$i]) }
            $lastLog = $ho
        }
        if ($ho -match "INJECT cred miss abort|INJECT actual miss abort|SIGZERO cap reached|root retry failed|cannot rewrite comm|signature gate still active|INJECT done outer globals restored|takeover finished") {
            $outcome = "ended_failure"
            break
        }
    }

    Write-Step "OUTCOME=$outcome"
    if ($outcome -eq "live") {
        Write-Step "LIVE $liveLine"
        Start-Sleep -Seconds 1
        $ver = Test-RootShell
        Write-Step ("verification output: " + ($ver.Out -replace "`r?`n", " | "))
        if ($ver.Ok) {
            Write-Step "SUCCESS: ksud debug su reached uid=0 shell-domain root (u:r:shell:s0)"
            exit 0
        }
        Write-Step "module is Live but ksud debug su did not verify; treating attempt as failed"
        $outcome = "verify_failed"
    }

    $tail = Get-HandoffLog
    if ($tail) {
        Write-Step "handoff log tail:"
        @($tail -split "`r?`n") | Select-Object -Last 20 | ForEach-Object { Write-Host ("  " + $_) }
    }
    if ($attempt -lt $Attempts) {
        Write-Step "rebooting for a clean attempt"
        Invoke-Adb @("reboot") | Out-Null
        Start-Sleep -Seconds 5
    }
}

Write-Step "FAILED after $Attempts attempt(s)"
exit 2
