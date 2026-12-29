#Requires -Version 5.1
<#
  GProControl 显示器只读诊断脚本（适配 25款 / 26款 / 32U 等红米显示器排查）
  全程只读，不会修改显示器任何设置；自动查找或下载 ADB、扫描局域网并生成诊断报告到桌面。
#>

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

function Write-Step([string]$msg) {
    Write-Host ""
    Write-Host ">>> $msg" -ForegroundColor Cyan
}

function Find-Or-Download-Adb {
    $candidates = New-Object System.Collections.Generic.List[string]
    if ($PSScriptRoot) {
        $candidates.Add((Join-Path $PSScriptRoot "..\Assets\adb.exe"))
        $candidates.Add((Join-Path $PSScriptRoot "Assets\adb.exe"))
    }
    $candidates.Add((Join-Path $env:LOCALAPPDATA "Programs\GProControl\Assets\adb.exe"))
    $candidates.Add((Join-Path $env:ProgramFiles "GProControl\Assets\adb.exe"))
    $candidates.Add((Join-Path $env:LOCALAPPDATA "Android\Sdk\platform-tools\adb.exe"))
    $candidates.Add("C:\platform-tools\adb.exe")
    $candidates.Add((Join-Path $env:TEMP "gpro_diag_adb\platform-tools\adb.exe"))
    foreach ($p in $candidates) {
        if ($p -and (Test-Path -LiteralPath $p)) {
            return (Resolve-Path -LiteralPath $p).Path
        }
    }
    $cmd = Get-Command adb.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    Write-Step "本机未找到 adb.exe，正在自动下载官方 Android Platform Tools..."
    $adbVersion = "37.0.3"
    $expectedSha256 = "89d108360a3bf2924d3bea837239edaccc22fd6ff5befd3787c4348a9fe4f09d"
    $destDir = Join-Path $env:TEMP "gpro_diag_adb"
    $zipPath = Join-Path $env:TEMP "platform-tools-r$adbVersion-win.zip"
    $url = "https://dl.google.com/android/repository/platform-tools_r$adbVersion-win.zip"
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
        Invoke-WebRequest -Uri $url -OutFile $zipPath -UseBasicParsing
        $actualSha256 = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualSha256 -ne $expectedSha256) {
            throw "platform-tools SHA256 mismatch: expected $expectedSha256, got $actualSha256"
        }
        Expand-Archive -Path $zipPath -DestinationPath $destDir -Force
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        $adbExe = Join-Path $destDir "platform-tools\adb.exe"
        if (Test-Path -LiteralPath $adbExe) {
            Write-Host "ADB 下载并解压成功：$adbExe" -ForegroundColor Green
            return $adbExe
        }
    } catch {
        Write-Host "自动下载 ADB 失败：$($_.Exception.Message)" -ForegroundColor Red
        Write-Host "请手动下载 platform-tools 解压后把 adb.exe 放到本脚本同目录，或先安装 GProControl 客户端。" -ForegroundColor Yellow
    }
    return $null
}

function Get-LocalSubnets {
    $subnets = New-Object System.Collections.Generic.List[string]
    try {
        $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
            $_.IPAddress -notlike '127.*' -and
            $_.IPAddress -notlike '169.254.*' -and
            $_.IPAddress -notlike '198.18.*' -and
            $_.IPAddress -notlike '198.19.*' -and
            $_.InterfaceAlias -notmatch 'vEthernet|WSL|Docker|VMware|VirtualBox|Loopback|Tailscale|ZeroTier|Clash|Mihomo|Meta|Wintun|WireGuard|TUN|TAP'
        }
        foreach ($ip in $ips) {
            $parts = $ip.IPAddress.Split('.')
            if ($parts.Count -eq 4) {
                $prefix = "$($parts[0]).$($parts[1]).$($parts[2])"
                if (-not $subnets.Contains($prefix)) { $subnets.Add($prefix) }
            }
        }
    } catch {
        $addrs = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) |
            Where-Object { $_.AddressFamily -eq 'InterNetwork' -and $_.IPAddressToString -notlike '127.*' }
        foreach ($a in $addrs) {
            $parts = $a.IPAddressToString.Split('.')
            if ($parts.Count -eq 4) {
                $prefix = "$($parts[0]).$($parts[1]).$($parts[2])"
                if (-not $subnets.Contains($prefix)) { $subnets.Add($prefix) }
            }
        }
    }
    return $subnets
}

function Scan-AdbDevices {
    $subnets = Get-LocalSubnets
    $found = New-Object System.Collections.Generic.List[string]
    if ($subnets.Count -eq 0) { return $found }

    Write-Step "正在扫描局域网内开放 ADB(5555) 端口的设备（网段：$($subnets -join ', ')）..."
    foreach ($prefix in $subnets) {
        $tasks = @()
        for ($i = 1; $i -le 254; $i++) {
            $ip = "$prefix.$i"
            $client = New-Object System.Net.Sockets.TcpClient
            $ar = $client.BeginConnect($ip, 5555, $null, $null)
            $tasks += [pscustomobject]@{ IP = $ip; Client = $client; Async = $ar }
        }
        Start-Sleep -Milliseconds 350
        foreach ($t in $tasks) {
            try {
                if ($t.Async.IsCompleted -and $t.Client.Connected) {
                    $found.Add("$($t.IP):5555")
                }
            } catch {}
            finally {
                try { $t.Client.Close() } catch {}
            }
        }
    }
    return $found
}

function Get-WindowsMonitorEdid {
    $lines = New-Object System.Collections.Generic.List[string]
    try {
        $mons = Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction Stop
        foreach ($m in $mons) {
            $mfg = ([char[]]($m.ManufacturerName | Where-Object { $_ -ne 0 })) -join ''
            $prod = ([char[]]($m.ProductCodeID | Where-Object { $_ -ne 0 })) -join ''
            $name = ([char[]]($m.UserFriendlyName | Where-Object { $_ -ne 0 })) -join ''
            $lines.Add("Instance=$($m.InstanceName) | EDID=$mfg$prod | Name=$name")
        }
    } catch {
        $lines.Add("WmiMonitorID 查询失败: $($_.Exception.Message)")
    }
    return ($lines -join "`n")
}

Write-Host "======================================================" -ForegroundColor Green
Write-Host "  GProControl 红米显示器只读诊断工具（安全无写入）" -ForegroundColor Green
Write-Host "======================================================" -ForegroundColor Green
Write-Host "提示：请先在显示器上打开【设置 -> 关于 -> 连续点击产品型号】开启开发者模式，"
Write-Host "      然后在【账号与安全 / 开发者选项】中打开【网络 ADB 调试】。"

$adb = Find-Or-Download-Adb
if (-not $adb) {
    Read-Host "按回车退出"
    exit 1
}
Write-Host "使用 ADB：$adb" -ForegroundColor Green

# 检查已连接设备 + 扫描局域网
$candidates = New-Object System.Collections.Generic.List[string]
$existing = & $adb devices 2>$null
foreach ($line in $existing) {
    if ($line -match '^(\d+\.\d+\.\d+\.\d+:\d+)\s+(device|unauthorized)') {
        if (-not $candidates.Contains($Matches[1])) { $candidates.Add($Matches[1]) }
    }
}

$scanned = Scan-AdbDevices
foreach ($ep in $scanned) {
    if (-not $candidates.Contains($ep)) { $candidates.Add($ep) }
}

$target = ""
if ($candidates.Count -eq 1) {
    Write-Host "发现 1 台设备：$($candidates[0])" -ForegroundColor Green
    $inp = Read-Host "直接按回车使用该地址，或手动输入其他显示器 IP"
    $target = if ([string]::IsNullOrWhiteSpace($inp)) { $candidates[0] } else { $inp.Trim() }
} elseif ($candidates.Count -gt 1) {
    Write-Host "发现多台开放 ADB 端口的设备：" -ForegroundColor Yellow
    for ($i = 0; $i -lt $candidates.Count; $i++) {
        Write-Host "  [$($i + 1)] $($candidates[$i])"
    }
    $inp = Read-Host "请输入序号（1-$($candidates.Count)），或直接输入显示器 IP"
    if ($inp -match '^\d+$' -and [int]$inp -ge 1 -and [int]$inp -le $candidates.Count) {
        $target = $candidates[[int]$inp - 1]
    } else {
        $target = $inp.Trim()
    }
} else {
    Write-Host "未自动扫描到设备（可能跨网段或未开启网络 ADB 调试）。" -ForegroundColor Yellow
    $target = (Read-Host "请手动输入显示器 IP（如 192.168.1.100）").Trim()
}

if ([string]::IsNullOrWhiteSpace($target)) {
    Write-Host "未输入 IP，退出。" -ForegroundColor Red
    exit 1
}
if ($target -notmatch ':\d+$') { $target = "$target`:5555" }

Write-Step "正在连接显示器：$target ..."
& $adb connect $target | Out-Host

while ($true) {
    $state = ((& $adb -s $target get-state 2>&1) -join ' ').Trim()
    if ($state -eq 'device') {
        $probe = ((& $adb -s $target shell "echo GPRO_OK" 2>&1) -join ' ').Trim()
        if ($probe -match 'GPRO_OK') {
            break
        }
    }
    Write-Host ""
    Write-Host "【需要显示器端确认 ADB 调试授权】" -ForegroundColor Yellow
    Write-Host "  当前状态：$state" -ForegroundColor Yellow
    Write-Host "  1. 请看显示器屏幕，如弹出【允许 USB/网络调试】授权框，请用遥控器勾选【始终允许】并点击【确定】。" -ForegroundColor Yellow
    Write-Host "  2. 如未弹窗，请确认显示器已开启【网络 ADB 调试】且与电脑在同一局域网。" -ForegroundColor Yellow
    $ans = (Read-Host "确认已授权后请按回车重试（输入 q 退出）").Trim()
    if ($ans -eq 'q' -or $ans -eq 'Q') {
        exit 1
    }
    & $adb connect $target | Out-Host
}

Write-Host "已成功连接并完成 ADB 调试授权：$target" -ForegroundColor Green
Read-Host "确认已连上目标显示器后，按回车开始只读诊断采集"

$report = New-Object System.Text.StringBuilder
function Add-Section([string]$title, [string]$body) {
    [void]$report.AppendLine("==========================================")
    [void]$report.AppendLine("=== $title ===")
    [void]$report.AppendLine("==========================================")
    [void]$report.AppendLine($body)
    [void]$report.AppendLine("")
}

Write-Step "第 1/3 步：采集 Windows EDID 与显示器系统信息..."
Add-Section "0. WINDOWS EDID" (Get-WindowsMonitorEdid)

$sysInfo = (& $adb -s $target shell "echo model=`$(getprop ro.product.model); echo device=`$(getprop ro.product.device); echo marketname=`$(getprop ro.product.marketname); echo odm_marketname=`$(getprop ro.product.odm.marketname); echo incremental=`$(getprop ro.build.version.incremental); echo os_version=`$(getprop ro.mi.os.version.name); echo android=`$(getprop ro.build.version.release); echo device_name=`$(settings get global device_name)" 2>&1) -join "`n"
Add-Section "1. MONITOR SYSTEM PROPS" $sysInfo

Write-Step "第 2/3 步：采集显示器现有灯光/游戏/画质键值与系统服务..."
$keysOut = (& $adb -s $target shell "settings list global | grep -iE 'light|led|atmos|fps|free_sync|timer|stopwatch|game|sight|scope|monitor_menu|sound|output|picture_mode|gamma|black_stretch|edid|freesync' | sort" 2>&1) -join "`n"
Add-Section "2. EXISTING SETTINGS KEYS" $keysOut

$svcOut = (& $adb -s $target shell "service list | grep -iE 'led|light|lamp|atmos|mitv|tvservice|game|refresh'" 2>&1) -join "`n"
Add-Section "3. SYSTEM SERVICES" $svcOut

Write-Step "第 3/3 步：交互式抓包（定位灯效 / FPS 计数器 / 游戏定时器的真实键值与触发方式）"
$beforeGlobal = & $adb -s $target shell "settings list global | sort" 2>$null
$beforeSystem = & $adb -s $target shell "settings list system | sort" 2>$null
$beforeSecure = & $adb -s $target shell "settings list secure | sort" 2>$null
& $adb -s $target logcat -c 2>$null

Write-Host ""
Write-Host "【请按下面步骤操作显示器遥控器】" -ForegroundColor Yellow
Write-Host "  1. 打开显示器菜单，手动开关或切换一次需要排查的功能（如 FPS 帧率显示 / 灯效 / 定时器）" -ForegroundColor Yellow
Write-Host "  2. 保持该功能处于【开启】状态，然后立刻回到电脑按回车" -ForegroundColor Yellow
Write-Host ""
Read-Host "操作完成后，请按回车键继续采集"

function Diff-Settings([string]$ns, $beforeArr, $afterArr) {
    $out = New-Object System.Collections.Generic.List[string]
    if ($beforeArr -and $afterArr) {
        $diffs = Compare-Object -ReferenceObject $beforeArr -DifferenceObject $afterArr
        foreach ($d in $diffs) {
            $mark = if ($d.SideIndicator -eq '=>') { "[$ns AFTER ]" } else { "[$ns BEFORE]" }
            $out.Add("$mark $($d.InputObject)")
        }
    }
    return $out
}

$afterGlobal = & $adb -s $target shell "settings list global | sort" 2>$null
$afterSystem = & $adb -s $target shell "settings list system | sort" 2>$null
$afterSecure = & $adb -s $target shell "settings list secure | sort" 2>$null

$diffLines = New-Object System.Collections.Generic.List[string]
foreach ($l in (Diff-Settings "GLOBAL" $beforeGlobal $afterGlobal)) { $diffLines.Add($l) }
foreach ($l in (Diff-Settings "SYSTEM" $beforeSystem $afterSystem)) { $diffLines.Add($l) }
foreach ($l in (Diff-Settings "SECURE" $beforeSecure $afterSecure)) { $diffLines.Add($l) }
Add-Section "4. SETTINGS DIFF (BEFORE vs AFTER OSD TOGGLE)" ($(if ($diffLines.Count -gt 0) { $diffLines -join "`n" } else { "(无 Settings 键值变化)" }))

$rawLog = & $adb -s $target logcat -d 2>$null | Select-String -NotMatch "AmbientLight|audioserver|MTGVDECEX_Callb|FGS Logger"
$logMatches = ($rawLog | Select-String -Pattern "MonitorGame|fps|free_sync|timer|stopwatch|light|led|atmos|ColorfulLed|picmode|TvService|TvMiddleWare|SystemControl|FrontSight|mt_game|monitor_menu|mitv\.settings|mitv\.tvplayer|broadcast|ActivityManager|refresh|overlay|osd" | Select-Object -Last 160) -join "`n"
Add-Section "5. LOGCAT MATCHES" $logMatches

$recentLog = ($rawLog | Select-Object -Last 250) -join "`n"
Add-Section "6. RECENT LOGCAT (DE-NOISED)" $recentLog

$winOut = (& $adb -s $target shell "dumpsys window windows | grep -iE 'Window #|mCurrentFocus|mFocusedApp|fps|game|osd|overlay|mitv|settings|tvplayer'" 2>&1) -join "`n"
Add-Section "7. ACTIVE WINDOWS & OVERLAYS" $winOut

$desktop = [Environment]::GetFolderPath('Desktop')
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$outPath = Join-Path $desktop "GProControl-诊断报告-$stamp.txt"
[System.IO.File]::WriteAllText($outPath, $report.ToString(), (New-Object System.Text.UTF8Encoding($true)))

Write-Host ""
Write-Host "诊断完成！报告已保存到桌面：" -ForegroundColor Green
Write-Host "  $outPath" -ForegroundColor White
Write-Host "请直接把这份 txt 文件发送给开发者分析即可。" -ForegroundColor Green
Start-Process explorer.exe -ArgumentList "/select,`"$outPath`""
Read-Host "按回车退出"
