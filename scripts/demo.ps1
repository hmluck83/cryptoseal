param(
    [switch]$KeepTemp
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# 한국어 Windows 콘솔(CP949)에서도 Go CLI의 UTF-8 출력이 깨지지 않도록 설정
$prevOutputEncoding = [Console]::OutputEncoding
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$runId = [System.Guid]::NewGuid().ToString("N").Substring(0, 8)
$workDir = Join-Path $env:TEMP ("cryptoseal-demo-" + $runId)

$exePath = Join-Path $workDir "cryptoseal.exe"
$diskRaw = Join-Path $workDir "disk.raw"
$keysDir = Join-Path $workDir "keys"
$sharesDir = Join-Path $workDir "shares"
$sealedPath = Join-Path $workDir "case01.sealed"
$auditDir = Join-Path $workDir "audit"

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $FilePath @Arguments | Out-Host
        return $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEAP
    }
}

function Test-WinFspInstalled {
    $dllNames = @("winfsp-x64.dll", "winfsp-x86.dll", "winfsp-a64.dll")
    $roots = @()
    foreach ($regPath in @("HKLM:\SOFTWARE\WOW6432Node\WinFsp", "HKLM:\SOFTWARE\WinFsp")) {
        if (Test-Path $regPath) {
            try {
                $installDir = (Get-ItemProperty -Path $regPath -Name InstallDir -ErrorAction Stop).InstallDir
                if ($installDir) { $roots += $installDir }
            } catch {}
        }
    }
    $roots += @("C:\Program Files (x86)\WinFsp", "C:\Program Files\WinFsp")
    foreach ($r in $roots) {
        foreach ($dll in $dllNames) {
            if (Test-Path (Join-Path (Join-Path $r "bin") $dll)) {
                return $true
            }
        }
    }
    return $false
}

try {
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null
    Write-Host "=== CryptoSeal PoC 전체 시나리오 데모 ==="
    Write-Host "임시 작업 디렉터리: $workDir"
    Write-Host ""

    # 1. 빌드 및 더미 입력 파일 생성
    Write-Host "[1/6] Go 바이너리 빌드 및 더미 이미지 생성"
    Push-Location $repoRoot
    try {
        $prevCgo = $env:CGO_ENABLED
        $env:CGO_ENABLED = "0"
        try {
            $code = Invoke-Native -FilePath "go" -Arguments @("build", "-o", $exePath, "./cmd/cryptoseal")
            if ($code -ne 0) {
                throw "go build 실패 (exit code: $code)"
            }
        }
        finally {
            if ($null -eq $prevCgo) {
                Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
            } else {
                $env:CGO_ENABLED = $prevCgo
            }
        }
    }
    finally {
        Pop-Location
    }

    $rawBytes = New-Object byte[] (256 * 1024)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($rawBytes)
    }
    finally {
        $rng.Dispose()
    }
    [System.IO.File]::WriteAllBytes($diskRaw, $rawBytes)
    Write-Host "  생성 완료: disk.raw (256KB)"
    Write-Host ""

    # 2. 서명용 테스트 키 생성
    Write-Host "[2/6] 서명용 Ed25519 키쌍 생성 (init-keys)"
    $code = Invoke-Native -FilePath $exePath -Arguments @("init-keys", "--out", $keysDir)
    if ($code -ne 0) {
        throw "init-keys 실패 (exit code: $code)"
    }
    Write-Host ""

    # 3. 이미지 봉인 및 지분 3개 생성
    Write-Host "[3/6] 이미지 봉인 및 2-of-3 VSS 지분 생성 (seal)"
    $code = Invoke-Native -FilePath $exePath -Arguments @(
        "seal",
        "--input", $diskRaw,
        "--output", $sealedPath,
        "--shares-out", $sharesDir
    )
    if ($code -ne 0) {
        throw "seal 실패 (exit code: $code)"
    }
    Write-Host ""

    # 4. 정상 지분 3개 검증 + 변조 지분 탐지 시연
    Write-Host "[4/6] 지분 검증 (verify-share): 정상 지분 3개 + 1바이트 변조 탐지"
    foreach ($role in @("I", "S", "T")) {
        $shareFile = Join-Path $sharesDir ("share_" + $role + ".json")
        $code = Invoke-Native -FilePath $exePath -Arguments @(
            "verify-share",
            "--sealed", $sealedPath,
            "--share", $shareFile
        )
        if ($code -ne 0) {
            throw "정상 지분($role) 검증 실패 (exit code: $code)"
        }
    }

    $tamperedShare = Join-Path $workDir "share_S_tampered.json"
    $shareObj = Get-Content -Path (Join-Path $sharesDir "share_S.json") -Raw | ConvertFrom-Json
    $firstChar = $shareObj.value.Substring(0, 1)
    if ($firstChar -eq "0") {
        $shareObj.value = "1" + $shareObj.value.Substring(1)
    } else {
        $shareObj.value = "0" + $shareObj.value.Substring(1)
    }
    $tamperedJson = $shareObj | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($tamperedShare, $tamperedJson, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "  변조 지분 검증 시도 (실패 탐지 기대):"
    $code = Invoke-Native -FilePath $exePath -Arguments @(
        "verify-share",
        "--sealed", $sealedPath,
        "--share", $tamperedShare
    )
    if ($code -eq 0) {
        throw "변조 지분이 탐지되지 않았습니다!"
    }
    Write-Host "  -> 변조 지분 정상 탐지됨 (exit code: $code)"
    Write-Host ""

    # 5. WinFsp 설치 여부 확인 및 mount 안내
    Write-Host "[5/6] WinFsp 설치 여부 확인 및 mount 실행 안내"
    $winfspInstalled = Test-WinFspInstalled
    if ($winfspInstalled) {
        Write-Host "  WinFsp 설치 감지됨. -KeepTemp 옵션으로 실행하면 임시 폴더가 유지되어 아래 명령으로 바로 마운트할 수 있습니다:"
        Write-Host "  [정상 개봉 - NORMAL]"
        Write-Host "    & `"$exePath`" mount --sealed `"$sealedPath`" --share-a `"$sharesDir\share_I.json`" --share-b `"$sharesDir\share_S.json`" --mountpoint Z: --keys-dir `"$keysDir`" --audit-dir `"$auditDir`""
        Write-Host "  [참여 포기 개봉 - WAIVER]"
        Write-Host "    & `"$exePath`" mount --sealed `"$sealedPath`" --share-a `"$sharesDir\share_I.json`" --share-b `"$sharesDir\share_S.json`" --waiver --mountpoint Z: --keys-dir `"$keysDir`" --audit-dir `"$auditDir`""
        Write-Host "  [예외 개봉 - EXCEPTION]"
        Write-Host "    & `"$exePath`" mount --sealed `"$sealedPath`" --share-a `"$sharesDir\share_I.json`" --share-b `"$sharesDir\share_T.json`" --mountpoint Z: --keys-dir `"$keysDir`" --audit-dir `"$auditDir`""
    } else {
        Write-Host "  WinFsp가 설치되어 있지 않습니다."
        Write-Host "  실제 읽기 전용 마운트(cryptoseal mount)를 시연하려면 https://winfsp.dev/ 에서 WinFsp를 설치하세요."
    }
    Write-Host ""

    # 6. 투명성 로그 검증 및 변조 탐지 시연 (audit)
    Write-Host "[6/6] 투명성 로그 검증 (audit): 정상 검증 + 변조 탐지 시연"
    Push-Location $repoRoot
    try {
        $prevCgo = $env:CGO_ENABLED
        $env:CGO_ENABLED = "0"
        try {
            $code = Invoke-Native -FilePath "go" -Arguments @("test", "-count=1", "-v", "-run", "TestAuditCommandValidAndTampered", "./cmd/cryptoseal")
            if ($code -ne 0) {
                throw "CLI audit 정상/변조 검증 실패 (exit code: $code)"
            }
        }
        finally {
            if ($null -eq $prevCgo) {
                Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
            } else {
                $env:CGO_ENABLED = $prevCgo
            }
        }
    }
    finally {
        Pop-Location
    }

    Write-Host ""
    Write-Host "=== 데모 시나리오 완료 ==="
}
finally {
    [Console]::OutputEncoding = $prevOutputEncoding
    if ($KeepTemp) {
        Write-Host "임시 작업 디렉터리 유지됨 (-KeepTemp): $workDir"
    } elseif (Test-Path $workDir) {
        Remove-Item -Path $workDir -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path $workDir) {
            Write-Host "경고: 임시 작업 디렉터리를 완전히 삭제하지 못했습니다: $workDir"
        } else {
            Write-Host "임시 작업 디렉터리 정리 완료: $workDir"
        }
    }
}
