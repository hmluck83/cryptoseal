# CryptoSeal (Go PoC)

디스크 이미지를 64KB 청크 단위로 인증 암호화(AES-256-GCM)해 봉인하고, **2-of-3 Feldman VSS(P-256)** 지분 2개가 모여야만 읽기 전용 가상 파일(`evidence.raw`)로 개봉할 수 있게 하는 Go 기반 개념 증명(PoC)입니다.

> **주의:** 본 저장소는 프로토콜 동작 검증용 PoC이며, `init-keys`로 생성하는 Ed25519 키쌍은 로컬 테스트 전용입니다.  
> **상세 이론·절차:** 수학적 원리(AES-256-GCM, 머클 트리, P-256 Feldman VSS, 해시 체인)와 형사소송법적 절차 매핑은 [PROTOCOL.md](./PROTOCOL.md)를 참고하세요.

---

## 주요 기능

- **청크 인증 암호화 및 머클 루트 (`internal/container`)**
  - 256B Big-Endian 헤더(`.sealed`), 64KB 고정 청크 AES-256-GCM 암호화
  - 도메인 분리 SHA-256 머클 루트(`H_plain`, `H_cipher`) 계산 및 개봉 전 무결성 검증(`VerifyCipherRoot`, `VerifyPlainRoot`)
- **2-of-3 Feldman VSS (`internal/vss`)**
  - NIST P-256 기반 대칭키 분산(`I`: 수사기관, `S`: 피압수자, `T`: 제3 기관), SEC1 압축 커밋먼트 검증, 라그랑주 보간 복원
- **개봉 정책 및 투명성 로그 (`internal/audit`)**
  - 지분 ID 집합과 `--waiver` 플래그 조합에 따라 개봉 유형(`NORMAL` / `WAIVER` / `EXCEPTION`) 자동 결정 (허용된 3조합 외 차단)
  - Ed25519 서명(`EXCEPTION`은 `I`+`T` 공동 서명), 개별 영수증 JSON, 해시 체인 `transparency.jsonl` 기록·검증
- **경량 읽기 전용 View 브릿지 (`internal/viewfs`)**
  - WinFsp/FUSE(`github.com/winfsp/cgofuse`)로 `evidence.raw` 단일 파일만 읽기 전용 노출
  - 종료(`Ctrl+C`) 시 언마운트 및 메모리 대칭키 소거(재봉인)

---

## 요구 환경

- **Go:** 1.27+ (`windows/amd64`, `CGO_ENABLED=0` — C 컴파일러 불필요)
- **마운트 런타임:** [WinFsp](https://winfsp.dev/) (`mount` 실행 시에만 필요, 단위 테스트는 WinFsp 없이 통과)

---

## 빌드 · 테스트 · 데모

```powershell
# 빌드
$env:CGO_ENABLED="0"
go build -o cryptoseal.exe ./cmd/cryptoseal

# 전체 단위·통합 테스트
go test -v ./...

# 전체 시나리오 데모 (임시 폴더 사용, 종료 시 자동 정리)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\demo.ps1
```

---

## CLI 사용법

```powershell
# 1. 서명용 테스트 Ed25519 키쌍 생성 (./keys)
.\cryptoseal.exe init-keys --out ./keys

# 2. 이미지 봉인 (.sealed 컨테이너 + 지분 3개 생성)
.\cryptoseal.exe seal --input disk.raw --output case01.sealed --shares-out ./shares

# 3. 지분 유효성 검증
.\cryptoseal.exe verify-share --sealed case01.sealed --share ./shares/share_S.json

# 4. 개봉 및 읽기 전용 마운트 (Ctrl+C로 언마운트 및 재봉인)
# 정상 개봉 (NORMAL: {I, S})
.\cryptoseal.exe mount --sealed case01.sealed --share-a ./shares/share_I.json --share-b ./shares/share_S.json --mountpoint Z:

# 참여 포기 개봉 (WAIVER: {I, S} + --waiver)
.\cryptoseal.exe mount --sealed case01.sealed --share-a ./shares/share_I.json --share-b ./shares/share_S.json --waiver --mountpoint Z:

# 예외 개봉 (EXCEPTION: {I, T}, I+T 공동 서명)
.\cryptoseal.exe mount --sealed case01.sealed --share-a ./shares/share_I.json --share-b ./shares/share_T.json --mountpoint Z:

# 5. 투명성 로그 검증 (해시 체인·정규 JSON·Ed25519 서명)
.\cryptoseal.exe audit --log ./audit/transparency.jsonl --keys-dir ./keys
```

---

## 디렉터리 구조

```text
cryptoseal/
├── cmd/cryptoseal/   # CLI 진입점 (init-keys, seal, verify-share, mount, audit)
├── internal/
│   ├── container/    # .sealed 포맷, 청크 AES-256-GCM, 머클 루트
│   ├── vss/          # 2-of-3 Feldman VSS (P-256), 지분 JSON 입출력
│   ├── audit/        # Ed25519 키 관리, 개봉 정책, 영수증, 해시 체인 로그
│   └── viewfs/       # WinFsp/FUSE 읽기 전용 가상 파일 브릿지
└── scripts/
    └── demo.ps1      # 전체 시나리오 데모 스크립트
```
