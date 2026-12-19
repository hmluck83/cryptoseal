// Command cryptoseal은 비밀분산 기반 암호학적 봉인 PoC의 CLI다. (SPEC 4)
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/hmluck83/cryptoseal/internal/audit"
	"github.com/hmluck83/cryptoseal/internal/container"
	"github.com/hmluck83/cryptoseal/internal/viewfs"
	"github.com/hmluck83/cryptoseal/internal/vss"
)

// 종료 코드 규약 (SPEC 4)
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
)

var (
	stdout io.Writer = os.Stdout
	stderr io.Writer = os.Stderr

	// checkMountPrereq는 mount 실행 시 로그 기록 전 WinFsp 등 마운트 사전 조건을 점검한다.
	// 단위 테스트에서 교체할 수 있도록 패키지 내부 변수로 분리한다.
	checkMountPrereq = defaultCheckMountPrereq

	// mountEvidenceFS는 실제 가상 파일시스템 마운트를 수행한다.
	// 단위 테스트에서 마운트 성공/실패 경로를 검증할 수 있도록 분리한다.
	mountEvidenceFS = func(ctx context.Context, vfs *viewfs.EvidenceFS, mountpoint string) error {
		return vfs.Mount(ctx, mountpoint)
	}
)

const usage = `사용법: cryptoseal <명령> [플래그]

명령:
  init-keys     서명용 테스트 키쌍 생성
  seal          이미지 봉인 및 지분 생성
  verify-share  지분 유효성 검증
  mount         개봉 및 읽기 전용 마운트
  audit         투명성 로그 검증
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}

	switch args[0] {
	case "init-keys":
		return runInitKeys(args[1:])
	case "seal":
		return runSeal(args[1:])
	case "verify-share":
		return runVerifyShare(args[1:])
	case "mount":
		return runMount(args[1:])
	case "audit":
		return runAudit(args[1:])
	default:
		fmt.Fprintf(stderr, "알 수 없는 명령: %s\n\n%s", args[0], usage)
		return exitUsage
	}
}

func parseFlags(fs *flag.FlagSet, args []string) (int, bool) {
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK, false
		}
		return exitUsage, false
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: 예기치 않은 인자: %s\n", fs.Name(), strings.Join(fs.Args(), " "))
		fs.Usage()
		return exitUsage, false
	}
	return exitOK, true
}

func runInitKeys(args []string) int {
	fs := flag.NewFlagSet("init-keys", flag.ContinueOnError)
	outDir := fs.String("out", "./keys", "키 출력 디렉터리")
	force := fs.Bool("force", false, "기존 키 파일 덮어쓰기 허용")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	if err := audit.InitKeys(*outDir, *force); err != nil {
		fmt.Fprintf(stderr, "init-keys 실패: %v\n", err)
		return exitFailure
	}

	fmt.Fprintln(stdout, "서명용 Ed25519 키쌍 생성 완료:")
	fmt.Fprintf(stdout, "  수사기관 개인키: %s\n", filepath.Join(*outDir, audit.InvestigatorKeyFile))
	fmt.Fprintf(stdout, "  수사기관 공개키: %s\n", filepath.Join(*outDir, audit.InvestigatorPubFile))
	fmt.Fprintf(stdout, "  제3 기관 개인키: %s\n", filepath.Join(*outDir, audit.ThirdPartyKeyFile))
	fmt.Fprintf(stdout, "  제3 기관 공개키: %s\n", filepath.Join(*outDir, audit.ThirdPartyPubFile))
	return exitOK
}

func runSeal(args []string) int {
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	inputPath := fs.String("input", "", "봉인할 원본 이미지 파일 경로 (필수)")
	outputPath := fs.String("output", "", "생성할 .sealed 컨테이너 경로 (필수)")
	sharesOut := fs.String("shares-out", "", "지분 JSON 출력 디렉터리 (필수)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	if *inputPath == "" || *outputPath == "" || *sharesOut == "" {
		fmt.Fprintln(stderr, "seal: --input, --output, --shares-out 플래그는 모두 필수입니다.")
		fs.Usage()
		return exitUsage
	}

	key, err := container.GenerateKey()
	if err != nil {
		fmt.Fprintf(stderr, "seal 실패: %v\n", err)
		return exitFailure
	}
	defer container.Zeroize(key)

	shares, comm, err := vss.Split(key)
	if err != nil {
		fmt.Fprintf(stderr, "seal 실패: %v\n", err)
		return exitFailure
	}

	hdr, err := container.Seal(*inputPath, *outputPath, key, comm.C0, comm.C1)
	if err != nil {
		fmt.Fprintf(stderr, "seal 실패: %v\n", err)
		return exitFailure
	}

	hCipherHex := hex.EncodeToString(hdr.HCipher[:])
	createdAt := time.Now().UTC().Format(time.RFC3339)
	for i := range shares {
		shares[i].HCipher = hCipherHex
		shares[i].CreatedAt = createdAt
	}

	if err := vss.SaveShares(*sharesOut, shares); err != nil {
		if rmErr := os.Remove(*outputPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			fmt.Fprintf(stderr, "seal 실패 (롤백 삭제 실패 — 잔류 파일 %s: %v): %v\n", *outputPath, rmErr, err)
		} else {
			fmt.Fprintf(stderr, "seal 실패 (생성된 컨테이너 롤백됨): %v\n", err)
		}
		return exitFailure
	}

	fmt.Fprintln(stdout, "봉인 완료:")
	fmt.Fprintf(stdout, "  원본 크기 : %d bytes (%d chunks)\n", hdr.OriginalSize, hdr.ChunkCount())
	fmt.Fprintf(stdout, "  H_plain   : %s\n", hex.EncodeToString(hdr.HPlain[:]))
	fmt.Fprintf(stdout, "  H_cipher  : %s\n", hCipherHex)
	fmt.Fprintf(stdout, "  컨테이너  : %s\n", *outputPath)
	fmt.Fprintf(stdout, "  지분 (I)  : %s\n", filepath.Join(*sharesOut, "share_I.json"))
	fmt.Fprintf(stdout, "  지분 (S)  : %s\n", filepath.Join(*sharesOut, "share_S.json"))
	fmt.Fprintf(stdout, "  지분 (T)  : %s\n", filepath.Join(*sharesOut, "share_T.json"))
	return exitOK
}

func runVerifyShare(args []string) int {
	fs := flag.NewFlagSet("verify-share", flag.ContinueOnError)
	sealedPath := fs.String("sealed", "", "검증 대상 .sealed 컨테이너 경로 (필수)")
	sharePath := fs.String("share", "", "검증 대상 지분 JSON 파일 경로 (필수)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	if *sealedPath == "" || *sharePath == "" {
		fmt.Fprintln(stderr, "verify-share: --sealed 및 --share 플래그는 필수입니다.")
		fs.Usage()
		return exitUsage
	}

	r, err := container.Open(*sealedPath)
	if err != nil {
		fmt.Fprintf(stderr, "verify-share 실패: %v\n", err)
		return exitFailure
	}
	defer r.Close()

	if err := r.VerifyCipherRoot(); err != nil {
		fmt.Fprintf(stderr, "verify-share 실패: %v\n", err)
		return exitFailure
	}

	share, err := vss.LoadShare(*sharePath)
	if err != nil {
		fmt.Fprintf(stderr, "verify-share 실패: %v\n", err)
		return exitFailure
	}

	hdr := r.Header()
	if err := vss.CheckContainerHash(share, hdr.HCipher); err != nil {
		fmt.Fprintf(stderr, "verify-share 실패: %v\n", err)
		return exitFailure
	}
	if err := vss.Verify(share, hdr.C0, hdr.C1); err != nil {
		fmt.Fprintf(stderr, "verify-share 실패: %v\n", err)
		return exitFailure
	}

	fmt.Fprintln(stdout, "지분 검증 통과:")
	fmt.Fprintf(stdout, "  지분 ID  : %d (%s)\n", share.ShareID, share.Role)
	fmt.Fprintf(stdout, "  H_cipher : %s\n", hex.EncodeToString(hdr.HCipher[:]))
	return exitOK
}

func runMount(args []string) int {
	fs := flag.NewFlagSet("mount", flag.ContinueOnError)
	sealedPath := fs.String("sealed", "", ".sealed 컨테이너 경로 (필수)")
	shareAPath := fs.String("share-a", "", "첫 번째 지분 JSON 경로 (필수)")
	shareBPath := fs.String("share-b", "", "두 번째 지분 JSON 경로 (필수)")
	mountpoint := fs.String("mountpoint", "", "마운트 지점 (예: Z:) (필수)")
	waiver := fs.Bool("waiver", false, "피압수자 참여 포기 개봉 여부 (지분 {I, S}와 함께 사용, WAIVER)")
	keysDir := fs.String("keys-dir", "./keys", "Ed25519 서명 키 디렉터리")
	auditDir := fs.String("audit-dir", "./audit", "영수증 및 투명성 로그 디렉터리")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	if *sealedPath == "" || *shareAPath == "" || *shareBPath == "" || *mountpoint == "" {
		fmt.Fprintln(stderr, "mount: --sealed, --share-a, --share-b, --mountpoint 플래그는 모두 필수입니다.")
		fs.Usage()
		return exitUsage
	}

	r, err := container.Open(*sealedPath)
	if err != nil {
		fmt.Fprintf(stderr, "mount 실패: %v\n", err)
		return exitFailure
	}
	defer r.Close()

	if err := r.VerifyCipherRoot(); err != nil {
		fmt.Fprintf(stderr, "mount 실패: %v\n", err)
		return exitFailure
	}

	shareA, err := vss.LoadShare(*shareAPath)
	if err != nil {
		fmt.Fprintf(stderr, "mount 실패 (share-a): %v\n", err)
		return exitFailure
	}
	shareB, err := vss.LoadShare(*shareBPath)
	if err != nil {
		fmt.Fprintf(stderr, "mount 실패 (share-b): %v\n", err)
		return exitFailure
	}

	hdr := r.Header()
	if err := vss.CheckContainerHash(shareA, hdr.HCipher); err != nil {
		fmt.Fprintf(stderr, "mount 실패 (share-a): %v\n", err)
		return exitFailure
	}
	if err := vss.CheckContainerHash(shareB, hdr.HCipher); err != nil {
		fmt.Fprintf(stderr, "mount 실패 (share-b): %v\n", err)
		return exitFailure
	}

	openInput := audit.OpenInput{
		ShareIDs: [2]int{shareA.ShareID, shareB.ShareID},
		HCipher:  hex.EncodeToString(hdr.HCipher[:]),
		Waiver:   *waiver,
	}
	if _, err := audit.DeterminePolicy(openInput); err != nil {
		fmt.Fprintf(stderr, "mount 정책 위반: %v\n", err)
		return exitFailure
	}

	key, err := vss.Combine(shareA, shareB, hdr.C0, hdr.C1)
	if err != nil {
		fmt.Fprintf(stderr, "mount 실패 (대칭키 복원): %v\n", err)
		return exitFailure
	}
	defer container.Zeroize(key)

	if err := r.VerifyPlainRoot(key); err != nil {
		fmt.Fprintf(stderr, "mount 실패 (평문 무결성 검증): %v\n", err)
		return exitFailure
	}

	// 로그 기록 전에 WinFsp 설치 여부를 사전 확인하여 미마운트 개봉 로그 생성을 방지한다.
	if err := checkMountPrereq(); err != nil {
		fmt.Fprintf(stderr, "mount 실패: %v\n", err)
		return exitFailure
	}

	entry, receiptPath, err := audit.RecordOpen(openInput, *keysDir, *auditDir)
	if err != nil {
		fmt.Fprintf(stderr, "mount 실패 (개봉 기록): %v\n", err)
		return exitFailure
	}

	vfs := viewfs.New(r, key)
	// viewfs.New가 내부 사본을 보관하므로 원본 대칭키는 즉시 소거한다. (defer도 안전망으로 유지)
	container.Zeroize(key)
	defer vfs.Zeroize()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Fprintln(stdout, "개봉 및 읽기 전용 마운트 시작:")
	fmt.Fprintf(stdout, "  개봉 유형   : %s\n", entry.Record.OpenType)
	fmt.Fprintf(stdout, "  지분 ID     : %v\n", entry.Record.ShareIDs)
	fmt.Fprintf(stdout, "  영수증 경로 : %s\n", receiptPath)
	fmt.Fprintf(stdout, "  마운트 지점 : %s (%s)\n", *mountpoint, viewfs.EvidenceFileName)
	fmt.Fprintln(stdout, "  재봉인 안내 : 종료(Ctrl+C) 시 언마운트 및 대칭키 소거가 수행됩니다.")

	if err := mountEvidenceFS(ctx, vfs, *mountpoint); err != nil {
		vfs.Zeroize()
		fmt.Fprintf(stderr, "mount 실패: %v (참고: 개봉 기록 seq %d은 투명성 로그에 남아 있습니다)\n", err, entry.Record.Seq)
		return exitFailure
	}

	vfs.Zeroize()
	_ = r.Close()
	fmt.Fprintln(stdout, "재봉인 완료: 언마운트 및 대칭키 소거가 완료되었습니다.")
	return exitOK
}

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	logPath := fs.String("log", "./audit/transparency.jsonl", "투명성 로그 파일 경로")
	keysDir := fs.String("keys-dir", "./keys", "Ed25519 공개키 디렉터리")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	count, err := audit.VerifyLog(*logPath, *keysDir)
	if err != nil {
		fmt.Fprintf(stderr, "audit 검증 실패: %v\n", err)
		return exitFailure
	}

	fmt.Fprintf(stdout, "투명성 로그 검증 통과: 총 %d개 엔트리 이상 없음 (%s)\n", count, *logPath)
	return exitOK
}

func defaultCheckMountPrereq() error {
	if runtime.GOOS != "windows" {
		return nil
	}

	dllName := "winfsp-x64.dll"
	switch runtime.GOARCH {
	case "386":
		dllName = "winfsp-x86.dll"
	case "arm64":
		dllName = "winfsp-a64.dll"
	}

	var candidates []string
	for _, base := range []string{
		os.Getenv("ProgramFiles(x86)"),
		os.Getenv("ProgramFiles"),
		`C:\Program Files (x86)`,
		`C:\Program Files`,
	} {
		if base == "" {
			continue
		}
		candidates = append(candidates, filepath.Join(base, "WinFsp", "bin", dllName))
	}

	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return nil
		}
	}

	return errors.New("WinFsp가 설치되어 있지 않습니다. https://winfsp.dev/ 에서 WinFsp를 설치한 뒤 다시 시도하세요")
}
