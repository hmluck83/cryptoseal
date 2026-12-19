package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hmluck83/cryptoseal/internal/audit"
	"github.com/hmluck83/cryptoseal/internal/container"
	"github.com/hmluck83/cryptoseal/internal/viewfs"
	"github.com/hmluck83/cryptoseal/internal/vss"
)

func runCaptured(t *testing.T, args []string) (int, string, string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	origOut, origErr := stdout, stderr
	stdout, stderr = &outBuf, &errBuf
	defer func() {
		stdout, stderr = origOut, origErr
	}()

	code := run(args)
	return code, outBuf.String(), errBuf.String()
}

func setupSealedFixture(t *testing.T) (tmpDir, sealedPath, sharesDir, keysDir string) {
	t.Helper()
	tmpDir = t.TempDir()
	inputPath := filepath.Join(tmpDir, "disk.raw")
	sealedPath = filepath.Join(tmpDir, "case01.sealed")
	sharesDir = filepath.Join(tmpDir, "shares")
	keysDir = filepath.Join(tmpDir, "keys")

	// 256KB 더미 이미지 (청크 4개)
	raw := make([]byte, 256*1024)
	for i := range raw {
		raw[i] = byte((i*31 + 7) % 251)
	}
	if err := os.WriteFile(inputPath, raw, 0644); err != nil {
		t.Fatalf("write disk.raw: %v", err)
	}

	code, _, errOut := runCaptured(t, []string{"init-keys", "--out", keysDir})
	if code != exitOK {
		t.Fatalf("init-keys failed: code=%d stderr=%s", code, errOut)
	}

	code, _, errOut = runCaptured(t, []string{
		"seal",
		"--input", inputPath,
		"--output", sealedPath,
		"--shares-out", sharesDir,
	})
	if code != exitOK {
		t.Fatalf("seal failed: code=%d stderr=%s", code, errOut)
	}

	return tmpDir, sealedPath, sharesDir, keysDir
}

func TestCLIUsageAndExitCode2(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"no args", nil},
		{"unknown command", []string{"unknown-cmd"}},
		{"init-keys unknown flag", []string{"init-keys", "--bogus"}},
		{"init-keys extra arg", []string{"init-keys", "extra"}},
		{"seal missing flags", []string{"seal", "--input", "a"}},
		{"seal unknown flag", []string{"seal", "--unknown", "x"}},
		{"verify-share missing flags", []string{"verify-share", "--sealed", "a"}},
		{"verify-share extra arg", []string{"verify-share", "--sealed", "a", "--share", "b", "extra"}},
		{"mount missing required", []string{"mount", "--sealed", "a", "--share-a", "b"}},
		{"mount unknown flag", []string{"mount", "--nope"}},
		{"audit unknown flag", []string{"audit", "--bad-flag"}},
		{"audit extra arg", []string{"audit", "unexpected"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := runCaptured(t, tc.args)
			if code != exitUsage {
				t.Fatalf("run(%v) = %d, want %d", tc.args, code, exitUsage)
			}
		})
	}
}

func TestInitKeysCommand(t *testing.T) {
	keysDir := filepath.Join(t.TempDir(), "keys")

	code, out, errOut := runCaptured(t, []string{"init-keys", "--out", keysDir})
	if code != exitOK {
		t.Fatalf("init-keys first run = %d, stderr=%s", code, errOut)
	}
	for _, name := range []string{
		audit.InvestigatorKeyFile,
		audit.InvestigatorPubFile,
		audit.ThirdPartyKeyFile,
		audit.ThirdPartyPubFile,
	} {
		if !strings.Contains(out, name) {
			t.Errorf("stdout missing %s:\n%s", name, out)
		}
		if _, err := os.Stat(filepath.Join(keysDir, name)); err != nil {
			t.Errorf("expected key file %s: %v", name, err)
		}
	}

	// --force 없이 재실행하면 실패(1)
	code, _, _ = runCaptured(t, []string{"init-keys", "--out", keysDir})
	if code != exitFailure {
		t.Fatalf("init-keys without --force = %d, want %d", code, exitFailure)
	}

	// --force로 재실행하면 성공(0)
	code, _, errOut = runCaptured(t, []string{"init-keys", "--out", keysDir, "--force"})
	if code != exitOK {
		t.Fatalf("init-keys with --force = %d, stderr=%s", code, errOut)
	}
}

func TestSealAndVerifyShare(t *testing.T) {
	tmpDir, sealedPath, sharesDir, _ := setupSealedFixture(t)

	// 정상 지분 3개 모두 통과
	for _, role := range []string{"I", "S", "T"} {
		sharePath := filepath.Join(sharesDir, "share_"+role+".json")
		code, out, errOut := runCaptured(t, []string{"verify-share", "--sealed", sealedPath, "--share", sharePath})
		if code != exitOK {
			t.Fatalf("verify-share %s = %d, stderr=%s", role, code, errOut)
		}
		if !strings.Contains(out, "지분 검증 통과") {
			t.Errorf("unexpected stdout for %s: %s", role, out)
		}
	}

	// 지분 값 1바이트 변조 → 실패(1)
	origBytes, err := os.ReadFile(filepath.Join(sharesDir, "share_S.json"))
	if err != nil {
		t.Fatalf("read share_S.json: %v", err)
	}
	var s vss.Share
	if err := json.Unmarshal(origBytes, &s); err != nil {
		t.Fatalf("unmarshal share_S.json: %v", err)
	}
	rawVal, err := hex.DecodeString(s.Value)
	if err != nil {
		t.Fatalf("decode share value: %v", err)
	}
	rawVal[0] ^= 0x01
	s.Value = hex.EncodeToString(rawVal)
	tamperedSharePath := filepath.Join(tmpDir, "share_S_tampered.json")
	tamperedJSON, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatalf("marshal tampered share: %v", err)
	}
	if err := os.WriteFile(tamperedSharePath, tamperedJSON, 0600); err != nil {
		t.Fatalf("write tampered share: %v", err)
	}

	code, _, _ := runCaptured(t, []string{"verify-share", "--sealed", sealedPath, "--share", tamperedSharePath})
	if code != exitFailure {
		t.Fatalf("verify-share tampered = %d, want %d", code, exitFailure)
	}

	// 절단(또는 암호문 변조) 컨테이너 → 실패(1)
	sealedBytes, err := os.ReadFile(sealedPath)
	if err != nil {
		t.Fatalf("read sealed: %v", err)
	}
	truncatedPath := filepath.Join(tmpDir, "truncated.sealed")
	if err := os.WriteFile(truncatedPath, sealedBytes[:len(sealedBytes)-10], 0644); err != nil {
		t.Fatalf("write truncated: %v", err)
	}
	code, _, _ = runCaptured(t, []string{
		"verify-share",
		"--sealed", truncatedPath,
		"--share", filepath.Join(sharesDir, "share_I.json"),
	})
	if code != exitFailure {
		t.Fatalf("verify-share truncated container = %d, want %d", code, exitFailure)
	}

	// 동일 크기의 암호문 1바이트 변조 컨테이너 → VerifyCipherRoot 탐지로 실패(1)
	corruptedBytes := append([]byte(nil), sealedBytes...)
	corruptedBytes[len(corruptedBytes)-1] ^= 0x80
	corruptedPath := filepath.Join(tmpDir, "corrupted.sealed")
	if err := os.WriteFile(corruptedPath, corruptedBytes, 0644); err != nil {
		t.Fatalf("write corrupted: %v", err)
	}
	code, _, _ = runCaptured(t, []string{
		"verify-share",
		"--sealed", corruptedPath,
		"--share", filepath.Join(sharesDir, "share_I.json"),
	})
	if code != exitFailure {
		t.Fatalf("verify-share corrupted cipher root = %d, want %d", code, exitFailure)
	}

	// SaveShares 실패 시 생성된 컨테이너 롤백 검증
	rollbackSealed := filepath.Join(tmpDir, "rollback.sealed")
	inputPath := filepath.Join(tmpDir, "disk.raw")
	code, _, _ = runCaptured(t, []string{
		"seal",
		"--input", inputPath,
		"--output", rollbackSealed,
		"--shares-out", sharesDir, // 이미 지분 파일 존재 → SaveShares 실패
	})
	if code != exitFailure {
		t.Fatalf("seal into existing sharesDir = %d, want %d", code, exitFailure)
	}
	if _, err := os.Stat(rollbackSealed); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected rollbackSealed to be removed on SaveShares failure, stat err=%v", err)
	}
}

func TestMountPolicyViolations(t *testing.T) {
	tmpDir, sealedPath, sharesDir, keysDir := setupSealedFixture(t)
	auditDir := filepath.Join(tmpDir, "audit")

	shareI := filepath.Join(sharesDir, "share_I.json")
	shareS := filepath.Join(sharesDir, "share_S.json")
	shareT := filepath.Join(sharesDir, "share_T.json")

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "disallowed share pair {2,3}",
			args: []string{
				"mount", "--sealed", sealedPath,
				"--share-a", shareS, "--share-b", shareT,
				"--mountpoint", "Z:", "--keys-dir", keysDir, "--audit-dir", auditDir,
			},
		},
		{
			name: "disallowed share pair {2,3} with --waiver",
			args: []string{
				"mount", "--sealed", sealedPath,
				"--share-a", shareS, "--share-b", shareT, "--waiver",
				"--mountpoint", "Z:", "--keys-dir", keysDir, "--audit-dir", auditDir,
			},
		},
		{
			name: "duplicate shares {1,1}",
			args: []string{
				"mount", "--sealed", sealedPath,
				"--share-a", shareI, "--share-b", shareI,
				"--mountpoint", "Z:", "--keys-dir", keysDir, "--audit-dir", auditDir,
			},
		},
		{
			name: "prohibited --waiver with {1,3}",
			args: []string{
				"mount", "--sealed", sealedPath,
				"--share-a", shareI, "--share-b", shareT, "--waiver",
				"--mountpoint", "Z:", "--keys-dir", keysDir, "--audit-dir", auditDir,
			},
		},
	}

	// 정책 위반 시 prereq/마운트에 도달하지 않고 반드시 정책 위반 오류로 종료되어야 한다.
	origCheck := checkMountPrereq
	checkMountPrereq = func() error {
		t.Error("checkMountPrereq should not be called on policy violation")
		return errors.New("unexpected prereq call")
	}
	defer func() { checkMountPrereq = origCheck }()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := runCaptured(t, tc.args)
			if code != exitFailure {
				t.Fatalf("mount (%s) = %d, want %d", tc.name, code, exitFailure)
			}
			if !strings.Contains(errOut, "정책 위반") {
				t.Fatalf("mount (%s) stderr missing '정책 위반': %s", tc.name, errOut)
			}
		})
	}

	// 정책 위반 시 투명성 로그가 생성되지 않았는지 확인
	if _, err := os.Stat(filepath.Join(auditDir, audit.LogFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("transparency.jsonl should not exist after policy violations, err=%v", err)
	}
}

func TestMountAdditionalPathsAndContainerHashMismatch(t *testing.T) {
	tmpDir, sealedPath, sharesDir, keysDir := setupSealedFixture(t)
	_, otherSealed, otherSharesDir, _ := setupSealedFixture(t)
	_ = otherSealed

	shareI := filepath.Join(sharesDir, "share_I.json")
	shareS := filepath.Join(sharesDir, "share_S.json")
	shareT := filepath.Join(sharesDir, "share_T.json")
	otherShareI := filepath.Join(otherSharesDir, "share_I.json")

	// 1. verify-share에서 다른 컨테이너 지분 거부
	code, _, errOut := runCaptured(t, []string{"verify-share", "--sealed", sealedPath, "--share", otherShareI})
	if code != exitFailure || !strings.Contains(errOut, "다른 컨테이너의 지분") {
		t.Fatalf("verify-share wrong container = (%d, %s)", code, errOut)
	}

	// 2. mount에서 다른 컨테이너 지분 거부
	code, _, errOut = runCaptured(t, []string{
		"mount", "--sealed", sealedPath,
		"--share-a", otherShareI, "--share-b", shareS,
		"--mountpoint", "Z:",
		"--keys-dir", keysDir, "--audit-dir", filepath.Join(tmpDir, "audit-other"),
	})
	if code != exitFailure || !strings.Contains(errOut, "다른 컨테이너의 지분") {
		t.Fatalf("mount wrong container = (%d, %s)", code, errOut)
	}

	// 3. prereq 통과 후 RecordOpen 실패(빈 keys 디렉터리) 시 마운트 미진행 및 exit 1
	origCheck := checkMountPrereq
	origMount := mountEvidenceFS
	defer func() {
		checkMountPrereq = origCheck
		mountEvidenceFS = origMount
	}()
	checkMountPrereq = func() error { return nil }
	mountCalled := false
	mountEvidenceFS = func(ctx context.Context, vfs *viewfs.EvidenceFS, mountpoint string) error {
		mountCalled = true
		return nil
	}

	emptyKeys := filepath.Join(tmpDir, "empty-keys")
	code, _, errOut = runCaptured(t, []string{
		"mount", "--sealed", sealedPath,
		"--share-a", shareI, "--share-b", shareS,
		"--mountpoint", "Z:",
		"--keys-dir", emptyKeys, "--audit-dir", filepath.Join(tmpDir, "audit-nokey"),
	})
	if code != exitFailure || mountCalled || !strings.Contains(errOut, "개봉 기록") {
		t.Fatalf("mount RecordOpen failure = (code=%d, mountCalled=%v, stderr=%s)", code, mountCalled, errOut)
	}

	// 4. mount 정상 경로 (NORMAL, WAIVER, EXCEPTION 3유형) -> exit 0, 로그 생성, 재봉인 완료 출력
	auditOKDir := filepath.Join(tmpDir, "audit-ok")
	happyRuns := [][]string{
		{"mount", "--sealed", sealedPath, "--share-a", shareI, "--share-b", shareS, "--mountpoint", "Z:", "--keys-dir", keysDir, "--audit-dir", auditOKDir},
		{"mount", "--sealed", sealedPath, "--share-a", shareI, "--share-b", shareS, "--waiver", "--mountpoint", "Z:", "--keys-dir", keysDir, "--audit-dir", auditOKDir},
		{"mount", "--sealed", sealedPath, "--share-a", shareI, "--share-b", shareT, "--mountpoint", "Z:", "--keys-dir", keysDir, "--audit-dir", auditOKDir},
	}
	for _, args := range happyRuns {
		mountCalled = false
		code, out, errOut := runCaptured(t, args)
		if code != exitOK || !mountCalled {
			t.Fatalf("mount happy path (%v) = (code=%d, mountCalled=%v, stderr=%s)", args, code, mountCalled, errOut)
		}
		if !strings.Contains(out, "재봉인 완료") {
			t.Fatalf("expected reseal message in stdout, got: %s", out)
		}
	}
	if count, err := audit.VerifyLog(filepath.Join(auditOKDir, audit.LogFileName), keysDir); err != nil || count != 3 {
		t.Fatalf("VerifyLog after 3 mount happy paths = (%d, %v)", count, err)
	}

	// 5. HPlain 1비트 변조 컨테이너는 mount에서 로그 기록·마운트 전에 차단되어야 함
	rawSealed, err := os.ReadFile(sealedPath)
	if err != nil {
		t.Fatal(err)
	}
	rawSealed[20] ^= 0x01
	badHPlainPath := filepath.Join(tmpDir, "bad_hplain.sealed")
	if err := os.WriteFile(badHPlainPath, rawSealed, 0644); err != nil {
		t.Fatal(err)
	}
	mountCalled = false
	auditBadDir := filepath.Join(tmpDir, "audit-bad-hplain")
	code, _, errOut = runCaptured(t, []string{
		"mount", "--sealed", badHPlainPath,
		"--share-a", shareI, "--share-b", shareS,
		"--mountpoint", "Z:",
		"--keys-dir", keysDir, "--audit-dir", auditBadDir,
	})
	if code != exitFailure || mountCalled || !strings.Contains(errOut, "HPlain") {
		t.Fatalf("mount tampered HPlain = (code=%d, mountCalled=%v, stderr=%s)", code, mountCalled, errOut)
	}
	if _, err := os.Stat(filepath.Join(auditBadDir, audit.LogFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("transparency.jsonl should not exist when HPlain verification fails")
	}
}

func TestMountWithoutWinFspDoesNotWriteAuditLog(t *testing.T) {
	tmpDir, sealedPath, sharesDir, keysDir := setupSealedFixture(t)
	auditDir := filepath.Join(tmpDir, "audit")

	origCheck := checkMountPrereq
	checkMountPrereq = func() error {
		return errors.New("WinFsp가 설치되어 있지 않습니다. https://winfsp.dev/ 에서 WinFsp를 설치한 뒤 다시 시도하세요")
	}
	defer func() { checkMountPrereq = origCheck }()

	code, _, errOut := runCaptured(t, []string{
		"mount",
		"--sealed", sealedPath,
		"--share-a", filepath.Join(sharesDir, "share_I.json"),
		"--share-b", filepath.Join(sharesDir, "share_S.json"),
		"--mountpoint", "Z:",
		"--keys-dir", keysDir,
		"--audit-dir", auditDir,
	})
	if code != exitFailure {
		t.Fatalf("mount without WinFsp = %d, want %d", code, exitFailure)
	}
	if !strings.Contains(errOut, "WinFsp") {
		t.Errorf("expected WinFsp guidance in stderr, got: %s", errOut)
	}

	logPath := filepath.Join(auditDir, audit.LogFileName)
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("transparency.jsonl must not be created when WinFsp is missing, err=%v", err)
	}
}

func TestAuditCommandValidAndTampered(t *testing.T) {
	tmpDir, sealedPath, _, keysDir := setupSealedFixture(t)
	auditDir := filepath.Join(tmpDir, "audit")

	r, err := container.Open(sealedPath)
	if err != nil {
		t.Fatalf("open sealed: %v", err)
	}
	hdr := r.Header()
	hCipher := hex.EncodeToString(hdr.HCipher[:])
	_ = r.Close()

	// NORMAL, WAIVER, EXCEPTION 3건 기록
	inputs := []audit.OpenInput{
		{ShareIDs: [2]int{1, 2}, HCipher: hCipher},
		{ShareIDs: [2]int{1, 2}, HCipher: hCipher, Waiver: true},
		{ShareIDs: [2]int{1, 3}, HCipher: hCipher},
	}
	for _, in := range inputs {
		if _, _, err := audit.RecordOpen(in, keysDir, auditDir); err != nil {
			t.Fatalf("RecordOpen failed: %v", err)
		}
	}

	logPath := filepath.Join(auditDir, audit.LogFileName)

	// 정상 로그 검증 → 0
	code, out, errOut := runCaptured(t, []string{"audit", "--log", logPath, "--keys-dir", keysDir})
	if code != exitOK {
		t.Fatalf("audit valid log = %d, stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "3개") {
		t.Errorf("expected entry count 3 in stdout, got: %s", out)
	}

	// 변조 로그 검증 → 1 및 seq 표시 확인
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	tamperedLogPath := filepath.Join(tmpDir, "tampered.jsonl")
	tampered := strings.Replace(string(logBytes), `"open_type":"NORMAL"`, `"open_type":"WAIVER"`, 1)
	if err := os.WriteFile(tamperedLogPath, []byte(tampered), 0644); err != nil {
		t.Fatalf("write tampered log: %v", err)
	}

	code, _, errOut = runCaptured(t, []string{"audit", "--log", tamperedLogPath, "--keys-dir", keysDir})
	if code != exitFailure {
		t.Fatalf("audit tampered log = %d, want %d", code, exitFailure)
	}
	if !strings.Contains(errOut, "seq 1") {
		t.Errorf("expected failing seq 1 in stderr, got: %s", errOut)
	}
}
