package vss

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func generateTestKey(t *testing.T) []byte {
	t.Helper()
	q := elliptic.P256().Params().N
	qMinus1 := new(big.Int).Sub(q, big.NewInt(1))
	r, err := rand.Int(rand.Reader, qMinus1)
	if err != nil {
		t.Fatalf("테스트 키 생성 실패: %v", err)
	}
	r.Add(r, big.NewInt(1))
	key := make([]byte, ScalarSize)
	r.FillBytes(key)
	return key
}

func TestSplitVerifyCombineAllPairs(t *testing.T) {
	key := generateTestKey(t)

	shares, comm, err := Split(key)
	if err != nil {
		t.Fatalf("Split 실패: %v", err)
	}
	if len(shares) != 3 {
		t.Fatalf("지분 개수 오류: got %d, want 3", len(shares))
	}

	// 모든 지분 개별 검증 통과
	for _, s := range shares {
		if err := Verify(s, comm.C0, comm.C1); err != nil {
			t.Fatalf("지분 ID=%d 검증 실패: %v", s.ShareID, err)
		}
	}

	// {1,2}, {1,3}, {2,3} 및 역순 조합 모두 동일 K 복원
	pairs := [][2]int{{0, 1}, {1, 0}, {0, 2}, {2, 0}, {1, 2}, {2, 1}}
	for _, p := range pairs {
		recovered, err := Combine(shares[p[0]], shares[p[1]], comm.C0, comm.C1)
		if err != nil {
			t.Fatalf("조합 (%d, %d) 복원 실패: %v", shares[p[0]].ShareID, shares[p[1]].ShareID, err)
		}
		if !bytes.Equal(recovered, key) {
			t.Fatalf("조합 (%d, %d) 복원 키 불일치", shares[p[0]].ShareID, shares[p[1]].ShareID)
		}
	}
}

func TestTamperedShareAndSpoofingDetection(t *testing.T) {
	key := generateTestKey(t)
	shares, comm, err := Split(key)
	if err != nil {
		t.Fatalf("Split 실패: %v", err)
	}

	// 1. 지분 값 1비트 변조 탐지
	raw, err := hex.DecodeString(shares[1].Value)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01
	tampered := shares[1]
	tampered.Value = hex.EncodeToString(raw)

	if err := Verify(tampered, comm.C0, comm.C1); err == nil {
		t.Fatalf("1비트 변조된 지분이 검증을 통과함")
	}
	if _, err := Combine(shares[0], tampered, comm.C0, comm.C1); err == nil {
		t.Fatalf("변조된 지분으로 복원이 성공함")
	}

	// 2. ID 위조 탐지 (지분 2의 값을 ID 3, Role T로 위장)
	spoofedID := shares[1]
	spoofedID.ShareID = 3
	spoofedID.Role = RoleThirdParty
	if err := Verify(spoofedID, comm.C0, comm.C1); err == nil {
		t.Fatalf("ID 위조 지분이 검증을 통과함")
	}

	// 3. 타 컨테이너 커밋먼트 탐지
	otherKey := generateTestKey(t)
	_, otherComm, err := Split(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(shares[0], otherComm.C0, otherComm.C1); err == nil {
		t.Fatalf("타 컨테이너 커밋먼트로 검증이 통과함")
	}

	// 4. 동일 지분 중복 입력 거부
	if _, err := Combine(shares[0], shares[0], comm.C0, comm.C1); err == nil {
		t.Fatalf("동일 지분 중복 입력이 거부되지 않음")
	}
}

func TestSaveLoadShareAndContainerHashCheck(t *testing.T) {
	key := generateTestKey(t)
	shares, comm, err := Split(key)
	if err != nil {
		t.Fatal(err)
	}

	var hCipher [32]byte
	for i := range hCipher {
		hCipher[i] = byte(i + 1)
	}
	hHex := hex.EncodeToString(hCipher[:])
	for i := range shares {
		shares[i].HCipher = hHex
		shares[i].CreatedAt = "2026-12-16T18:30:00Z"
	}

	dir := t.TempDir()
	if err := SaveShares(dir, shares); err != nil {
		t.Fatalf("SaveShares 실패: %v", err)
	}

	loadedI, err := LoadShare(filepath.Join(dir, "share_I.json"))
	if err != nil {
		t.Fatalf("LoadShare(I) 실패: %v", err)
	}
	loadedS, err := LoadShare(filepath.Join(dir, "share_S.json"))
	if err != nil {
		t.Fatalf("LoadShare(S) 실패: %v", err)
	}
	loadedT, err := LoadShare(filepath.Join(dir, "share_T.json"))
	if err != nil {
		t.Fatalf("LoadShare(T) 실패: %v", err)
	}

	if err := CheckContainerHash(loadedI, hCipher); err != nil {
		t.Fatalf("정상 h_cipher 검증 실패: %v", err)
	}
	var wrongHash [32]byte
	wrongHash[0] = 0xff
	if err := CheckContainerHash(loadedI, wrongHash); err == nil {
		t.Fatalf("다른 컨테이너 해시가 거부되지 않음")
	}

	recovered, err := Combine(loadedS, loadedT, comm.C0, comm.C1)
	if err != nil {
		t.Fatalf("저장/로드된 지분 복원 실패: %v", err)
	}
	if !bytes.Equal(recovered, key) {
		t.Fatalf("저장/로드된 지분 복원 키 불일치")
	}

	// M2: 기존 지분 파일이 있으면 덮어쓰지 않고 오류 반환
	if err := SaveShares(dir, shares); err == nil {
		t.Fatalf("기존 지분 파일 덮어쓰기가 거부되지 않음")
	}
}

func TestSaveLoadShareValidationEdgeCases(t *testing.T) {
	dir := t.TempDir()

	// m3: nil 또는 개수 부족 거부
	if err := SaveShares(dir, nil); err == nil {
		t.Fatalf("nil 지분 목록이 허용됨")
	}

	// m4: h_cipher 형식 오류 및 created_at 형식 오류 로드 거부
	badHCipherPath := filepath.Join(dir, "bad_hcipher.json")
	badHCipherJSON := `{"version":1,"share_id":1,"role":"I","value":"` + strings.Repeat("a", 64) + `","h_cipher":"not-hex","created_at":"2026-12-16T18:30:00Z"}`
	if err := os.WriteFile(badHCipherPath, []byte(badHCipherJSON), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadShare(badHCipherPath); err == nil {
		t.Fatalf("잘못된 h_cipher 지분이 로드됨")
	}

	badTimePath := filepath.Join(dir, "bad_time.json")
	badTimeJSON := `{"version":1,"share_id":1,"role":"I","value":"` + strings.Repeat("a", 64) + `","h_cipher":"` + strings.Repeat("b", 64) + `","created_at":"not-a-time"}`
	if err := os.WriteFile(badTimePath, []byte(badTimeJSON), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadShare(badTimePath); err == nil {
		t.Fatalf("잘못된 created_at 지분이 로드됨")
	}
}

func TestKeyBoundariesInvalidCommitmentsAndErrorReporting(t *testing.T) {
	q := elliptic.P256().Params().N

	// K = 0 거부
	zeroKey := make([]byte, ScalarSize)
	if _, _, err := Split(zeroKey); err == nil {
		t.Fatalf("K=0이 거부되지 않음")
	}

	// K = q 거부
	qKey := make([]byte, ScalarSize)
	q.FillBytes(qKey)
	if _, _, err := Split(qKey); err == nil {
		t.Fatalf("K=q가 거부되지 않음")
	}

	// K = 1 허용 및 복원 일치
	oneKey := make([]byte, ScalarSize)
	oneKey[ScalarSize-1] = 1
	shares1, comm1, err := Split(oneKey)
	if err != nil {
		t.Fatalf("K=1 Split 실패: %v", err)
	}
	rec1, err := Combine(shares1[0], shares1[2], comm1.C0, comm1.C1)
	if err != nil || !bytes.Equal(rec1, oneKey) {
		t.Fatalf("K=1 복원 실패: err=%v", err)
	}

	// K = q-1 허용 및 복원 일치
	qMinus1Key := make([]byte, ScalarSize)
	new(big.Int).Sub(q, big.NewInt(1)).FillBytes(qMinus1Key)
	sharesMax, commMax, err := Split(qMinus1Key)
	if err != nil {
		t.Fatalf("K=q-1 Split 실패: %v", err)
	}
	recMax, err := Combine(sharesMax[1], sharesMax[2], commMax.C0, commMax.C1)
	if err != nil || !bytes.Equal(recMax, qMinus1Key) {
		t.Fatalf("K=q-1 복원 실패: err=%v", err)
	}

	// 무효 커밋먼트 점 거부
	var badComm [CommitmentSize]byte
	if err := Verify(shares1[0], badComm, comm1.C1); err == nil {
		t.Fatalf("무효 C0 커밋먼트가 거부되지 않음")
	}
	if err := Verify(shares1[0], comm1.C0, badComm); err == nil {
		t.Fatalf("무효 C1 커밋먼트가 거부되지 않음")
	}

	// Combine 실패 시 불량 지분 ID 명시 확인
	badShare := shares1[1]
	raw, _ := hex.DecodeString(badShare.Value)
	raw[0] ^= 0xff
	badShare.Value = hex.EncodeToString(raw)
	_, err = Combine(shares1[0], badShare, comm1.C0, comm1.C1)
	if err == nil || !strings.Contains(err.Error(), "ID=2") {
		t.Fatalf("Combine 오류에 불량 지분 ID=2가 명시되지 않음: %v", err)
	}
}
