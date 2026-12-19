package container

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

func testCommitments() ([CommitmentSize]byte, [CommitmentSize]byte) {
	var c0, c1 [CommitmentSize]byte
	c0[0] = 0x02
	c0[32] = 0x01
	c1[0] = 0x03
	c1[32] = 0x02
	return c0, c1
}

func TestGenerateKeyRangeAndZeroize(t *testing.T) {
	q := elliptic.P256().Params().N
	zero := big.NewInt(0)

	for i := 0; i < 32; i++ {
		key, err := GenerateKey()
		if err != nil {
			t.Fatalf("GenerateKey 실패: %v", err)
		}
		if len(key) != KeySize {
			t.Fatalf("키 길이 오류: got %d, want %d", len(key), KeySize)
		}
		k := new(big.Int).SetBytes(key)
		if k.Cmp(zero) <= 0 || k.Cmp(q) >= 0 {
			t.Fatalf("키가 [1, q-1] 범위를 벗어남: %x", key)
		}

		Zeroize(key)
		for idx, b := range key {
			if b != 0 {
				t.Fatalf("Zeroize 후 바이트 %d가 0이 아님: %x", idx, b)
			}
		}
	}
}

func TestSealAndReadChunkSizes(t *testing.T) {
	sizes := []int{
		0,
		1,
		int(ChunkSize) - 1,
		int(ChunkSize),
		int(ChunkSize) + 1,
		int(ChunkSize)*4 + 123, // 256KB+ 멀티청크
	}

	c0, c1 := testCommitments()

	for _, size := range sizes {
		dir := t.TempDir()
		inPath := filepath.Join(dir, "input.raw")
		outPath := filepath.Join(dir, "out.sealed")

		plain := make([]byte, size)
		if size > 0 {
			if _, err := rand.Read(plain); err != nil {
				t.Fatalf("테스트 데이터 생성 실패: %v", err)
			}
		}
		if err := os.WriteFile(inPath, plain, 0644); err != nil {
			t.Fatalf("입력 파일 기록 실패: %v", err)
		}

		key, err := GenerateKey()
		if err != nil {
			t.Fatalf("GenerateKey 실패: %v", err)
		}

		hdr, err := Seal(inPath, outPath, key, c0, c1)
		if err != nil {
			t.Fatalf("size=%d Seal 실패: %v", size, err)
		}

		if string(hdr.Magic[:]) != Magic {
			t.Fatalf("Magic 불일치: %q", string(hdr.Magic[:]))
		}
		if hdr.ChunkSize != ChunkSize {
			t.Fatalf("ChunkSize 불일치: %d", hdr.ChunkSize)
		}
		if hdr.OriginalSize != uint64(size) {
			t.Fatalf("OriginalSize 불일치: got %d, want %d", hdr.OriginalSize, size)
		}
		if hdr.C0 != c0 || hdr.C1 != c1 {
			t.Fatalf("커밋먼트 불일치")
		}

		r, err := Open(outPath)
		if err != nil {
			t.Fatalf("size=%d Open 실패: %v", size, err)
		}

		if r.Header() != *hdr {
			r.Close()
			t.Fatalf("Open으로 읽은 헤더가 Seal 반환 헤더와 다름")
		}

		var recovered bytes.Buffer
		for i := uint64(0); i < r.Header().ChunkCount(); i++ {
			chunk, err := r.ReadChunk(i, key)
			if err != nil {
				r.Close()
				t.Fatalf("size=%d ReadChunk(%d) 실패: %v", size, i, err)
			}
			recovered.Write(chunk)
		}
		r.Close()

		if !bytes.Equal(recovered.Bytes(), plain) {
			t.Fatalf("size=%d 복호화 데이터 불일치", size)
		}

		if size == 0 {
			wantEmpty := sha256.Sum256([]byte{0x00})
			if hdr.HPlain != wantEmpty || hdr.HCipher != wantEmpty {
				t.Fatalf("빈 파일 머클 루트 불일치: plain=%x cipher=%x want=%x", hdr.HPlain, hdr.HCipher, wantEmpty)
			}
		}
	}
}

func TestHeaderCorruptionDetection(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.raw")
	outPath := filepath.Join(dir, "out.sealed")

	plain := bytes.Repeat([]byte("A"), int(ChunkSize)+10)
	if err := os.WriteFile(inPath, plain, 0644); err != nil {
		t.Fatal(err)
	}
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c0, c1 := testCommitments()
	if _, err := Seal(inPath, outPath, key, c0, c1); err != nil {
		t.Fatal(err)
	}

	origBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Magic 손상
	badMagicPath := filepath.Join(dir, "bad_magic.sealed")
	badMagic := append([]byte(nil), origBytes...)
	badMagic[0] = 'X'
	if err := os.WriteFile(badMagicPath, badMagic, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(badMagicPath); err == nil {
		t.Fatalf("Magic 손상 컨테이너가 열림")
	}

	// 2. ChunkSize 손상
	badChunkPath := filepath.Join(dir, "bad_chunk.sealed")
	badChunk := append([]byte(nil), origBytes...)
	badChunk[11] = 0x01
	if err := os.WriteFile(badChunkPath, badChunk, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(badChunkPath); err == nil {
		t.Fatalf("ChunkSize 손상 컨테이너가 열림")
	}

	// 3. 파일 크기 절단
	truncPath := filepath.Join(dir, "trunc.sealed")
	if err := os.WriteFile(truncPath, origBytes[:len(origBytes)-1], 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(truncPath); err == nil {
		t.Fatalf("잘린 컨테이너가 열림")
	}

	// 4. 파일 끝 1바이트 추가
	extraPath := filepath.Join(dir, "extra.sealed")
	extra := append(append([]byte(nil), origBytes...), 0x00)
	if err := os.WriteFile(extraPath, extra, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(extraPath); err == nil {
		t.Fatalf("여분 바이트가 붙은 컨테이너가 열림")
	}
}

func TestTamperAndChunkSwapDetection(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.raw")
	outPath := filepath.Join(dir, "out.sealed")

	// 정확히 2개의 풀 청크 (128KB) 생성
	plain := make([]byte, int(ChunkSize)*2)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inPath, plain, 0644); err != nil {
		t.Fatal(err)
	}
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c0, c1 := testCommitments()
	if _, err := Seal(inPath, outPath, key, c0, c1); err != nil {
		t.Fatal(err)
	}

	origBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 암호문 1바이트 변조 -> GCM 태그 검증 실패
	tamperedPath := filepath.Join(dir, "tampered.sealed")
	tampered := append([]byte(nil), origBytes...)
	tampered[HeaderSize+100] ^= 0x01
	if err := os.WriteFile(tamperedPath, tampered, 0644); err != nil {
		t.Fatal(err)
	}

	r, err := Open(tamperedPath)
	if err != nil {
		t.Fatalf("Open 실패: %v", err)
	}
	if _, err := r.ReadChunk(0, key); err == nil {
		r.Close()
		t.Fatalf("변조된 청크 0이 복호화에 성공함")
	}
	// 변조되지 않은 청크 1은 정상 복호화되어야 함
	if _, err := r.ReadChunk(1, key); err != nil {
		r.Close()
		t.Fatalf("정상 청크 1 복호화 실패: %v", err)
	}
	r.Close()

	// 2. 청크 0과 청크 1 위치 스왑 -> Nonce/AAD 검증 실패
	swappedPath := filepath.Join(dir, "swapped.sealed")
	swapped := append([]byte(nil), origBytes...)
	stride := int(ChunkSize) + TagSize
	chunk0 := origBytes[HeaderSize : HeaderSize+stride]
	chunk1 := origBytes[HeaderSize+stride : HeaderSize+2*stride]
	copy(swapped[HeaderSize:HeaderSize+stride], chunk1)
	copy(swapped[HeaderSize+stride:HeaderSize+2*stride], chunk0)
	if err := os.WriteFile(swappedPath, swapped, 0644); err != nil {
		t.Fatal(err)
	}

	r2, err := Open(swappedPath)
	if err != nil {
		t.Fatalf("Open 실패: %v", err)
	}
	defer r2.Close()

	if _, err := r2.ReadChunk(0, key); err == nil {
		t.Fatalf("스왑된 청크 0이 복호화에 성공함")
	}
	if _, err := r2.ReadChunk(1, key); err == nil {
		t.Fatalf("스왑된 청크 1이 복호화에 성공함")
	}
}

func TestMerkleRootDeterminismAndOddNodes(t *testing.T) {
	l0 := LeafHash([]byte("chunk-0"))
	l1 := LeafHash([]byte("chunk-1"))
	l2 := LeafHash([]byte("chunk-2"))

	// 결정성 확인
	root1 := ComputeMerkleRoot([][32]byte{l0, l1, l2})
	root2 := ComputeMerkleRoot([][32]byte{l0, l1, l2})
	if root1 != root2 {
		t.Fatalf("머클 루트 비결정적")
	}

	// 홀수 노드(3개) 수동 계산 대조:
	// level 1: H(0x01 || l0 || l1), H(0x01 || l2 || l2)
	// level 2: H(0x01 || n0 || n1)
	internal := func(a, b [32]byte) [32]byte {
		var buf [65]byte
		buf[0] = 0x01
		copy(buf[1:33], a[:])
		copy(buf[33:65], b[:])
		return sha256.Sum256(buf[:])
	}
	want := internal(internal(l0, l1), internal(l2, l2))
	if root1 != want {
		t.Fatalf("홀수 노드 머클 루트 불일치: got %x, want %x", root1, want)
	}

	// 단일 리프
	single := ComputeMerkleRoot([][32]byte{l0})
	if single != l0 {
		t.Fatalf("단일 리프 머클 루트 불일치: got %x, want %x", single, l0)
	}
}

func TestZeroizeIntClearsBackingWords(t *testing.T) {
	q := elliptic.P256().Params().N
	x := new(big.Int).Sub(q, big.NewInt(1))
	words := x.Bits()
	fullBacking := words[:cap(words)]
	if len(words) == 0 {
		t.Fatalf("초기 big.Int 워드가 비어 있음")
	}

	zeroizeInt(x)
	if x.Sign() != 0 {
		t.Fatalf("zeroizeInt 후 값이 0이 아님")
	}
	for i, w := range fullBacking {
		if w != 0 {
			t.Fatalf("zeroizeInt 후 내부 워드[%d]가 지워지지 않음: %x", i, w)
		}
	}
}

func TestSealRefusesSamePathAndExistingOutput(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "evidence.raw")
	origData := bytes.Repeat([]byte("EVIDENCE"), 1024)
	if err := os.WriteFile(inPath, origData, 0644); err != nil {
		t.Fatal(err)
	}
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c0, c1 := testCommitments()

	// C1: 입력과 출력 경로가 같으면 거부하고 원본이 그대로 유지되어야 함
	if _, err := Seal(inPath, inPath, key, c0, c1); err == nil {
		t.Fatalf("동일한 입출력 경로가 거부되지 않음")
	}
	afterSame, err := os.ReadFile(inPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterSame, origData) {
		t.Fatalf("동일 경로 거부 후 원본 파일이 손상됨")
	}

	// M1: 기존 출력 파일이 있으면 거부하고 기존 내용 보존
	existingOut := filepath.Join(dir, "existing.sealed")
	existingContent := []byte("do-not-overwrite")
	if err := os.WriteFile(existingOut, existingContent, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(inPath, existingOut, key, c0, c1); err == nil {
		t.Fatalf("기존 출력 파일 덮어쓰기가 거부되지 않음")
	}
	afterExist, err := os.ReadFile(existingOut)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterExist, existingContent) {
		t.Fatalf("기존 출력 파일 내용이 변경됨")
	}
}

func TestVerifyCipherRootDetectsTrailingTruncationAndReservedTamper(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.raw")
	outPath := filepath.Join(dir, "out.sealed")

	// 3청크(192KB) 생성
	plain := make([]byte, int(ChunkSize)*3)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inPath, plain, 0644); err != nil {
		t.Fatal(err)
	}
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c0, c1 := testCommitments()
	if _, err := Seal(inPath, outPath, key, c0, c1); err != nil {
		t.Fatal(err)
	}

	// 정상 컨테이너는 VerifyCipherRoot 통과
	rOK, err := Open(outPath)
	if err != nil {
		t.Fatalf("Open 실패: %v", err)
	}
	if err := rOK.VerifyCipherRoot(); err != nil {
		rOK.Close()
		t.Fatalf("정상 컨테이너 VerifyCipherRoot 실패: %v", err)
	}
	rOK.Close()

	origBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}

	// M4: 마지막 청크 절단 + 헤더 OriginalSize를 2청크로 위조 -> VerifyCipherRoot 실패
	truncPath := filepath.Join(dir, "truncated_forged.sealed")
	stride := int(ChunkSize) + TagSize
	forged := append([]byte(nil), origBytes[:len(origBytes)-stride]...)
	binary.BigEndian.PutUint64(forged[12:20], uint64(ChunkSize)*2)
	if err := os.WriteFile(truncPath, forged, 0644); err != nil {
		t.Fatal(err)
	}

	rTrunc, err := Open(truncPath)
	if err != nil {
		t.Fatalf("Open 실패: %v", err)
	}
	if err := rTrunc.VerifyCipherRoot(); err == nil {
		rTrunc.Close()
		t.Fatalf("뒤쪽 청크 절단 + OriginalSize 위조가 VerifyCipherRoot를 통과함")
	}
	rTrunc.Close()

	// m1: Reserved 영역 변조 -> Open 거부
	resPath := filepath.Join(dir, "reserved_tampered.sealed")
	resTampered := append([]byte(nil), origBytes...)
	resTampered[200] = 0x09
	if err := os.WriteFile(resPath, resTampered, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(resPath); err == nil {
		t.Fatalf("Reserved 영역이 0x00이 아닌 컨테이너가 열림")
	}

	// M1-b: VerifyPlainRoot 정상 통과 및 HPlain 1비트 변조·잘못된 키 탐지
	rPlainOK, err := Open(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := rPlainOK.VerifyPlainRoot(key); err != nil {
		rPlainOK.Close()
		t.Fatalf("정상 컨테이너 VerifyPlainRoot 실패: %v", err)
	}
	wrongKey, _ := GenerateKey()
	if err := rPlainOK.VerifyPlainRoot(wrongKey); err == nil {
		rPlainOK.Close()
		t.Fatalf("잘못된 키로 VerifyPlainRoot가 통과함")
	}
	rPlainOK.Close()

	hPlainTamperedPath := filepath.Join(dir, "hplain_tampered.sealed")
	hPlainTampered := append([]byte(nil), origBytes...)
	hPlainTampered[20] ^= 0x01
	if err := os.WriteFile(hPlainTamperedPath, hPlainTampered, 0644); err != nil {
		t.Fatal(err)
	}
	rBadPlain, err := Open(hPlainTamperedPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := rBadPlain.VerifyPlainRoot(key); err == nil {
		rBadPlain.Close()
		t.Fatalf("HPlain 1비트 변조가 VerifyPlainRoot를 통과함")
	}
	rBadPlain.Close()
}

func TestIndependentBinaryLayoutNonceAADAndEdgeCases(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.raw")
	outPath := filepath.Join(dir, "out.sealed")

	plain := make([]byte, int(ChunkSize)+5)
	for i := range plain {
		plain[i] = byte((i*31 + 7) & 0xff)
	}
	if err := os.WriteFile(inPath, plain, 0644); err != nil {
		t.Fatal(err)
	}
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c0, c1 := testCommitments()
	hdr, err := Seal(inPath, outPath, key, c0, c1)
	if err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}

	// 독립적인 헤더 레이아웃 검증 (SPEC 3.1.1)
	if string(raw[0:8]) != "CSEAL001" {
		t.Fatalf("Magic 오프셋 불일치")
	}
	if binary.BigEndian.Uint32(raw[8:12]) != 65536 {
		t.Fatalf("ChunkSize 오프셋 불일치")
	}
	if binary.BigEndian.Uint64(raw[12:20]) != uint64(len(plain)) {
		t.Fatalf("OriginalSize 오프셋 불일치")
	}
	if !bytes.Equal(raw[84:117], c0[:]) || !bytes.Equal(raw[117:150], c1[:]) {
		t.Fatalf("C0/C1 오프셋 불일치")
	}
	for i := 150; i < 256; i++ {
		if raw[i] != 0 {
			t.Fatalf("Reserved[%d] != 0", i)
		}
	}

	// 독립적인 AES-256-GCM 복호화 (Nonce/AAD 스펙 대조)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}

	stride := int(ChunkSize) + TagSize
	cChunk0 := raw[256 : 256+stride]
	cChunk1 := raw[256+stride:]

	for idx, cc := range [][]byte{cChunk0, cChunk1} {
		var nonce [12]byte
		binary.BigEndian.PutUint64(nonce[4:12], uint64(idx))
		var aad [16]byte
		copy(aad[0:8], "CSEAL001")
		binary.BigEndian.PutUint64(aad[8:16], uint64(idx))

		gotPlain, err := gcm.Open(nil, nonce[:], cc, aad[:])
		if err != nil {
			t.Fatalf("독립 GCM 복호화(chunk %d) 실패: %v", idx, err)
		}
		start := idx * int(ChunkSize)
		end := start + len(gotPlain)
		if !bytes.Equal(gotPlain, plain[start:end]) {
			t.Fatalf("독립 GCM 평문(chunk %d) 불일치", idx)
		}
	}

	// 독립 머클 루트 대조
	wantHPlain := ComputeMerkleRoot([][32]byte{LeafHash(plain[:ChunkSize]), LeafHash(plain[ChunkSize:])})
	wantHCipher := ComputeMerkleRoot([][32]byte{LeafHash(cChunk0), LeafHash(cChunk1)})
	if !bytes.Equal(raw[20:52], wantHPlain[:]) || hdr.HPlain != wantHPlain {
		t.Fatalf("HPlain 불일치")
	}
	if !bytes.Equal(raw[52:84], wantHCipher[:]) || hdr.HCipher != wantHCipher {
		t.Fatalf("HCipher 불일치")
	}

	// 경계/오류 케이스: 256B 미만 파일, 범위 밖 청크 인덱스, 잘못된 키 길이/다른 키
	shortPath := filepath.Join(dir, "short.sealed")
	if err := os.WriteFile(shortPath, make([]byte, 100), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(shortPath); err == nil {
		t.Fatalf("256B 미만 파일이 열림")
	}

	r, err := Open(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if _, err := r.ReadChunk(2, key); err == nil {
		t.Fatalf("범위 밖 청크 인덱스가 거부되지 않음")
	}
	if _, err := r.ReadChunk(0, []byte("short-key")); err == nil {
		t.Fatalf("잘못된 키 길이가 거부되지 않음")
	}
	wrongKey, _ := GenerateKey()
	if _, err := r.ReadChunk(0, wrongKey); err == nil {
		t.Fatalf("다른 키로 복호화가 성공함")
	}
}
