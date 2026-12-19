// Package container는 .sealed 컨테이너 포맷, 청크 단위 AES-256-GCM 암·복호화,
// 머클 루트 계산을 담당한다. (SPEC 3.1)
package container

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"runtime"
)

const (
	// Magic은 .sealed 컨테이너 포맷 식별자 및 버전이다.
	Magic = "CSEAL001"
	// HeaderSize는 바이너리 헤더 크기(256B 고정)다.
	HeaderSize = 256
	// ChunkSize는 평문 청크 크기(64KB 고정)다.
	ChunkSize uint32 = 65536
	// TagSize는 AES-256-GCM 인증 태그 크기(16B)다.
	TagSize = 16
	// CommitmentSize는 SEC1 압축 P-256 커밋먼트 크기(33B)다.
	CommitmentSize = 33
	// KeySize는 AES-256 대칭키 크기(32B)다.
	KeySize = 32
)

// Header는 .sealed 컨테이너의 256바이트 Big-Endian 바이너리 헤더다. (SPEC 3.1.1)
type Header struct {
	Magic        [8]byte
	ChunkSize    uint32
	OriginalSize uint64
	HPlain       [32]byte
	HCipher      [32]byte
	C0           [33]byte
	C1           [33]byte
}

// ChunkCount는 원본 크기와 청크 크기에 따른 총 청크 수를 반환한다.
func (h Header) ChunkCount() uint64 {
	if h.OriginalSize == 0 || h.ChunkSize == 0 {
		return 0
	}
	return (h.OriginalSize-1)/uint64(h.ChunkSize) + 1
}

// ExpectedFileSize는 헤더와 모든 암호화 청크(태그 포함)를 합친 기대 파일 크기를 반환한다.
func (h Header) ExpectedFileSize() (uint64, error) {
	n := h.ChunkCount()
	// n * TagSize 오버플로 확인
	if n > (^uint64(0)-HeaderSize)/TagSize {
		return 0, errors.New("컨테이너 크기 계산 오버플로")
	}
	overhead := HeaderSize + n*TagSize
	if h.OriginalSize > ^uint64(0)-overhead {
		return 0, errors.New("컨테이너 크기 계산 오버플로")
	}
	return overhead + h.OriginalSize, nil
}

// MarshalBinary는 헤더를 256바이트 Big-Endian 바이트열로 직렬화한다.
func (h Header) MarshalBinary() [HeaderSize]byte {
	var buf [HeaderSize]byte
	copy(buf[0:8], h.Magic[:])
	binary.BigEndian.PutUint32(buf[8:12], h.ChunkSize)
	binary.BigEndian.PutUint64(buf[12:20], h.OriginalSize)
	copy(buf[20:52], h.HPlain[:])
	copy(buf[52:84], h.HCipher[:])
	copy(buf[84:117], h.C0[:])
	copy(buf[117:150], h.C1[:])
	// buf[150:256]은 0x00으로 유지된다.
	return buf
}

// ParseHeaderBytes는 256바이트 헤더를 파싱하고 Magic과 ChunkSize를 검증한다.
func ParseHeaderBytes(buf []byte) (Header, error) {
	if len(buf) != HeaderSize {
		return Header{}, fmt.Errorf("헤더 크기 불일치: got %d, want %d", len(buf), HeaderSize)
	}

	var h Header
	copy(h.Magic[:], buf[0:8])
	if string(h.Magic[:]) != Magic {
		return Header{}, fmt.Errorf("유효하지 않은 매직 값: %q", string(h.Magic[:]))
	}

	h.ChunkSize = binary.BigEndian.Uint32(buf[8:12])
	if h.ChunkSize != ChunkSize {
		return Header{}, fmt.Errorf("지원하지 않는 청크 크기: got %d, want %d", h.ChunkSize, ChunkSize)
	}

	h.OriginalSize = binary.BigEndian.Uint64(buf[12:20])
	copy(h.HPlain[:], buf[20:52])
	copy(h.HCipher[:], buf[52:84])
	copy(h.C0[:], buf[84:117])
	copy(h.C1[:], buf[117:150])

	for i := 150; i < HeaderSize; i++ {
		if buf[i] != 0x00 {
			return Header{}, fmt.Errorf("예약 영역(Reserved) 바이트 %d가 0x00이 아님: 0x%02x", i, buf[i])
		}
	}

	return h, nil
}

// zeroizeInt는 big.Int의 내부 워드 배열을 0으로 덮어쓴 뒤 0으로 초기화한다.
func zeroizeInt(x *big.Int) {
	if x == nil {
		return
	}
	w := x.Bits()
	clear(w[:cap(w)])
	x.SetInt64(0)
	runtime.KeepAlive(w)
}

// GenerateKey는 P-256 곡선 위수 q에 대해 [1, q-1] 범위에서 균일하게 대칭키 K를 생성한다. (SPEC 3.1.2)
func GenerateKey() ([]byte, error) {
	q := elliptic.P256().Params().N
	qMinus1 := new(big.Int).Sub(q, big.NewInt(1))

	r, err := rand.Int(rand.Reader, qMinus1)
	if err != nil {
		return nil, fmt.Errorf("대칭키 난수 생성 실패: %w", err)
	}
	defer zeroizeInt(r)

	k := new(big.Int).Add(r, big.NewInt(1))
	defer zeroizeInt(k)

	key := make([]byte, KeySize)
	k.FillBytes(key)
	return key, nil
}

// Zeroize는 민감한 바이트 버퍼를 0으로 덮어쓴다. (SPEC 3.1.2)
func Zeroize(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

func makeNonce(index uint64) [12]byte {
	var nonce [12]byte
	// nonce[0:4]는 0x00, 0x00, 0x00, 0x00
	binary.BigEndian.PutUint64(nonce[4:12], index)
	return nonce
}

func makeAAD(index uint64) [16]byte {
	var aad [16]byte
	copy(aad[0:8], Magic)
	binary.BigEndian.PutUint64(aad[8:16], index)
	return aad
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("대칭키 길이 오류: got %d, want %d", len(key), KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES 암호기 생성 실패: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM 모드 생성 실패: %w", err)
	}
	return gcm, nil
}

// Seal은 입력 파일을 64KB 청크 단위로 AES-256-GCM 암호화하고
// 평문/암호문 머클 루트와 VSS 커밋먼트가 기록된 .sealed 컨테이너를 생성한다. (SPEC 3.1)
func Seal(inputPath, outputPath string, key []byte, c0, c1 [CommitmentSize]byte) (*Header, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	inFile, err := os.Open(inputPath)
	if err != nil {
		return nil, fmt.Errorf("입력 파일 열기 실패: %w", err)
	}
	defer inFile.Close()

	outFile, err := os.OpenFile(outputPath, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0644)
	if err != nil {
		return nil, fmt.Errorf("출력 컨테이너 생성 실패(이미 존재하거나 경로 오류): %w", err)
	}

	cleanup := true
	defer func() {
		outFile.Close()
		if cleanup {
			_ = os.Remove(outputPath)
		}
	}()

	// 헤더 영역(256B) 예약
	var placeholder [HeaderSize]byte
	if _, err := outFile.Write(placeholder[:]); err != nil {
		return nil, fmt.Errorf("헤더 공간 기록 실패: %w", err)
	}

	plainBuf := make([]byte, ChunkSize)
	cipherBuf := make([]byte, 0, int(ChunkSize)+TagSize)

	var plainLeaves [][32]byte
	var cipherLeaves [][32]byte
	var totalSize uint64
	var chunkIdx uint64

	for {
		n, readErr := io.ReadFull(inFile, plainBuf)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return nil, fmt.Errorf("입력 파일 읽기 실패: %w", readErr)
		}
		if n == 0 {
			break
		}

		plainChunk := plainBuf[:n]
		nonce := makeNonce(chunkIdx)
		aad := makeAAD(chunkIdx)

		cipherChunk := gcm.Seal(cipherBuf[:0], nonce[:], plainChunk, aad[:])
		if _, err := outFile.Write(cipherChunk); err != nil {
			return nil, fmt.Errorf("암호화 청크 %d 기록 실패: %w", chunkIdx, err)
		}

		plainLeaves = append(plainLeaves, LeafHash(plainChunk))
		cipherLeaves = append(cipherLeaves, LeafHash(cipherChunk))

		totalSize += uint64(n)
		chunkIdx++

		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
	}

	hdr := Header{
		ChunkSize:    ChunkSize,
		OriginalSize: totalSize,
		HPlain:       ComputeMerkleRoot(plainLeaves),
		HCipher:      ComputeMerkleRoot(cipherLeaves),
		C0:           c0,
		C1:           c1,
	}
	copy(hdr.Magic[:], Magic)

	hdrBytes := hdr.MarshalBinary()
	if _, err := outFile.WriteAt(hdrBytes[:], 0); err != nil {
		return nil, fmt.Errorf("컨테이너 헤더 기록 실패: %w", err)
	}
	if err := outFile.Sync(); err != nil {
		return nil, fmt.Errorf("컨테이너 동기화 실패: %w", err)
	}
	if err := outFile.Close(); err != nil {
		return nil, fmt.Errorf("컨테이너 닫기 실패: %w", err)
	}

	cleanup = false
	return &hdr, nil
}

// Reader는 .sealed 컨테이너에서 헤더 조회 및 청크 단위 복호화를 수행한다.
type Reader struct {
	file   *os.File
	header Header
}

// Open은 .sealed 컨테이너를 열고 헤더와 전체 파일 크기를 검증한다. (SPEC 3.1.1)
func Open(path string) (*Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("컨테이너 열기 실패: %w", err)
	}

	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("컨테이너 정보 조회 실패: %w", err)
	}
	if info.Size() < HeaderSize {
		f.Close()
		return nil, fmt.Errorf("손상된 컨테이너: 파일 크기가 헤더 크기(%dB)보다 작음 (%dB)", HeaderSize, info.Size())
	}

	var hdrBuf [HeaderSize]byte
	if _, err := io.ReadFull(f, hdrBuf[:]); err != nil {
		f.Close()
		return nil, fmt.Errorf("컨테이너 헤더 읽기 실패: %w", err)
	}

	hdr, err := ParseHeaderBytes(hdrBuf[:])
	if err != nil {
		f.Close()
		return nil, err
	}

	expectedSize, err := hdr.ExpectedFileSize()
	if err != nil {
		f.Close()
		return nil, err
	}
	if uint64(info.Size()) != expectedSize {
		f.Close()
		return nil, fmt.Errorf("손상된 컨테이너: 파일 크기 불일치 (got %d, want %d)", info.Size(), expectedSize)
	}

	return &Reader{
		file:   f,
		header: hdr,
	}, nil
}

// Header는 파싱된 컨테이너 헤더의 사본을 반환한다.
func (r *Reader) Header() Header {
	return r.header
}

// Close는 열린 컨테이너 파일 핸들을 닫는다.
func (r *Reader) Close() error {
	if r.file == nil {
		return nil
	}
	return r.file.Close()
}

// VerifyCipherRoot는 컨테이너의 모든 암호화 청크(태그 포함)로부터 머클 루트를 재계산하여
// 헤더의 HCipher와 일치하는지 검증한다. 키 없이도 뒤쪽 청크 절단 및 암호문 변조를 탐지한다.
func (r *Reader) VerifyCipherRoot() error {
	chunkCount := r.header.ChunkCount()
	chunkSize := uint64(r.header.ChunkSize)
	leaves := make([][32]byte, 0, chunkCount)
	buf := make([]byte, chunkSize+TagSize)

	for i := uint64(0); i < chunkCount; i++ {
		plainLen := chunkSize
		if i == chunkCount-1 {
			plainLen = r.header.OriginalSize - i*chunkSize
		}
		cipherLen := plainLen + TagSize
		offset := uint64(HeaderSize) + i*(chunkSize+TagSize)

		chunkBuf := buf[:cipherLen]
		if _, err := r.file.ReadAt(chunkBuf, int64(offset)); err != nil {
			return fmt.Errorf("암호문 청크 %d 읽기 실패: %w", i, err)
		}
		leaves = append(leaves, LeafHash(chunkBuf))
	}

	got := ComputeMerkleRoot(leaves)
	if got != r.header.HCipher {
		return fmt.Errorf("암호문 머클 루트(HCipher) 불일치: 계산값=%x, 헤더=%x (컨테이너 변조 또는 절단 의심)", got, r.header.HCipher)
	}
	return nil
}

// VerifyPlainRoot는 복원된 대칭키로 모든 청크를 복호화·인증하여 평문 머클 루트를 재계산하고
// 헤더의 HPlain과 일치하는지 검증한다. 각 청크의 평문 버퍼는 해시 계산 직후 소거한다.
func (r *Reader) VerifyPlainRoot(key []byte) error {
	chunkCount := r.header.ChunkCount()
	leaves := make([][32]byte, 0, chunkCount)

	for i := uint64(0); i < chunkCount; i++ {
		plain, err := r.ReadChunk(i, key)
		if err != nil {
			return fmt.Errorf("평문 머클 루트 검증 중 청크 %d 복호화 실패: %w", i, err)
		}
		leaves = append(leaves, LeafHash(plain))
		Zeroize(plain)
	}

	got := ComputeMerkleRoot(leaves)
	if got != r.header.HPlain {
		return fmt.Errorf("평문 머클 루트(HPlain) 불일치: 계산값=%x, 헤더=%x (헤더 변조 또는 절단 의심)", got, r.header.HPlain)
	}
	return nil
}

// ReadChunk는 index번째 청크를 읽어 AES-256-GCM 복호화 및 태그 검증 후 평문을 반환한다. (SPEC 3.1.3)
func (r *Reader) ReadChunk(index uint64, key []byte) ([]byte, error) {
	chunkCount := r.header.ChunkCount()
	if index >= chunkCount {
		return nil, fmt.Errorf("청크 인덱스 범위 초과: index=%d, count=%d", index, chunkCount)
	}

	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	chunkSize := uint64(r.header.ChunkSize)
	plainLen := chunkSize
	if index == chunkCount-1 {
		plainLen = r.header.OriginalSize - index*chunkSize
	}

	cipherLen := plainLen + TagSize
	offset := uint64(HeaderSize) + index*(chunkSize+TagSize)

	cipherBuf := make([]byte, cipherLen)
	if _, err := r.file.ReadAt(cipherBuf, int64(offset)); err != nil {
		return nil, fmt.Errorf("청크 %d 읽기 실패: %w", index, err)
	}

	nonce := makeNonce(index)
	aad := makeAAD(index)

	plain, err := gcm.Open(nil, nonce[:], cipherBuf, aad[:])
	if err != nil {
		return nil, fmt.Errorf("청크 %d 복호화/인증 실패(변조 의심): %w", index, err)
	}

	return plain, nil
}
