package viewfs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/hmluck83/cryptoseal/internal/container"
	"github.com/winfsp/cgofuse/fuse"
)

func makePatternData(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte((i*31 + 17) & 0xff)
	}
	return data
}

func sealTestContainer(t *testing.T, data []byte) (*container.Reader, []byte, string) {
	t.Helper()

	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.raw")
	sealedPath := filepath.Join(dir, "test.sealed")

	if err := os.WriteFile(inPath, data, 0600); err != nil {
		t.Fatalf("입력 파일 생성 실패: %v", err)
	}

	key, err := container.GenerateKey()
	if err != nil {
		t.Fatalf("대칭키 생성 실패: %v", err)
	}

	var c0, c1 [container.CommitmentSize]byte
	c0[0] = 0x02
	c1[0] = 0x03

	if _, err := container.Seal(inPath, sealedPath, key, c0, c1); err != nil {
		t.Fatalf("컨테이너 봉인 실패: %v", err)
	}

	reader, err := container.Open(sealedPath)
	if err != nil {
		t.Fatalf("컨테이너 열기 실패: %v", err)
	}
	t.Cleanup(func() {
		_ = reader.Close()
		container.Zeroize(key)
	})

	return reader, key, sealedPath
}

func TestGetattr(t *testing.T) {
	data := makePatternData(1024)
	reader, key, _ := sealTestContainer(t, data)
	fs := New(reader, key)
	defer fs.Zeroize()

	// 루트 디렉터리
	var rootStat fuse.Stat_t
	if rc := fs.Getattr("/", &rootStat, 0); rc != 0 {
		t.Fatalf("Getattr(/) = %d, want 0", rc)
	}
	if rootStat.Mode != (fuse.S_IFDIR | 0555) {
		t.Errorf("Getattr(/) Mode = 0%o, want 0%o", rootStat.Mode, fuse.S_IFDIR|0555)
	}
	if rootStat.Nlink != 2 {
		t.Errorf("Getattr(/) Nlink = %d, want 2", rootStat.Nlink)
	}

	// /evidence.raw
	var fileStat fuse.Stat_t
	if rc := fs.Getattr(EvidenceFilePath, &fileStat, 0); rc != 0 {
		t.Fatalf("Getattr(%s) = %d, want 0", EvidenceFilePath, rc)
	}
	if fileStat.Mode != (fuse.S_IFREG | 0444) {
		t.Errorf("Getattr(%s) Mode = 0%o, want 0%o", EvidenceFilePath, fileStat.Mode, fuse.S_IFREG|0444)
	}
	if fileStat.Size != int64(len(data)) {
		t.Errorf("Getattr(%s) Size = %d, want %d", EvidenceFilePath, fileStat.Size, len(data))
	}
	if fileStat.Nlink != 1 {
		t.Errorf("Getattr(%s) Nlink = %d, want 1", EvidenceFilePath, fileStat.Nlink)
	}

	// 미존재 경로
	for _, badPath := range []string{"/other.raw", "/evidence.raw/sub", "", "evidence.raw"} {
		var s fuse.Stat_t
		if rc := fs.Getattr(badPath, &s, 0); rc != -fuse.ENOENT {
			t.Errorf("Getattr(%q) = %d, want %d (-ENOENT)", badPath, rc, -fuse.ENOENT)
		}
	}

	// nil stat 방어
	if rc := fs.Getattr("/", nil, 0); rc != -fuse.EINVAL {
		t.Errorf("Getattr(/, nil) = %d, want %d (-EINVAL)", rc, -fuse.EINVAL)
	}
}

func TestReaddir(t *testing.T) {
	data := makePatternData(64)
	reader, key, _ := sealTestContainer(t, data)
	fs := New(reader, key)
	defer fs.Zeroize()

	var names []string
	rc := fs.Readdir("/", func(name string, stat *fuse.Stat_t, ofst int64) bool {
		names = append(names, name)
		return true
	}, 0, 0)
	if rc != 0 {
		t.Fatalf("Readdir(/) = %d, want 0", rc)
	}
	want := []string{".", "..", EvidenceFileName}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("Readdir(/) entries = %v, want %v", names, want)
	}

	// fill이 false를 반환할 때 조기 종료 확인
	var partial []string
	rc = fs.Readdir("/", func(name string, stat *fuse.Stat_t, ofst int64) bool {
		partial = append(partial, name)
		return false
	}, 0, 0)
	if rc != 0 {
		t.Fatalf("Readdir(/) early stop = %d, want 0", rc)
	}
	if len(partial) != 1 || partial[0] != "." {
		t.Errorf("Readdir(/) early stop entries = %v, want [.]", partial)
	}

	// 루트 외 경로
	for _, badPath := range []string{EvidenceFilePath, "/missing"} {
		if rc := fs.Readdir(badPath, func(string, *fuse.Stat_t, int64) bool { return true }, 0, 0); rc != -fuse.ENOENT {
			t.Errorf("Readdir(%q) = %d, want %d (-ENOENT)", badPath, rc, -fuse.ENOENT)
		}
	}
}

func TestOpen(t *testing.T) {
	data := makePatternData(128)
	reader, key, _ := sealTestContainer(t, data)
	fs := New(reader, key)
	defer fs.Zeroize()

	// 읽기 전용 성공
	if rc, fh := fs.Open(EvidenceFilePath, fuse.O_RDONLY); rc != 0 || fh != 0 {
		t.Fatalf("Open(O_RDONLY) = (%d, %d), want (0, 0)", rc, fh)
	}

	// 쓰기/변경 플래그 차단 (-EACCES)
	deniedFlags := []struct {
		name  string
		flags int
	}{
		{"O_WRONLY", fuse.O_WRONLY},
		{"O_RDWR", fuse.O_RDWR},
		{"O_APPEND", fuse.O_APPEND},
		{"O_CREAT", fuse.O_CREAT},
		{"O_TRUNC", fuse.O_TRUNC},
		{"O_RDONLY|O_APPEND", fuse.O_RDONLY | fuse.O_APPEND},
		{"O_RDONLY|O_CREAT", fuse.O_RDONLY | fuse.O_CREAT},
		{"O_RDONLY|O_TRUNC", fuse.O_RDONLY | fuse.O_TRUNC},
		{"O_WRONLY|O_CREAT|O_TRUNC", fuse.O_WRONLY | fuse.O_CREAT | fuse.O_TRUNC},
	}
	for _, tc := range deniedFlags {
		t.Run(tc.name, func(t *testing.T) {
			rc, fh := fs.Open(EvidenceFilePath, tc.flags)
			if rc != -fuse.EACCES || fh != ^uint64(0) {
				t.Errorf("Open(%s) = (%d, %x), want (%d, %x)", tc.name, rc, fh, -fuse.EACCES, ^uint64(0))
			}
		})
	}

	// 미존재 경로 및 디렉터리 (-ENOENT)
	for _, badPath := range []string{"/", "/unknown.raw"} {
		rc, fh := fs.Open(badPath, fuse.O_RDONLY)
		if rc != -fuse.ENOENT || fh != ^uint64(0) {
			t.Errorf("Open(%q) = (%d, %x), want (%d, %x)", badPath, rc, fh, -fuse.ENOENT, ^uint64(0))
		}
	}
}

func TestReadMultiChunkAndBoundaries(t *testing.T) {
	const chunkSize = int(container.ChunkSize) // 65536
	totalSize := 2*chunkSize + 12345           // 3개 청크(마지막 부분 청크)
	data := makePatternData(totalSize)

	reader, key, _ := sealTestContainer(t, data)
	fs := New(reader, key)
	defer fs.Zeroize()

	cases := []struct {
		name    string
		offset  int64
		bufLen  int
		wantLen int
	}{
		{"단일 청크 임의 오프셋", 123, 500, 500},
		{"청크 0->1 경계 크로스청크", int64(chunkSize - 100), 250, 250},
		{"정확한 청크 경계(청크 1 전체)", int64(chunkSize), chunkSize, chunkSize},
		{"3개 청크 전체 관통 읽기", 1000, 2*chunkSize + 5000, 2*chunkSize + 5000},
		{"마지막 청크 부분 읽기(버퍼 초과)", int64(totalSize - 77), 512, 77},
		{"전체 파일 한 번에 읽기", 0, totalSize, totalSize},
		{"정확히 EOF 오프셋", int64(totalSize), 64, 0},
		{"EOF 초과 오프셋", int64(totalSize + 1024), 64, 0},
		{"0바이트 버퍼 읽기", 0, 0, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := make([]byte, tc.bufLen)
			n := fs.Read(EvidenceFilePath, buf, tc.offset, 0)
			if n != tc.wantLen {
				t.Fatalf("Read(ofst=%d, len=%d) = %d, want %d", tc.offset, tc.bufLen, n, tc.wantLen)
			}
			if tc.wantLen > 0 {
				want := data[tc.offset : tc.offset+int64(tc.wantLen)]
				if !bytes.Equal(buf[:n], want) {
					t.Errorf("Read(ofst=%d, len=%d) 복호화 데이터 불일치", tc.offset, tc.bufLen)
				}
			}
		})
	}

	// 음수 오프셋 -> -EINVAL
	buf := make([]byte, 16)
	if rc := fs.Read(EvidenceFilePath, buf, -1, 0); rc != -fuse.EINVAL {
		t.Errorf("Read(ofst=-1) = %d, want %d (-EINVAL)", rc, -fuse.EINVAL)
	}

	// 잘못된 경로 -> -ENOENT
	if rc := fs.Read("/notfound", buf, 0, 0); rc != -fuse.ENOENT {
		t.Errorf("Read(/notfound) = %d, want %d (-ENOENT)", rc, -fuse.ENOENT)
	}
}

func TestReadEmptyFile(t *testing.T) {
	reader, key, _ := sealTestContainer(t, nil)
	fs := New(reader, key)
	defer fs.Zeroize()

	var stat fuse.Stat_t
	if rc := fs.Getattr(EvidenceFilePath, &stat, 0); rc != 0 {
		t.Fatalf("Getattr(empty) = %d, want 0", rc)
	}
	if stat.Size != 0 {
		t.Errorf("Getattr(empty) Size = %d, want 0", stat.Size)
	}

	buf := make([]byte, 32)
	if rc := fs.Read(EvidenceFilePath, buf, 0, 0); rc != 0 {
		t.Errorf("Read(empty, ofst=0) = %d, want 0", rc)
	}
	if rc := fs.Read(EvidenceFilePath, buf, 10, 0); rc != 0 {
		t.Errorf("Read(empty, ofst=10) = %d, want 0", rc)
	}
	if rc := fs.Read(EvidenceFilePath, buf, -1, 0); rc != -fuse.EINVAL {
		t.Errorf("Read(empty, ofst=-1) = %d, want %d (-EINVAL)", rc, -fuse.EINVAL)
	}
}

func TestReadTamperedChunkReturnsEIO(t *testing.T) {
	const chunkSize = int(container.ChunkSize)
	data := makePatternData(chunkSize + 2048) // 청크 0 (64KB), 청크 1 (2KB)

	reader, key, sealedPath := sealTestContainer(t, data)
	fs := New(reader, key)
	defer fs.Zeroize()

	// 청크 1의 암호문 1바이트 변조
	tamperOffset := int64(container.HeaderSize) + int64(chunkSize+container.TagSize) + 16
	f, err := os.OpenFile(sealedPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("변조용 파일 열기 실패: %v", err)
	}
	var b [1]byte
	if _, err := f.ReadAt(b[:], tamperOffset); err != nil {
		f.Close()
		t.Fatalf("변조 대상 바이트 읽기 실패: %v", err)
	}
	b[0] ^= 0x01
	if _, err := f.WriteAt(b[:], tamperOffset); err != nil {
		f.Close()
		t.Fatalf("변조 바이트 기록 실패: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("변조 파일 닫기 실패: %v", err)
	}

	// 변조되지 않은 청크 0 읽기는 정상 통과
	buf0 := make([]byte, 128)
	if n := fs.Read(EvidenceFilePath, buf0, 0, 0); n != 128 {
		t.Fatalf("청크 0 읽기 = %d, want 128", n)
	}
	if !bytes.Equal(buf0, data[:128]) {
		t.Errorf("청크 0 데이터 불일치")
	}

	// 변조된 청크 1 읽기 -> -EIO
	buf1 := make([]byte, 128)
	if rc := fs.Read(EvidenceFilePath, buf1, int64(chunkSize), 0); rc != -fuse.EIO {
		t.Errorf("변조 청크 1 Read = %d, want %d (-EIO)", rc, -fuse.EIO)
	}

	// 청크 0->1 크로스청크 읽기 역시 -EIO 반환
	bufCross := make([]byte, 256)
	if rc := fs.Read(EvidenceFilePath, bufCross, int64(chunkSize-64), 0); rc != -fuse.EIO {
		t.Errorf("변조 포함 크로스청크 Read = %d, want %d (-EIO)", rc, -fuse.EIO)
	}
}

func TestReadOnlyCallbacksReturnEROFS(t *testing.T) {
	data := makePatternData(64)
	reader, key, _ := sealTestContainer(t, data)
	fs := New(reader, key)
	defer fs.Zeroize()

	if rc := fs.Write(EvidenceFilePath, []byte("x"), 0, 0); rc != -fuse.EROFS {
		t.Errorf("Write = %d, want %d (-EROFS)", rc, -fuse.EROFS)
	}
	if rc := fs.Truncate(EvidenceFilePath, 0, 0); rc != -fuse.EROFS {
		t.Errorf("Truncate = %d, want %d (-EROFS)", rc, -fuse.EROFS)
	}
	if rc := fs.Unlink(EvidenceFilePath); rc != -fuse.EROFS {
		t.Errorf("Unlink = %d, want %d (-EROFS)", rc, -fuse.EROFS)
	}
	if rc := fs.Mkdir("/sub", 0755); rc != -fuse.EROFS {
		t.Errorf("Mkdir = %d, want %d (-EROFS)", rc, -fuse.EROFS)
	}
	if rc := fs.Rename(EvidenceFilePath, "/renamed.raw"); rc != -fuse.EROFS {
		t.Errorf("Rename = %d, want %d (-EROFS)", rc, -fuse.EROFS)
	}
}

func TestDefensiveKeyCopyAndZeroize(t *testing.T) {
	data := makePatternData(256)
	reader, key, _ := sealTestContainer(t, data)

	callerKey := make([]byte, len(key))
	copy(callerKey, key)

	fs := New(reader, callerKey)

	// 호출자가 원본 키 버퍼를 소거해도 EvidenceFS 내부 사본으로 정상 읽기 가능해야 함
	container.Zeroize(callerKey)

	buf := make([]byte, 64)
	if n := fs.Read(EvidenceFilePath, buf, 0, 0); n != 64 {
		t.Fatalf("방어적 복사 후 Read = %d, want 64", n)
	}
	if !bytes.Equal(buf, data[:64]) {
		t.Errorf("방어적 복사 후 데이터 불일치")
	}

	// Zeroize 호출 후에는 내부 키가 소거되어 읽기 시 -EIO 반환
	fs.Zeroize()
	if rc := fs.Read(EvidenceFilePath, buf, 0, 0); rc != -fuse.EIO {
		t.Errorf("Zeroize 후 Read = %d, want %d (-EIO)", rc, -fuse.EIO)
	}
}

func TestMountPreconditionsAndZeroize(t *testing.T) {
	data := makePatternData(128)

	// 1. 이미 취소된 컨텍스트로 Mount 호출 시 오류 반환 및 키 소거 확인
	t.Run("cancelled context", func(t *testing.T) {
		reader, key, _ := sealTestContainer(t, data)
		fs := New(reader, key)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		err := fs.Mount(ctx, "Z:")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Mount(cancelled) err = %v, want context.Canceled", err)
		}

		buf := make([]byte, 16)
		if rc := fs.Read(EvidenceFilePath, buf, 0, 0); rc != -fuse.EIO {
			t.Errorf("Mount 종료 후 키 미소거: Read = %d, want %d (-EIO)", rc, -fuse.EIO)
		}
	})

	// 2. 빈 마운트 지점 거부 및 키 소거 확인
	t.Run("empty mountpoint", func(t *testing.T) {
		reader, key, _ := sealTestContainer(t, data)
		fs := New(reader, key)

		if err := fs.Mount(context.Background(), ""); err == nil {
			t.Fatalf("Mount(empty) err = nil, want error")
		}

		buf := make([]byte, 16)
		if rc := fs.Read(EvidenceFilePath, buf, 0, 0); rc != -fuse.EIO {
			t.Errorf("Mount 실패 후 키 미소거: Read = %d, want %d (-EIO)", rc, -fuse.EIO)
		}
	})

	// 3. nil 리더 거부 확인
	t.Run("nil reader", func(t *testing.T) {
		fs := New(nil, []byte{1, 2, 3})
		if err := fs.Mount(context.Background(), "Z:"); err == nil {
			t.Fatalf("Mount(nil reader) err = nil, want error")
		}
	})

	// 4. n2: 잘못된 키 길이 거부 및 키 소거 확인
	t.Run("invalid key length", func(t *testing.T) {
		reader, _, _ := sealTestContainer(t, data)
		fs := New(reader, []byte("short"))
		if err := fs.Mount(context.Background(), "Z:"); err == nil {
			t.Fatalf("Mount(short key) err = nil, want error")
		}
	})

	// 5. M5: WinFsp 미설치 환경에서 Mount가 panic하지 않고 오류를 반환하며 키를 소거하는지 확인
	t.Run("no panic when winfsp missing", func(t *testing.T) {
		if _, err := os.Stat(`C:\Program Files (x86)\WinFsp`); err == nil {
			t.Skip("WinFsp가 설치된 환경에서는 실마운트 테스트로 검증")
		}
		reader, key, _ := sealTestContainer(t, data)
		fs := New(reader, key)
		err := fs.Mount(context.Background(), "Z:")
		if err == nil {
			t.Fatalf("WinFsp 미설치 환경에서 Mount가 성공함")
		}
		buf := make([]byte, 16)
		if rc := fs.Read(EvidenceFilePath, buf, 0, 0); rc != -fuse.EIO {
			t.Errorf("Mount 오류 후 키 미소거: Read = %d, want %d (-EIO)", rc, -fuse.EIO)
		}
	})
}
