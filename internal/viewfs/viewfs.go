// Package viewfs는 복호화된 이미지를 evidence.raw 하나로 노출하는
// 읽기 전용 가상 파일시스템을 담당한다. (SPEC 3.4)
package viewfs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"

	"github.com/hmluck83/cryptoseal/internal/container"
	"github.com/winfsp/cgofuse/fuse"
)

const (
	// EvidenceFileName은 가상 파일시스템 루트에 노출되는 읽기 전용 이미지 파일명이다.
	EvidenceFileName = "evidence.raw"
	// EvidenceFilePath는 가상 파일시스템 내 evidence.raw의 절대 경로다.
	EvidenceFilePath = "/" + EvidenceFileName
)

var _ fuse.FileSystemInterface = (*EvidenceFS)(nil)

// EvidenceFS는 .sealed 컨테이너를 읽기 전용 단일 파일(/evidence.raw)로 노출하는
// 경량 FUSE/WinFsp 파일시스템이다. (SPEC 3.4)
type EvidenceFS struct {
	fuse.FileSystemBase

	reader *container.Reader
	header container.Header

	mu  sync.RWMutex
	key []byte

	initMu    sync.Mutex
	readyCh   chan struct{}
	readyDone bool
}

// New는 열린 컨테이너 리더와 복원된 대칭키로 EvidenceFS 인스턴스를 생성한다.
// 대칭키는 내부 버퍼로 방어적 복사되며, 사용 종료 시 Zeroize로 소거할 수 있다.
func New(reader *container.Reader, key []byte) *EvidenceFS {
	var hdr container.Header
	if reader != nil {
		hdr = reader.Header()
	}

	var keyCopy []byte
	if len(key) > 0 {
		keyCopy = make([]byte, len(key))
		copy(keyCopy, key)
	}

	return &EvidenceFS{
		reader: reader,
		header: hdr,
		key:    keyCopy,
	}
}

// Init은 cgofuse가 호스트 초기화를 마친 직후 호출하는 콜백으로,
// Mount의 취소 감시 고루틴이 안전하게 host.Unmount()를 호출할 수 있음을 알린다.
func (fs *EvidenceFS) Init() {
	fs.initMu.Lock()
	defer fs.initMu.Unlock()
	if fs.readyCh != nil && !fs.readyDone {
		close(fs.readyCh)
		fs.readyDone = true
	}
}

// Zeroize는 EvidenceFS가 보관 중인 대칭키 버퍼를 0으로 덮어써 소거한다. (SPEC 3.1.2, 3.4)
func (fs *EvidenceFS) Zeroize() {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	if fs.key != nil {
		container.Zeroize(fs.key)
		fs.key = nil
	}
}

// Getattr는 루트 디렉터리(/)와 /evidence.raw의 파일 속성만 반환하며,
// 그 외 경로에 대해서는 -fuse.ENOENT를 반환한다. (SPEC 3.4)
func (fs *EvidenceFS) Getattr(path string, stat *fuse.Stat_t, fh uint64) int {
	if stat == nil {
		return -fuse.EINVAL
	}

	switch path {
	case "/":
		stat.Mode = fuse.S_IFDIR | 0555
		stat.Nlink = 2
		return 0
	case EvidenceFilePath:
		if fs.header.OriginalSize > math.MaxInt64 {
			return -fuse.EOVERFLOW
		}
		stat.Mode = fuse.S_IFREG | 0444
		stat.Nlink = 1
		stat.Size = int64(fs.header.OriginalSize)
		stat.Blksize = int64(fs.header.ChunkSize)
		return 0
	default:
		return -fuse.ENOENT
	}
}

// Readdir는 루트 디렉터리(/)에 대해 ".", "..", "evidence.raw" 항목만 반환한다. (SPEC 3.4)
func (fs *EvidenceFS) Readdir(path string, fill func(name string, stat *fuse.Stat_t, ofst int64) bool, ofst int64, fh uint64) int {
	if path != "/" {
		return -fuse.ENOENT
	}

	entries := []string{".", "..", EvidenceFileName}
	for _, name := range entries {
		if !fill(name, nil, 0) {
			break
		}
	}
	return 0
}

// Open은 /evidence.raw에 대한 읽기 전용 열기만 허용한다.
// 존재하지 않는 경로는 -fuse.ENOENT, 쓰기 관련 플래그가 포함되면 -fuse.EACCES를 반환한다. (SPEC 3.4)
func (fs *EvidenceFS) Open(path string, flags int) (int, uint64) {
	if path != EvidenceFilePath {
		return -fuse.ENOENT, ^uint64(0)
	}

	accMode := flags & fuse.O_ACCMODE
	if accMode == fuse.O_WRONLY || accMode == fuse.O_RDWR ||
		flags&(fuse.O_APPEND|fuse.O_CREAT|fuse.O_TRUNC) != 0 {
		return -fuse.EACCES, ^uint64(0)
	}

	return 0, 0
}

// Read는 /evidence.raw의 [ofst, ofst+len(buff)) 범위에 해당하는 청크를 실시간 복호화·인증하여 반환한다.
// 복호화 또는 GCM 태그 검증에 실패하면 stderr에 변조 탐지 경고를 출력하고 -fuse.EIO를 반환한다. (SPEC 3.4)
func (fs *EvidenceFS) Read(path string, buff []byte, ofst int64, fh uint64) int {
	if path != EvidenceFilePath {
		return -fuse.ENOENT
	}
	if ofst < 0 {
		return -fuse.EINVAL
	}
	if len(buff) == 0 {
		return 0
	}

	origSize := fs.header.OriginalSize
	start := uint64(ofst)
	if start >= origSize {
		return 0
	}

	remaining := origSize - start
	toRead := uint64(len(buff))
	if toRead > remaining {
		toRead = remaining
	}
	end := start + toRead

	chunkSize := uint64(fs.header.ChunkSize)
	if chunkSize == 0 {
		return -fuse.EIO
	}

	fs.mu.RLock()
	defer fs.mu.RUnlock()

	if fs.reader == nil || len(fs.key) == 0 {
		fmt.Fprintf(os.Stderr, "cryptoseal: 읽기 실패 — 컨테이너가 닫혔거나 대칭키가 소거됨\n")
		return -fuse.EIO
	}

	firstChunk := start / chunkSize
	lastChunk := (end - 1) / chunkSize

	written := 0
	for idx := firstChunk; idx <= lastChunk; idx++ {
		plain, err := fs.reader.ReadChunk(idx, fs.key)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptoseal: 변조 탐지 경고 — 청크 %d 복호화/태그 검증 실패: %v\n", idx, err)
			return -fuse.EIO
		}

		chunkStart := idx * chunkSize
		sliceStart := uint64(0)
		if start > chunkStart {
			sliceStart = start - chunkStart
		}
		sliceEnd := uint64(len(plain))
		if end < chunkStart+sliceEnd {
			sliceEnd = end - chunkStart
		}

		if sliceStart > sliceEnd || sliceEnd > uint64(len(plain)) {
			container.Zeroize(plain)
			fmt.Fprintf(os.Stderr, "cryptoseal: 내부 청크 오프셋 불일치 (chunk=%d)\n", idx)
			return -fuse.EIO
		}

		n := copy(buff[written:], plain[sliceStart:sliceEnd])
		container.Zeroize(plain)
		written += n
	}

	return written
}

// Write는 읽기 전용 파일시스템이므로 항상 -fuse.EROFS를 반환한다. (SPEC 3.4)
func (fs *EvidenceFS) Write(path string, buff []byte, ofst int64, fh uint64) int {
	return -fuse.EROFS
}

// Truncate는 읽기 전용 파일시스템이므로 항상 -fuse.EROFS를 반환한다. (SPEC 3.4)
func (fs *EvidenceFS) Truncate(path string, size int64, fh uint64) int {
	return -fuse.EROFS
}

// Unlink는 읽기 전용 파일시스템이므로 항상 -fuse.EROFS를 반환한다. (SPEC 3.4)
func (fs *EvidenceFS) Unlink(path string) int {
	return -fuse.EROFS
}

// Mkdir는 읽기 전용 파일시스템이므로 항상 -fuse.EROFS를 반환한다. (SPEC 3.4)
func (fs *EvidenceFS) Mkdir(path string, mode uint32) int {
	return -fuse.EROFS
}

// Rename은 읽기 전용 파일시스템이므로 항상 -fuse.EROFS를 반환한다. (SPEC 3.4)
func (fs *EvidenceFS) Rename(oldpath string, newpath string) int {
	return -fuse.EROFS
}

// Mount는 FUSE/WinFsp 호스트로 mountpoint에 가상 파일시스템을 마운트한다.
// ctx가 취소되면 host 초기화 완료 후 host.Unmount()를 호출하며, 종료 시 대칭키 버퍼를 반드시 소거한다. (SPEC 3.4)
func (fs *EvidenceFS) Mount(ctx context.Context, mountpoint string) error {
	defer fs.Zeroize()

	if fs.reader == nil {
		return errors.New("컨테이너 리더가 초기화되지 않음")
	}
	fs.mu.RLock()
	keyLen := len(fs.key)
	fs.mu.RUnlock()
	if keyLen != container.KeySize {
		return fmt.Errorf("대칭키 길이 오류: got %d, want %d", keyLen, container.KeySize)
	}
	if mountpoint == "" {
		return errors.New("마운트 지점이 비어 있음")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	readyCh := make(chan struct{})
	fs.initMu.Lock()
	fs.readyCh = readyCh
	fs.readyDone = false
	fs.initMu.Unlock()

	host := fuse.NewFileSystemHost(fs)

	done := make(chan struct{})
	defer close(done)

	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				// hostInit이 완료(Init 콜백)된 뒤에 Unmount를 호출해 초기화 중 취소 유실·레이스를 방지한다.
				select {
				case <-readyCh:
					host.Unmount()
				case <-done:
				}
			case <-done:
			}
		}()
	}

	ok, panicVal := mountWithRecover(host, mountpoint)
	if panicVal != nil {
		return fmt.Errorf("가상 파일시스템 마운트 실패(mountpoint=%s): %v (WinFsp 설치 및 마운트 지점을 확인하세요)", mountpoint, panicVal)
	}
	if !ok {
		return fmt.Errorf("가상 파일시스템 마운트 실패(mountpoint=%s): WinFsp 설치 및 마운트 지점을 확인하세요", mountpoint)
	}
	return nil
}

func mountWithRecover(host *fuse.FileSystemHost, mountpoint string) (ok bool, panicVal any) {
	defer func() {
		if r := recover(); r != nil {
			ok = false
			panicVal = r
		}
	}()
	return host.Mount(mountpoint, nil), nil
}
