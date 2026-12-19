package container

import "crypto/sha256"

const (
	merkleLeafPrefix     byte = 0x00
	merkleInternalPrefix byte = 0x01
)

// LeafHash는 도메인 분리 프리픽스(0x00)를 적용한 청크 리프 해시를 계산한다. (SPEC 3.1.4)
func LeafHash(chunk []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{merkleLeafPrefix})
	h.Write(chunk)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// ComputeMerkleRoot는 리프 해시 목록으로부터 도메인 분리 이진 SHA-256 머클 루트를 계산한다. (SPEC 3.1.4)
// 빈 파일(청크 0개)은 SHA256(0x00)으로 정의하며, 레벨의 노드 수가 홀수이면 마지막 노드를 복제한다.
func ComputeMerkleRoot(leaves [][32]byte) [32]byte {
	if len(leaves) == 0 {
		return sha256.Sum256([]byte{merkleLeafPrefix})
	}

	level := make([][32]byte, len(leaves))
	copy(level, leaves)

	var buf [1 + 32 + 32]byte
	buf[0] = merkleInternalPrefix

	for len(level) > 1 {
		nextLen := (len(level) + 1) / 2
		next := make([][32]byte, nextLen)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			copy(buf[1:33], left[:])
			copy(buf[33:65], right[:])
			next[i/2] = sha256.Sum256(buf[:])
		}
		level = next
	}

	return level[0]
}
