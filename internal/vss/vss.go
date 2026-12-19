// Package vss는 P-256 기반 2-of-3 Feldman VSS의 분산·검증·복원과
// 지분 JSON 입출력을 담당한다. (SPEC 3.2)
package vss

import (
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"runtime"
)

const (
	// CommitmentSize는 SEC1 압축 P-256 점 크기(33B)다.
	CommitmentSize = 33
	// ScalarSize는 P-256 스칼라 크기(32B)다.
	ScalarSize = 32
)

// Commitments는 2-of-3 Feldman VSS의 다항식 계수 커밋먼트(C0 = a0*G, C1 = a1*G)다.
type Commitments struct {
	C0 [CommitmentSize]byte
	C1 [CommitmentSize]byte
}

func p256Curve() (elliptic.Curve, *big.Int) {
	c := elliptic.P256()
	return c, c.Params().N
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

func scalarBaseMultZeroized(curve elliptic.Curve, scalar *big.Int) (*big.Int, *big.Int) {
	var buf [ScalarSize]byte
	defer func() {
		clear(buf[:])
		runtime.KeepAlive(&buf)
	}()
	scalar.FillBytes(buf[:])
	return curve.ScalarBaseMult(buf[:])
}

func randomScalar(q *big.Int) (*big.Int, error) {
	qMinus1 := new(big.Int).Sub(q, big.NewInt(1))
	r, err := rand.Int(rand.Reader, qMinus1)
	if err != nil {
		return nil, fmt.Errorf("VSS 난수 계수 생성 실패: %w", err)
	}
	r.Add(r, big.NewInt(1))
	return r, nil
}

func parseShareScalar(share Share, q *big.Int) (*big.Int, error) {
	if share.Version != ShareVersion {
		return nil, fmt.Errorf("지원하지 않는 지분 버전: %d", share.Version)
	}
	wantRole, err := RoleForID(share.ShareID)
	if err != nil {
		return nil, err
	}
	if share.Role != wantRole {
		return nil, fmt.Errorf("지분 ID(%d)와 역할(%q) 불일치", share.ShareID, share.Role)
	}
	if !isLowerHex64(share.Value) {
		return nil, errors.New("지분 값 형식이 올바르지 않음 (64자 소문자 hex 필요)")
	}
	raw, err := hex.DecodeString(share.Value)
	if err != nil {
		return nil, fmt.Errorf("지분 값 디코딩 실패: %w", err)
	}
	s := new(big.Int).SetBytes(raw)
	clear(raw)
	runtime.KeepAlive(raw)
	if s.Sign() <= 0 || s.Cmp(q) >= 0 {
		zeroizeInt(s)
		return nil, errors.New("지분 값이 허용 범위 [1, q-1]을 벗어남")
	}
	return s, nil
}

func unmarshalCommitments(curve elliptic.Curve, c0, c1 [CommitmentSize]byte) (c0x, c0y, c1x, c1y *big.Int, err error) {
	c0x, c0y = elliptic.UnmarshalCompressed(curve, c0[:])
	if c0x == nil || c0y == nil {
		return nil, nil, nil, nil, errors.New("유효하지 않은 커밋먼트 C0")
	}
	c1x, c1y = elliptic.UnmarshalCompressed(curve, c1[:])
	if c1x == nil || c1y == nil {
		return nil, nil, nil, nil, errors.New("유효하지 않은 커밋먼트 C1")
	}
	return c0x, c0y, c1x, c1y, nil
}

// Split은 대칭키 K를 2-of-3 Feldman VSS로 분산하여 지분 3개(ID 1, 2, 3)와 커밋먼트 C0, C1을 생성한다. (SPEC 3.2.1)
func Split(key []byte) ([]Share, Commitments, error) {
	if len(key) != ScalarSize {
		return nil, Commitments{}, fmt.Errorf("대칭키 길이 오류: got %d, want %d", len(key), ScalarSize)
	}

	curve, q := p256Curve()
	a0 := new(big.Int).SetBytes(key)
	defer zeroizeInt(a0)

	if a0.Sign() <= 0 || a0.Cmp(q) >= 0 {
		return nil, Commitments{}, errors.New("대칭키 K가 허용 범위 [1, q-1]을 벗어남")
	}

	var a1 *big.Int
	var shareValues [3]*big.Int
	defer func() {
		zeroizeInt(a1)
		for i := range shareValues {
			zeroizeInt(shareValues[i])
		}
	}()

	// 모든 지분 s_i가 [1, q-1] 범위에 있도록 a1 샘플링
	for {
		var err error
		zeroizeInt(a1)
		for i := range shareValues {
			zeroizeInt(shareValues[i])
			shareValues[i] = nil
		}
		a1, err = randomScalar(q)
		if err != nil {
			return nil, Commitments{}, err
		}

		allNonZero := true
		for idx := 0; idx < 3; idx++ {
			id := big.NewInt(int64(idx + 1))
			si := new(big.Int).Mul(a1, id)
			si.Add(si, a0)
			si.Mod(si, q)
			if si.Sign() == 0 {
				zeroizeInt(si)
				allNonZero = false
				break
			}
			shareValues[idx] = si
		}
		if allNonZero {
			break
		}
	}

	c0x, c0y := scalarBaseMultZeroized(curve, a0)
	c1x, c1y := scalarBaseMultZeroized(curve, a1)

	c0Bytes := elliptic.MarshalCompressed(curve, c0x, c0y)
	c1Bytes := elliptic.MarshalCompressed(curve, c1x, c1y)
	if len(c0Bytes) != CommitmentSize || len(c1Bytes) != CommitmentSize {
		return nil, Commitments{}, errors.New("커밋먼트 압축 직렬화 크기 오류")
	}

	var comm Commitments
	copy(comm.C0[:], c0Bytes)
	copy(comm.C1[:], c1Bytes)

	shares := make([]Share, 3)
	var valBuf [ScalarSize]byte
	defer func() {
		clear(valBuf[:])
		runtime.KeepAlive(&valBuf)
	}()

	for idx := 0; idx < 3; idx++ {
		id := idx + 1
		role, _ := RoleForID(id)
		shareValues[idx].FillBytes(valBuf[:])
		shares[idx] = Share{
			Version: ShareVersion,
			ShareID: id,
			Role:    role,
			Value:   hex.EncodeToString(valBuf[:]),
		}
	}

	return shares, comm, nil
}

// Verify는 커밋먼트 C0, C1에 대해 s_i*G == C0 + i*C1 성립 여부를 검증한다. (SPEC 3.2.1)
func Verify(share Share, c0, c1 [CommitmentSize]byte) error {
	curve, q := p256Curve()

	s, err := parseShareScalar(share, q)
	if err != nil {
		return fmt.Errorf("지분 ID=%d 검증 실패: %w", share.ShareID, err)
	}
	defer zeroizeInt(s)

	c0x, c0y, c1x, c1y, err := unmarshalCommitments(curve, c0, c1)
	if err != nil {
		return fmt.Errorf("지분 ID=%d 검증 실패: %w", share.ShareID, err)
	}

	// 좌변 L = s_i * G
	lx, ly := scalarBaseMultZeroized(curve, s)

	// 우변 R = C0 + i * C1
	idBytes := big.NewInt(int64(share.ShareID)).Bytes()
	ic1x, ic1y := curve.ScalarMult(c1x, c1y, idBytes)
	rx, ry := curve.Add(c0x, c0y, ic1x, ic1y)

	if lx.Cmp(rx) != 0 || ly.Cmp(ry) != 0 {
		return fmt.Errorf("지분 ID=%d 커밋먼트 검증 실패 (위조 또는 불일치 지분)", share.ShareID)
	}

	return nil
}

// Combine은 서로 다른 2개의 지분을 각각 검증한 뒤 라그랑주 보간으로 대칭키 K를 복원한다. (SPEC 3.2.1)
func Combine(shareA, shareB Share, c0, c1 [CommitmentSize]byte) ([]byte, error) {
	if shareA.ShareID == shareB.ShareID {
		return nil, fmt.Errorf("중복된 지분 ID(%d)로는 복원할 수 없습니다", shareA.ShareID)
	}

	if err := Verify(shareA, c0, c1); err != nil {
		return nil, fmt.Errorf("첫 번째 지분 불량: %w", err)
	}
	if err := Verify(shareB, c0, c1); err != nil {
		return nil, fmt.Errorf("두 번째 지분 불량: %w", err)
	}

	curve, q := p256Curve()
	sA, err := parseShareScalar(shareA, q)
	if err != nil {
		return nil, err
	}
	defer zeroizeInt(sA)

	sB, err := parseShareScalar(shareB, q)
	if err != nil {
		return nil, err
	}
	defer zeroizeInt(sB)

	xA := big.NewInt(int64(shareA.ShareID))
	xB := big.NewInt(int64(shareB.ShareID))

	// lambdaA = (-xB) / (xA - xB) mod q
	lambdaA, err := lagrangeCoeffAtZero(xA, xB, q)
	if err != nil {
		return nil, err
	}
	// lambdaB = (-xA) / (xB - xA) mod q
	lambdaB, err := lagrangeCoeffAtZero(xB, xA, q)
	if err != nil {
		return nil, err
	}

	termA := new(big.Int).Mul(sA, lambdaA)
	termB := new(big.Int).Mul(sB, lambdaB)
	defer zeroizeInt(termA)
	defer zeroizeInt(termB)

	k := new(big.Int).Add(termA, termB)
	k.Mod(k, q)
	defer zeroizeInt(k)

	if k.Sign() <= 0 || k.Cmp(q) >= 0 {
		return nil, errors.New("복원된 대칭키가 허용 범위 [1, q-1]을 벗어남")
	}

	// 최종 무결성 확인: K*G == C0
	c0x, c0y, _, _, err := unmarshalCommitments(curve, c0, c1)
	if err != nil {
		return nil, err
	}
	kx, ky := scalarBaseMultZeroized(curve, k)
	if kx.Cmp(c0x) != 0 || ky.Cmp(c0y) != 0 {
		return nil, errors.New("복원된 대칭키의 최종 커밋먼트(K*G == C0) 검증 실패")
	}

	key := make([]byte, ScalarSize)
	k.FillBytes(key)
	return key, nil
}

// lagrangeCoeffAtZero는 x = 0에서의 라그랑주 계수 (-xOther) / (xSelf - xOther) mod q를 계산한다.
func lagrangeCoeffAtZero(xSelf, xOther, q *big.Int) (*big.Int, error) {
	num := new(big.Int).Neg(xOther)
	num.Mod(num, q)

	den := new(big.Int).Sub(xSelf, xOther)
	den.Mod(den, q)

	inv := new(big.Int).ModInverse(den, q)
	if inv == nil {
		return nil, errors.New("라그랑주 분모 역원 계산 실패")
	}

	coeff := new(big.Int).Mul(num, inv)
	coeff.Mod(coeff, q)
	return coeff, nil
}
