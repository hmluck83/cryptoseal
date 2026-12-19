package vss

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// ShareVersion은 지분 JSON 스키마 버전이다. (SPEC 3.2.2)
	ShareVersion = 1

	// RoleInvestigator는 수사기관(ID 1) 역할 식별자다.
	RoleInvestigator = "I"
	// RoleSuspect는 피압수자(ID 2) 역할 식별자다.
	RoleSuspect = "S"
	// RoleThirdParty는 제3 보관 주체(ID 3) 역할 식별자다.
	RoleThirdParty = "T"
)

// Share는 지분 파일(share_{I,S,T}.json)의 JSON 스키마다. (SPEC 3.2.2)
type Share struct {
	Version   int    `json:"version"`
	ShareID   int    `json:"share_id"`
	Role      string `json:"role"`
	Value     string `json:"value"`
	HCipher   string `json:"h_cipher"`
	CreatedAt string `json:"created_at"`
}

// RoleForID는 주체 ID(1, 2, 3)에 대응하는 역할 문자열("I", "S", "T")을 반환한다.
func RoleForID(id int) (string, error) {
	switch id {
	case 1:
		return RoleInvestigator, nil
	case 2:
		return RoleSuspect, nil
	case 3:
		return RoleThirdParty, nil
	default:
		return "", fmt.Errorf("유효하지 않은 지분 ID: %d (허용 범위: 1..3)", id)
	}
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validateShareSchema(s Share) error {
	if s.Version != ShareVersion {
		return fmt.Errorf("지원하지 않는 지분 버전: got %d, want %d", s.Version, ShareVersion)
	}
	wantRole, err := RoleForID(s.ShareID)
	if err != nil {
		return err
	}
	if s.Role != wantRole {
		return fmt.Errorf("지분 ID(%d)와 역할(%q) 불일치 (기대값: %q)", s.ShareID, s.Role, wantRole)
	}
	if !isLowerHex64(s.Value) {
		return errors.New("지분 값 형식이 올바르지 않음 (64자 소문자 hex 필요)")
	}
	if !isLowerHex64(s.HCipher) {
		return errors.New("h_cipher 형식이 올바르지 않음 (64자 소문자 hex 필요)")
	}
	if _, err := time.Parse(time.RFC3339, s.CreatedAt); err != nil {
		return fmt.Errorf("created_at 형식이 올바르지 않음 (RFC3339 필요): %w", err)
	}
	return nil
}

// CheckContainerHash는 지분 파일의 h_cipher와 컨테이너 헤더의 HCipher가 일치하는지 확인한다. (SPEC 3.2.2)
func CheckContainerHash(share Share, hCipher [32]byte) error {
	want := hex.EncodeToString(hCipher[:])
	if share.HCipher != want {
		return fmt.Errorf("다른 컨테이너의 지분입니다 (지분 h_cipher=%s, 컨테이너 HCipher=%s)", share.HCipher, want)
	}
	return nil
}

// SaveShares는 ID {1, 2, 3} 지분 3개를 검증한 뒤 지정 디렉터리에 share_I.json, share_S.json, share_T.json으로 저장한다.
// 기존 지분 파일이 하나라도 존재하면 덮어쓰지 않고 오류를 반환한다.
func SaveShares(dir string, shares []Share) error {
	if len(shares) != 3 {
		return fmt.Errorf("지분 개수는 3개여야 합니다 (got %d)", len(shares))
	}

	seen := [4]bool{}
	serialized := make([][]byte, 3)
	paths := make([]string, 3)

	for i, s := range shares {
		if err := validateShareSchema(s); err != nil {
			return fmt.Errorf("지분[%d] 스키마 오류: %w", i, err)
		}
		if seen[s.ShareID] {
			return fmt.Errorf("중복된 지분 ID: %d", s.ShareID)
		}
		seen[s.ShareID] = true

		data, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			return fmt.Errorf("지분 %s 직렬화 실패: %w", s.Role, err)
		}
		serialized[i] = append(data, '\n')
		paths[i] = filepath.Join(dir, fmt.Sprintf("share_%s.json", s.Role))
	}

	// 쓰기 전 기존 파일 존재 여부 사전 확인
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("기존 지분 파일이 이미 존재합니다(덮어쓰기 금지): %s", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("지분 파일 경로 확인 실패(%s): %w", p, err)
		}
	}

	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("지분 출력 디렉터리 생성 실패: %w", err)
	}

	var created []string
	rollback := func() {
		for _, p := range created {
			_ = os.Remove(p)
		}
	}

	for i, p := range paths {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			rollback()
			return fmt.Errorf("지분 파일 %s 생성 실패: %w", p, err)
		}
		created = append(created, p)

		if _, err := f.Write(serialized[i]); err != nil {
			_ = f.Close()
			rollback()
			return fmt.Errorf("지분 파일 %s 기록 실패: %w", p, err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			rollback()
			return fmt.Errorf("지분 파일 %s 동기화 실패: %w", p, err)
		}
		if err := f.Close(); err != nil {
			rollback()
			return fmt.Errorf("지분 파일 %s 닫기 실패: %w", p, err)
		}
	}

	return nil
}

// LoadShare는 지분 JSON 파일을 읽어 스키마 유효성을 검증한다.
func LoadShare(path string) (Share, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Share{}, fmt.Errorf("지분 파일 읽기 실패: %w", err)
	}

	var s Share
	if err := json.Unmarshal(data, &s); err != nil {
		return Share{}, fmt.Errorf("지분 JSON 파싱 실패: %w", err)
	}

	if err := validateShareSchema(s); err != nil {
		return Share{}, err
	}

	return s, nil
}
