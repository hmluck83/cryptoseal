// Package audit는 Ed25519 키 관리, 개봉 유형 판별, 영수증,
// 해시 체인 투명성 로그를 담당한다. (SPEC 3.3)
package audit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// OpenType represents the automatically determined container opening policy type.
type OpenType string

const (
	// OpenNormal represents normal opening with shares {1, 2}.
	OpenNormal OpenType = "NORMAL"
	// OpenWaiver represents waiver opening with shares {1, 2} and --waiver.
	OpenWaiver OpenType = "WAIVER"
	// OpenException represents exception opening with shares {1, 3}.
	OpenException OpenType = "EXCEPTION"
)

const (
	// LogFileName is the filename of the append-only transparency log.
	LogFileName = "transparency.jsonl"
	// ZeroHash is the 64-zero prev_hash used for the first transparency log entry (seq == 1).
	ZeroHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

// OpenInput holds the share IDs, container ciphertext Merkle root, and waiver flag
// provided when opening a sealed container.
type OpenInput struct {
	ShareIDs [2]int
	HCipher  string
	Waiver   bool
}

// Record is the signed payload of a transparency log entry and opening receipt (SPEC 3.3.3).
type Record struct {
	Seq       int      `json:"seq"`
	Timestamp string   `json:"timestamp"`
	HCipher   string   `json:"h_cipher"`
	OpenType  OpenType `json:"open_type"`
	ShareIDs  [2]int   `json:"share_ids"`
	PrevHash  string   `json:"prev_hash"`
}

// LogEntry is a single entry in transparency.jsonl and receipt_<seq>_<OPEN_TYPE>.json (SPEC 3.3.3).
type LogEntry struct {
	Record     Record            `json:"record"`
	Signatures map[string]string `json:"signatures"`
	EntryHash  string            `json:"entry_hash"`
}

type entryHashPayload struct {
	Record     Record            `json:"record"`
	Signatures map[string]string `json:"signatures"`
}

// DeterminePolicy validates the share ID pair and waiver flag and returns the
// automatically determined OpenType. Any combination outside the 3 allowed rules
// in SPEC 3.3.2 is rejected immediately.
func DeterminePolicy(input OpenInput) (OpenType, error) {
	ids, err := normalizeShareIDs(input.ShareIDs)
	if err != nil {
		return "", err
	}

	switch ids {
	case [2]int{1, 2}:
		if input.Waiver {
			return OpenWaiver, nil
		}
		return OpenNormal, nil

	case [2]int{1, 3}:
		if input.Waiver {
			return "", errors.New("audit: share pair {1, 3} forbids --waiver")
		}
		return OpenException, nil

	default:
		return "", fmt.Errorf("audit: share pair {%d, %d} is not permitted for opening", ids[0], ids[1])
	}
}

// RecordOpen validates policy, verifies any existing transparency log, signs the record
// with Ed25519, writes the receipt JSON file (without overwriting), and appends the entry
// to <auditDir>/transparency.jsonl.
// It returns the created LogEntry and the receipt file path.
func RecordOpen(input OpenInput, keysDir, auditDir string) (*LogEntry, string, error) {
	openType, err := DeterminePolicy(input)
	if err != nil {
		return nil, "", err
	}
	if !isLowerHex(input.HCipher, 64) {
		return nil, "", errors.New("audit: h_cipher must be a 64-character lowercase hex string")
	}
	if auditDir == "" {
		return nil, "", errors.New("audit: audit directory must not be empty")
	}

	ids, err := normalizeShareIDs(input.ShareIDs)
	if err != nil {
		return nil, "", err
	}

	pubI, pubT, err := loadDistinctPublicKeys(keysDir)
	if err != nil {
		return nil, "", err
	}

	privI, err := LoadInvestigatorPrivateKey(keysDir)
	if err != nil {
		return nil, "", err
	}
	defer zeroize(privI)

	var privT ed25519.PrivateKey
	if openType == OpenException {
		privT, err = LoadThirdPartyPrivateKey(keysDir)
		if err != nil {
			return nil, "", err
		}
		defer zeroize(privT)
	}

	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		return nil, "", fmt.Errorf("audit: create audit directory %s: %w", auditDir, err)
	}

	logPath := filepath.Join(auditDir, LogFileName)
	nextSeq := 1
	prevHash := ZeroHash
	if _, statErr := os.Stat(logPath); statErr == nil {
		count, lastHash, verifyErr := verifyLogWithKeys(logPath, pubI, pubT)
		if verifyErr != nil {
			return nil, "", fmt.Errorf("audit: existing transparency log failed verification before append: %w", verifyErr)
		}
		nextSeq = count + 1
		prevHash = lastHash
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, "", fmt.Errorf("audit: stat transparency log %s: %w", logPath, statErr)
	}

	// Refuse if any receipt for nextSeq already exists (guards against log deletion/truncation).
	// Use os.ReadDir + prefix/suffix matching instead of filepath.Glob so '[' in auditDir cannot bypass/fail.
	existingReceipt, err := findExistingReceipt(auditDir, nextSeq)
	if err != nil {
		return nil, "", fmt.Errorf("audit: check existing receipts for seq %d: %w", nextSeq, err)
	}
	if existingReceipt != "" {
		return nil, "", fmt.Errorf("audit: receipt for seq %d already exists (refusing to overwrite): %s", nextSeq, existingReceipt)
	}

	record := Record{
		Seq:       nextSeq,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		HCipher:   input.HCipher,
		OpenType:  openType,
		ShareIDs:  ids,
		PrevHash:  prevHash,
	}

	recordBytes, err := json.Marshal(record)
	if err != nil {
		return nil, "", fmt.Errorf("audit: marshal record: %w", err)
	}

	sigI := ed25519.Sign(privI, recordBytes)
	if !ed25519.Verify(pubI, recordBytes, sigI) {
		return nil, "", errors.New("audit: investigator private key does not match investigator.pub")
	}
	signatures := map[string]string{
		"I": hex.EncodeToString(sigI),
	}
	if openType == OpenException {
		sigT := ed25519.Sign(privT, recordBytes)
		if !ed25519.Verify(pubT, recordBytes, sigT) {
			return nil, "", errors.New("audit: third-party private key does not match thirdparty.pub")
		}
		signatures["T"] = hex.EncodeToString(sigT)
	}

	entryHash, err := computeEntryHash(record, signatures)
	if err != nil {
		return nil, "", fmt.Errorf("audit: compute entry_hash: %w", err)
	}

	entry := &LogEntry{
		Record:     record,
		Signatures: signatures,
		EntryHash:  entryHash,
	}

	lineBytes, err := json.Marshal(entry)
	if err != nil {
		return nil, "", fmt.Errorf("audit: marshal log entry: %w", err)
	}
	lineBytes = append(lineBytes, '\n')

	receiptBytes, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("audit: marshal receipt: %w", err)
	}
	receiptBytes = append(receiptBytes, '\n')

	// Create receipt exclusively first; if appending to transparency.jsonl fails, remove the receipt.
	receiptName := fmt.Sprintf("receipt_%04d_%s.json", record.Seq, record.OpenType)
	receiptPath := filepath.Join(auditDir, receiptName)
	if err := writeFileExclusiveSync(receiptPath, receiptBytes, 0o644); err != nil {
		return nil, "", fmt.Errorf("audit: write receipt %s: %w", receiptPath, err)
	}

	if err := appendFile(logPath, lineBytes); err != nil {
		_ = os.Remove(receiptPath)
		return nil, "", fmt.Errorf("audit: append transparency log: %w", err)
	}

	return entry, receiptPath, nil
}

// VerifyLog verifies every line of the transparency log at logPath against the 5 rules
// in SPEC 3.3.4 using the Ed25519 public keys in keysDir.
// It returns the number of verified entries on success, or an error naming the failing seq.
func VerifyLog(logPath, keysDir string) (int, error) {
	pubI, pubT, err := loadDistinctPublicKeys(keysDir)
	if err != nil {
		return 0, err
	}

	count, _, err := verifyLogWithKeys(logPath, pubI, pubT)
	return count, err
}

func loadDistinctPublicKeys(keysDir string) (ed25519.PublicKey, ed25519.PublicKey, error) {
	pubI, err := LoadInvestigatorPublicKey(keysDir)
	if err != nil {
		return nil, nil, err
	}
	pubT, err := LoadThirdPartyPublicKey(keysDir)
	if err != nil {
		return nil, nil, err
	}
	if pubI.Equal(pubT) {
		return nil, nil, errors.New("audit: investigator.pub and thirdparty.pub must not be the same key")
	}
	return pubI, pubT, nil
}

func verifyLogWithKeys(logPath string, pubI, pubT ed25519.PublicKey) (int, string, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return 0, "", fmt.Errorf("audit: open transparency log %s: %w", logPath, err)
	}
	defer f.Close()

	reader := bufio.NewReader(f)
	expectedPrevHash := ZeroHash
	count := 0

	for {
		rawLine, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return 0, "", fmt.Errorf("audit: read transparency log at seq %d: %w", count+1, readErr)
		}
		if len(rawLine) == 0 && errors.Is(readErr, io.EOF) {
			break
		}
		// Require every entry to be terminated by '\n' (reject truncated/incomplete trailing line).
		if rawLine[len(rawLine)-1] != '\n' {
			return 0, "", fmt.Errorf("audit: seq %d: incomplete log line (missing trailing newline)", count+1)
		}

		line := rawLine[:len(rawLine)-1]
		count++
		seq := count

		// 1. JSON parsing, canonical serialization check & seq continuity
		var entry LogEntry
		if err := decodeStrictJSON(line, &entry); err != nil {
			return 0, "", fmt.Errorf("audit: seq %d: invalid JSON: %w", seq, err)
		}
		canonical, err := json.Marshal(&entry)
		if err != nil {
			return 0, "", fmt.Errorf("audit: seq %d: re-marshal entry: %w", seq, err)
		}
		if !bytes.Equal(line, canonical) {
			return 0, "", fmt.Errorf("audit: seq %d: non-canonical JSON serialization", seq)
		}
		if entry.Record.Seq != seq {
			return 0, "", fmt.Errorf("audit: seq %d: sequence mismatch (got %d)", seq, entry.Record.Seq)
		}
		if _, err := time.Parse(time.RFC3339, entry.Record.Timestamp); err != nil {
			return 0, "", fmt.Errorf("audit: seq %d: invalid RFC3339 timestamp: %w", seq, err)
		}
		if !isLowerHex(entry.Record.HCipher, 64) {
			return 0, "", fmt.Errorf("audit: seq %d: invalid h_cipher format", seq)
		}

		// 2. Hash chain connectivity
		if entry.Record.PrevHash != expectedPrevHash {
			return 0, "", fmt.Errorf("audit: seq %d: prev_hash mismatch (expected %s, got %s)", seq, expectedPrevHash, entry.Record.PrevHash)
		}

		// 3. entry_hash recalculation
		if !isLowerHex(entry.EntryHash, 64) {
			return 0, "", fmt.Errorf("audit: seq %d: invalid entry_hash format", seq)
		}
		computedHash, err := computeEntryHash(entry.Record, entry.Signatures)
		if err != nil {
			return 0, "", fmt.Errorf("audit: seq %d: recompute entry_hash: %w", seq, err)
		}
		if entry.EntryHash != computedHash {
			return 0, "", fmt.Errorf("audit: seq %d: entry_hash mismatch (expected %s, got %s)", seq, computedHash, entry.EntryHash)
		}

		// 4. OpenType share_ids and signature key set consistency
		if err := verifyEntryPolicy(&entry); err != nil {
			return 0, "", fmt.Errorf("audit: seq %d: %w", seq, err)
		}

		// 5. Ed25519 signature verification
		recordBytes, err := json.Marshal(entry.Record)
		if err != nil {
			return 0, "", fmt.Errorf("audit: seq %d: marshal record: %w", seq, err)
		}
		if err := verifySignature(pubI, recordBytes, entry.Signatures["I"], "I"); err != nil {
			return 0, "", fmt.Errorf("audit: seq %d: %w", seq, err)
		}
		if entry.Record.OpenType == OpenException {
			if err := verifySignature(pubT, recordBytes, entry.Signatures["T"], "T"); err != nil {
				return 0, "", fmt.Errorf("audit: seq %d: %w", seq, err)
			}
		}

		expectedPrevHash = entry.EntryHash

		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	if count == 0 {
		return 0, "", errors.New("audit: transparency log is empty")
	}

	return count, expectedPrevHash, nil
}

func normalizeShareIDs(ids [2]int) ([2]int, error) {
	a, b := ids[0], ids[1]
	if a < 1 || a > 3 || b < 1 || b > 3 {
		return [2]int{}, fmt.Errorf("audit: share IDs must be in {1, 2, 3} (got {%d, %d})", a, b)
	}
	if a == b {
		return [2]int{}, fmt.Errorf("audit: duplicate share ID %d", a)
	}
	if a > b {
		a, b = b, a
	}
	return [2]int{a, b}, nil
}

func computeEntryHash(record Record, signatures map[string]string) (string, error) {
	payloadBytes, err := json.Marshal(entryHashPayload{
		Record:     record,
		Signatures: signatures,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payloadBytes)
	return hex.EncodeToString(sum[:]), nil
}

func verifyEntryPolicy(entry *LogEntry) error {
	rec := entry.Record
	switch rec.OpenType {
	case OpenNormal, OpenWaiver:
		if rec.ShareIDs != [2]int{1, 2} {
			return fmt.Errorf("%s open requires share_ids [1, 2] (got %v)", rec.OpenType, rec.ShareIDs)
		}
		if len(entry.Signatures) != 1 || entry.Signatures["I"] == "" {
			return fmt.Errorf("%s open requires exactly signature I", rec.OpenType)
		}

	case OpenException:
		if rec.ShareIDs != [2]int{1, 3} {
			return fmt.Errorf("EXCEPTION open requires share_ids [1, 3] (got %v)", rec.ShareIDs)
		}
		if len(entry.Signatures) != 2 || entry.Signatures["I"] == "" || entry.Signatures["T"] == "" {
			return errors.New("EXCEPTION open requires both signatures I and T")
		}

	default:
		return fmt.Errorf("unknown open_type %q", rec.OpenType)
	}

	return nil
}

func verifySignature(pub ed25519.PublicKey, message []byte, sigHex, role string) error {
	if !isLowerHex(sigHex, ed25519.SignatureSize*2) {
		return fmt.Errorf("invalid signature format for %s", role)
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return fmt.Errorf("decode signature for %s: %w", role, err)
	}
	if !ed25519.Verify(pub, message, sig) {
		return fmt.Errorf("Ed25519 signature verification failed for %s", role)
	}
	return nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data after JSON object")
	}
	return nil
}

func isLowerHex(s string, expectedLen int) bool {
	if len(s) != expectedLen {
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

func findExistingReceipt(auditDir string, seq int) (string, error) {
	entries, err := os.ReadDir(auditDir)
	if err != nil {
		return "", err
	}
	prefix := fmt.Sprintf("receipt_%04d_", seq)
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".json") {
			return filepath.Join(auditDir, name), nil
		}
	}
	return "", nil
}

func appendFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	origSize := info.Size()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		if truncErr := os.Truncate(path, origSize); truncErr != nil {
			return fmt.Errorf("%w (rollback truncate failed: %v)", err, truncErr)
		}
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		if truncErr := os.Truncate(path, origSize); truncErr != nil {
			return fmt.Errorf("%w (rollback truncate failed: %v)", err, truncErr)
		}
		return err
	}
	return f.Close()
}

func writeFileExclusiveSync(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(path)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	cleanup = false
	return nil
}
