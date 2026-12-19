package audit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testHCipher = "9b1200000000000000000000000000000000000000000000000000000000abcd"

func TestInitKeys(t *testing.T) {
	keysDir := filepath.Join(t.TempDir(), "keys")

	if err := InitKeys("", false); err == nil {
		t.Fatal("expected error for empty keys dir")
	}

	if err := InitKeys(keysDir, false); err != nil {
		t.Fatalf("InitKeys initial failed: %v", err)
	}

	privI, err := LoadInvestigatorPrivateKey(keysDir)
	if err != nil {
		t.Fatalf("LoadInvestigatorPrivateKey: %v", err)
	}
	pubI, err := LoadInvestigatorPublicKey(keysDir)
	if err != nil {
		t.Fatalf("LoadInvestigatorPublicKey: %v", err)
	}
	msg := []byte("cryptoseal-test-message")
	if !ed25519.Verify(pubI, msg, ed25519.Sign(privI, msg)) {
		t.Fatal("investigator key pair sign/verify failed")
	}

	privT, err := LoadThirdPartyPrivateKey(keysDir)
	if err != nil {
		t.Fatalf("LoadThirdPartyPrivateKey: %v", err)
	}
	pubT, err := LoadThirdPartyPublicKey(keysDir)
	if err != nil {
		t.Fatalf("LoadThirdPartyPublicKey: %v", err)
	}
	if !ed25519.Verify(pubT, msg, ed25519.Sign(privT, msg)) {
		t.Fatal("third-party key pair sign/verify failed")
	}

	origPrivIBytes, err := os.ReadFile(filepath.Join(keysDir, InvestigatorKeyFile))
	if err != nil {
		t.Fatalf("read original investigator.key: %v", err)
	}

	if err := InitKeys(keysDir, false); err == nil {
		t.Fatal("expected error when re-running InitKeys without force")
	}
	afterRefusalBytes, err := os.ReadFile(filepath.Join(keysDir, InvestigatorKeyFile))
	if err != nil {
		t.Fatalf("read investigator.key after refusal: %v", err)
	}
	if !bytes.Equal(origPrivIBytes, afterRefusalBytes) {
		t.Fatal("existing key file was modified despite force=false")
	}

	if err := InitKeys(keysDir, true); err != nil {
		t.Fatalf("InitKeys with force=true failed: %v", err)
	}
	newPrivIBytes, err := os.ReadFile(filepath.Join(keysDir, InvestigatorKeyFile))
	if err != nil {
		t.Fatalf("read overwritten investigator.key: %v", err)
	}
	if bytes.Equal(origPrivIBytes, newPrivIBytes) {
		t.Fatal("expected new key material after force=true overwrite")
	}

	newPrivI, err := LoadInvestigatorPrivateKey(keysDir)
	if err != nil {
		t.Fatalf("LoadInvestigatorPrivateKey after overwrite: %v", err)
	}
	newPubI, err := LoadInvestigatorPublicKey(keysDir)
	if err != nil {
		t.Fatalf("LoadInvestigatorPublicKey after overwrite: %v", err)
	}
	if !ed25519.Verify(newPubI, msg, ed25519.Sign(newPrivI, msg)) {
		t.Fatal("overwritten investigator key pair sign/verify failed")
	}
}

func TestInitKeysPartialExistsRefused(t *testing.T) {
	keysDir := filepath.Join(t.TempDir(), "partial")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	sentinel := []byte("do-not-overwrite")
	target := filepath.Join(keysDir, ThirdPartyPubFile)
	if err := os.WriteFile(target, sentinel, 0o644); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	if err := InitKeys(keysDir, false); err == nil {
		t.Fatal("expected error when any single key file already exists")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read sentinel: %v", err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Fatal("existing file was modified")
	}
}

func TestLoadKeyErrors(t *testing.T) {
	dir := t.TempDir()
	badPEM := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatalf("write bad pem: %v", err)
	}
	if _, err := LoadPrivateKey(badPEM); err == nil {
		t.Fatal("expected error loading invalid private key PEM")
	}
	if _, err := LoadPublicKey(badPEM); err == nil {
		t.Fatal("expected error loading invalid public key PEM")
	}
}

func TestDeterminePolicy(t *testing.T) {
	validCases := []struct {
		name string
		in   OpenInput
		want OpenType
	}{
		{
			name: "NORMAL {1,2}",
			in:   OpenInput{ShareIDs: [2]int{1, 2}},
			want: OpenNormal,
		},
		{
			name: "NORMAL {2,1} reversed order",
			in:   OpenInput{ShareIDs: [2]int{2, 1}},
			want: OpenNormal,
		},
		{
			name: "WAIVER {1,2}",
			in:   OpenInput{ShareIDs: [2]int{1, 2}, Waiver: true},
			want: OpenWaiver,
		},
		{
			name: "WAIVER {2,1} reversed order",
			in:   OpenInput{ShareIDs: [2]int{2, 1}, Waiver: true},
			want: OpenWaiver,
		},
		{
			name: "EXCEPTION {1,3}",
			in:   OpenInput{ShareIDs: [2]int{1, 3}},
			want: OpenException,
		},
		{
			name: "EXCEPTION {3,1} reversed order",
			in:   OpenInput{ShareIDs: [2]int{3, 1}},
			want: OpenException,
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DeterminePolicy(tc.in)
			if err != nil {
				t.Fatalf("DeterminePolicy(%+v) unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("DeterminePolicy = %q, want %q", got, tc.want)
			}
		})
	}

	invalidCases := []struct {
		name string
		in   OpenInput
	}{
		{name: "forbidden pair {2,3}", in: OpenInput{ShareIDs: [2]int{2, 3}}},
		{name: "forbidden pair {3,2} with waiver", in: OpenInput{ShareIDs: [2]int{3, 2}, Waiver: true}},
		{name: "prohibited waiver with {1,3}", in: OpenInput{ShareIDs: [2]int{1, 3}, Waiver: true}},
		{name: "duplicate share {1,1}", in: OpenInput{ShareIDs: [2]int{1, 1}}},
		{name: "duplicate share {2,2}", in: OpenInput{ShareIDs: [2]int{2, 2}}},
		{name: "out-of-range share {0,1}", in: OpenInput{ShareIDs: [2]int{0, 1}}},
		{name: "out-of-range share {1,4}", in: OpenInput{ShareIDs: [2]int{1, 4}}},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := DeterminePolicy(tc.in); err == nil {
				t.Fatalf("expected error for %s, got %q", tc.name, got)
			}
		})
	}
}

func setupThreeEntryLog(t *testing.T) (keysDir, auditDir, logPath string, entries []*LogEntry, receiptPaths []string) {
	t.Helper()

	base := t.TempDir()
	keysDir = filepath.Join(base, "keys")
	auditDir = filepath.Join(base, "audit")
	if err := InitKeys(keysDir, false); err != nil {
		t.Fatalf("InitKeys: %v", err)
	}

	inputs := []OpenInput{
		{ShareIDs: [2]int{2, 1}, HCipher: testHCipher},               // NORMAL
		{ShareIDs: [2]int{1, 2}, HCipher: testHCipher, Waiver: true}, // WAIVER
		{ShareIDs: [2]int{3, 1}, HCipher: testHCipher},               // EXCEPTION
	}

	for _, in := range inputs {
		entry, receiptPath, err := RecordOpen(in, keysDir, auditDir)
		if err != nil {
			t.Fatalf("RecordOpen(%+v): %v", in, err)
		}
		entries = append(entries, entry)
		receiptPaths = append(receiptPaths, receiptPath)
	}

	logPath = filepath.Join(auditDir, LogFileName)
	return keysDir, auditDir, logPath, entries, receiptPaths
}

func TestRecordOpenAndVerifyLog(t *testing.T) {
	keysDir, auditDir, logPath, entries, receiptPaths := setupThreeEntryLog(t)

	if entries[0].Record.Seq != 1 || entries[0].Record.OpenType != OpenNormal {
		t.Fatalf("unexpected entry 1: %+v", entries[0])
	}
	if entries[0].Record.ShareIDs != [2]int{1, 2} {
		t.Fatalf("entry 1 share_ids not normalized: %v", entries[0].Record.ShareIDs)
	}
	if entries[0].Record.PrevHash != ZeroHash {
		t.Fatalf("entry 1 prev_hash = %s, want ZeroHash", entries[0].Record.PrevHash)
	}
	if len(entries[0].Signatures) != 1 || entries[0].Signatures["I"] == "" {
		t.Fatalf("entry 1 signatures = %v, want only I", entries[0].Signatures)
	}

	if entries[1].Record.Seq != 2 || entries[1].Record.OpenType != OpenWaiver {
		t.Fatalf("unexpected entry 2: %+v", entries[1])
	}
	if entries[1].Record.PrevHash != entries[0].EntryHash {
		t.Fatalf("entry 2 prev_hash mismatch")
	}
	if len(entries[1].Signatures) != 1 || entries[1].Signatures["I"] == "" {
		t.Fatalf("entry 2 signatures = %v, want only I", entries[1].Signatures)
	}

	if entries[2].Record.Seq != 3 || entries[2].Record.OpenType != OpenException {
		t.Fatalf("unexpected entry 3: %+v", entries[2])
	}
	if entries[2].Record.ShareIDs != [2]int{1, 3} {
		t.Fatalf("entry 3 share_ids not normalized: %v", entries[2].Record.ShareIDs)
	}
	if entries[2].Record.PrevHash != entries[1].EntryHash {
		t.Fatalf("entry 3 prev_hash mismatch")
	}
	if len(entries[2].Signatures) != 2 || entries[2].Signatures["I"] == "" || entries[2].Signatures["T"] == "" {
		t.Fatalf("entry 3 signatures = %v, want I and T", entries[2].Signatures)
	}

	wantReceiptNames := []string{
		"receipt_0001_NORMAL.json",
		"receipt_0002_WAIVER.json",
		"receipt_0003_EXCEPTION.json",
	}
	for i, wantName := range wantReceiptNames {
		wantPath := filepath.Join(auditDir, wantName)
		if receiptPaths[i] != wantPath {
			t.Fatalf("receipt[%d] path = %s, want %s", i, receiptPaths[i], wantPath)
		}
		raw, err := os.ReadFile(receiptPaths[i])
		if err != nil {
			t.Fatalf("read receipt %s: %v", receiptPaths[i], err)
		}
		if !bytes.Contains(raw, []byte("\n  \"record\":")) {
			t.Fatalf("receipt %s is not indented JSON", receiptPaths[i])
		}
		var decoded LogEntry
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("unmarshal receipt %s: %v", receiptPaths[i], err)
		}
		if decoded.EntryHash != entries[i].EntryHash {
			t.Fatalf("receipt %s entry_hash mismatch", receiptPaths[i])
		}
	}

	count, err := VerifyLog(logPath, keysDir)
	if err != nil {
		t.Fatalf("VerifyLog failed: %v", err)
	}
	if count != 3 {
		t.Fatalf("VerifyLog count = %d, want 3", count)
	}

	if _, _, err := RecordOpen(OpenInput{
		ShareIDs: [2]int{1, 2},
		HCipher:  "not-hex",
	}, keysDir, auditDir); err == nil {
		t.Fatal("expected error for invalid h_cipher")
	}
}

func TestVerifyLogTampering(t *testing.T) {
	keysDir, _, origLogPath, _, _ := setupThreeEntryLog(t)

	readEntries := func(t *testing.T) []LogEntry {
		t.Helper()
		raw, err := os.ReadFile(origLogPath)
		if err != nil {
			t.Fatalf("read orig log: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		out := make([]LogEntry, 0, len(lines))
		for _, line := range lines {
			var e LogEntry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatalf("unmarshal line: %v", err)
			}
			out = append(out, e)
		}
		return out
	}

	writeEntries := func(t *testing.T, entries []LogEntry) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), LogFileName)
		var buf bytes.Buffer
		for _, e := range entries {
			b, err := json.Marshal(e)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			buf.Write(b)
			buf.WriteByte('\n')
		}
		if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
			t.Fatalf("write tampered log: %v", err)
		}
		return p
	}

	flipFirstHexChar := func(s string) string {
		if s[0] == '0' {
			return "1" + s[1:]
		}
		return "0" + s[1:]
	}

	t.Run("field modified directly", func(t *testing.T) {
		entries := readEntries(t)
		entries[0].Record.OpenType = OpenWaiver
		p := writeEntries(t, entries)
		_, err := VerifyLog(p, keysDir)
		if err == nil || !strings.Contains(err.Error(), "seq 1") {
			t.Fatalf("expected seq 1 error, got: %v", err)
		}
	})

	t.Run("field modified with recomputed hash chain fails signature", func(t *testing.T) {
		entries := readEntries(t)
		entries[0].Record.OpenType = OpenWaiver
		entries[0].EntryHash, _ = computeEntryHash(entries[0].Record, entries[0].Signatures)
		entries[1].Record.PrevHash = entries[0].EntryHash
		entries[1].EntryHash, _ = computeEntryHash(entries[1].Record, entries[1].Signatures)
		entries[2].Record.PrevHash = entries[1].EntryHash
		entries[2].EntryHash, _ = computeEntryHash(entries[2].Record, entries[2].Signatures)
		p := writeEntries(t, entries)
		_, err := VerifyLog(p, keysDir)
		if err == nil || !strings.Contains(err.Error(), "seq 1") || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected seq 1 signature error, got: %v", err)
		}
	})

	t.Run("middle line deleted", func(t *testing.T) {
		entries := readEntries(t)
		tampered := []LogEntry{entries[0], entries[2]}
		p := writeEntries(t, tampered)
		_, err := VerifyLog(p, keysDir)
		if err == nil || !strings.Contains(err.Error(), "seq 2") {
			t.Fatalf("expected seq 2 error after deleting middle line, got: %v", err)
		}
	})

	t.Run("signature forged", func(t *testing.T) {
		entries := readEntries(t)
		entries[1].Signatures["I"] = flipFirstHexChar(entries[1].Signatures["I"])
		entries[1].EntryHash, _ = computeEntryHash(entries[1].Record, entries[1].Signatures)
		entries[2].Record.PrevHash = entries[1].EntryHash
		entries[2].EntryHash, _ = computeEntryHash(entries[2].Record, entries[2].Signatures)
		p := writeEntries(t, entries)
		_, err := VerifyLog(p, keysDir)
		if err == nil || !strings.Contains(err.Error(), "seq 2") || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected seq 2 signature error, got: %v", err)
		}
	})

	t.Run("entry_hash tampered", func(t *testing.T) {
		entries := readEntries(t)
		entries[1].EntryHash = flipFirstHexChar(entries[1].EntryHash)
		p := writeEntries(t, entries)
		_, err := VerifyLog(p, keysDir)
		if err == nil || !strings.Contains(err.Error(), "seq 2") || !strings.Contains(err.Error(), "entry_hash") {
			t.Fatalf("expected seq 2 entry_hash error, got: %v", err)
		}
	})

	t.Run("EXCEPTION missing T signature", func(t *testing.T) {
		entries := readEntries(t)
		delete(entries[2].Signatures, "T")
		entries[2].EntryHash, _ = computeEntryHash(entries[2].Record, entries[2].Signatures)
		p := writeEntries(t, entries)
		_, err := VerifyLog(p, keysDir)
		if err == nil || !strings.Contains(err.Error(), "seq 3") {
			t.Fatalf("expected seq 3 error when T signature is missing, got: %v", err)
		}
	})

	t.Run("EXCEPTION forged T signature", func(t *testing.T) {
		entries := readEntries(t)
		entries[2].Signatures["T"] = flipFirstHexChar(entries[2].Signatures["T"])
		entries[2].EntryHash, _ = computeEntryHash(entries[2].Record, entries[2].Signatures)
		p := writeEntries(t, entries)
		_, err := VerifyLog(p, keysDir)
		if err == nil || !strings.Contains(err.Error(), "seq 3") || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected seq 3 T signature error, got: %v", err)
		}
	})

	t.Run("wrong public keys directory", func(t *testing.T) {
		otherKeys := filepath.Join(t.TempDir(), "other-keys")
		if err := InitKeys(otherKeys, false); err != nil {
			t.Fatalf("InitKeys other: %v", err)
		}
		_, err := VerifyLog(origLogPath, otherKeys)
		if err == nil || !strings.Contains(err.Error(), "seq 1") {
			t.Fatalf("expected seq 1 error with mismatched public keys, got: %v", err)
		}
	})

	t.Run("empty log file", func(t *testing.T) {
		emptyLog := filepath.Join(t.TempDir(), LogFileName)
		if err := os.WriteFile(emptyLog, nil, 0o644); err != nil {
			t.Fatalf("write empty log: %v", err)
		}
		if _, err := VerifyLog(emptyLog, keysDir); err == nil {
			t.Fatal("expected error for empty transparency log")
		}
	})

	t.Run("malformed JSON line", func(t *testing.T) {
		badLog := filepath.Join(t.TempDir(), LogFileName)
		if err := os.WriteFile(badLog, []byte("{not-json}\n"), 0o644); err != nil {
			t.Fatalf("write bad log: %v", err)
		}
		_, err := VerifyLog(badLog, keysDir)
		if err == nil || !strings.Contains(err.Error(), "seq 1") {
			t.Fatalf("expected seq 1 JSON error, got: %v", err)
		}
	})
}

func TestPhase2ReviewRegressions(t *testing.T) {
	t.Run("M1 non-canonical JSON mutations", func(t *testing.T) {
		cases := []struct {
			name string
			old  string
			new  string
		}{
			{"share_ids extra element", `"share_ids":[1,2]`, `"share_ids":[1,2,3]`},
			{"duplicate open_type", `"open_type":"NORMAL"`, `"open_type":"WAIVER","open_type":"NORMAL"`},
			{"case-insensitive key", `"seq":1`, `"SEQ":1`},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				base := t.TempDir()
				keysDir := filepath.Join(base, "keys")
				auditDir := filepath.Join(base, "audit")
				if err := InitKeys(keysDir, false); err != nil {
					t.Fatal(err)
				}
				if _, _, err := RecordOpen(OpenInput{
					ShareIDs: [2]int{1, 2},
					HCipher:  testHCipher,
				}, keysDir, auditDir); err != nil {
					t.Fatal(err)
				}

				logPath := filepath.Join(auditDir, LogFileName)
				raw, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatal(err)
				}
				mutated := strings.Replace(string(raw), tc.old, tc.new, 1)
				if mutated == string(raw) {
					t.Fatalf("test setup failed: %q not found", tc.old)
				}
				if err := os.WriteFile(logPath, []byte(mutated), 0o644); err != nil {
					t.Fatal(err)
				}
				if _, err := VerifyLog(logPath, keysDir); err == nil {
					t.Fatalf("VerifyLog accepted mutated log (%s)", tc.name)
				}
			})
		}
	})

	t.Run("M2 refuse append to tampered log or rotated keys", func(t *testing.T) {
		base := t.TempDir()
		keysDir := filepath.Join(base, "keys")
		auditDir := filepath.Join(base, "audit")
		if err := InitKeys(keysDir, false); err != nil {
			t.Fatal(err)
		}
		in := OpenInput{ShareIDs: [2]int{1, 2}, HCipher: testHCipher}
		if _, _, err := RecordOpen(in, keysDir, auditDir); err != nil {
			t.Fatal(err)
		}

		logPath := filepath.Join(auditDir, LogFileName)
		raw, _ := os.ReadFile(logPath)
		tampered := bytes.Replace(raw, []byte(`"NORMAL"`), []byte(`"WAIVER"`), 1)
		if err := os.WriteFile(logPath, tampered, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := RecordOpen(in, keysDir, auditDir); err == nil {
			t.Fatal("RecordOpen appended to a tampered log")
		}

		if err := os.WriteFile(logPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := InitKeys(keysDir, true); err != nil {
			t.Fatal(err)
		}
		if _, _, err := RecordOpen(in, keysDir, auditDir); err == nil {
			t.Fatal("RecordOpen appended after keys were rotated")
		}
	})

	t.Run("M3 missing trailing newline rejected", func(t *testing.T) {
		base := t.TempDir()
		keysDir := filepath.Join(base, "keys")
		auditDir := filepath.Join(base, "audit")
		if err := InitKeys(keysDir, false); err != nil {
			t.Fatal(err)
		}
		in := OpenInput{ShareIDs: [2]int{1, 2}, HCipher: testHCipher}
		if _, _, err := RecordOpen(in, keysDir, auditDir); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(auditDir, LogFileName)
		raw, _ := os.ReadFile(logPath)
		noNL := bytes.TrimRight(raw, "\n")
		if err := os.WriteFile(logPath, noNL, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyLog(logPath, keysDir); err == nil {
			t.Fatal("VerifyLog accepted log without trailing newline")
		}
		if _, _, err := RecordOpen(in, keysDir, auditDir); err == nil {
			t.Fatal("RecordOpen accepted log without trailing newline")
		}
	})

	t.Run("M4 existing receipt preserved after log deletion", func(t *testing.T) {
		base := t.TempDir()
		keysDir := filepath.Join(base, "keys")
		auditDir := filepath.Join(base, "audit")
		if err := InitKeys(keysDir, false); err != nil {
			t.Fatal(err)
		}
		in := OpenInput{ShareIDs: [2]int{1, 2}, HCipher: testHCipher}
		_, rp, err := RecordOpen(in, keysDir, auditDir)
		if err != nil {
			t.Fatal(err)
		}
		origReceipt, _ := os.ReadFile(rp)

		if err := os.Remove(filepath.Join(auditDir, LogFileName)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := RecordOpen(OpenInput{
			ShareIDs: [2]int{1, 2},
			HCipher:  testHCipher,
			Waiver:   true,
		}, keysDir, auditDir); err == nil {
			t.Fatal("RecordOpen succeeded when receipt for seq 1 already existed")
		}
		afterReceipt, _ := os.ReadFile(rp)
		if !bytes.Equal(origReceipt, afterReceipt) {
			t.Fatal("existing receipt was modified")
		}
	})

	t.Run("n1 identical I and T public keys rejected", func(t *testing.T) {
		base := t.TempDir()
		keysDir := filepath.Join(base, "keys")
		auditDir := filepath.Join(base, "audit")
		if err := InitKeys(keysDir, false); err != nil {
			t.Fatal(err)
		}
		pubI, _ := os.ReadFile(filepath.Join(keysDir, InvestigatorPubFile))
		if err := os.WriteFile(filepath.Join(keysDir, ThirdPartyPubFile), pubI, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := RecordOpen(OpenInput{
			ShareIDs: [2]int{1, 2},
			HCipher:  testHCipher,
		}, keysDir, auditDir); err == nil {
			t.Fatal("RecordOpen accepted identical I and T public keys")
		}
	})

	t.Run("bracket directory name preserves receipt collision guard", func(t *testing.T) {
		base := t.TempDir()
		keysDir := filepath.Join(base, "keys")
		auditDir := filepath.Join(base, "case[01]")
		if err := InitKeys(keysDir, false); err != nil {
			t.Fatal(err)
		}
		in := OpenInput{ShareIDs: [2]int{1, 2}, HCipher: testHCipher}
		if _, _, err := RecordOpen(in, keysDir, auditDir); err != nil {
			t.Fatalf("first RecordOpen in bracket dir failed: %v", err)
		}
		if err := os.Remove(filepath.Join(auditDir, LogFileName)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := RecordOpen(OpenInput{
			ShareIDs: [2]int{1, 2},
			HCipher:  testHCipher,
			Waiver:   true,
		}, keysDir, auditDir); err == nil {
			t.Fatal("RecordOpen bypassed receipt collision guard in bracket dir")
		}
	})
}
