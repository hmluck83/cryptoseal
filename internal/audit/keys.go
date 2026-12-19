package audit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

const (
	// InvestigatorKeyFile is the filename for the investigator (I) Ed25519 private key.
	InvestigatorKeyFile = "investigator.key"
	// InvestigatorPubFile is the filename for the investigator (I) Ed25519 public key.
	InvestigatorPubFile = "investigator.pub"
	// ThirdPartyKeyFile is the filename for the third-party (T) Ed25519 private key.
	ThirdPartyKeyFile = "thirdparty.key"
	// ThirdPartyPubFile is the filename for the third-party (T) Ed25519 public key.
	ThirdPartyPubFile = "thirdparty.pub"
)

// InitKeys generates Ed25519 key pairs for the investigator (I) and third party (T)
// in dir. Private keys are written as PKCS#8 PEM (0600) and public keys as PKIX PEM (0644).
// If any target key file already exists and force is false, InitKeys returns an error
// without overwriting any files.
func InitKeys(dir string, force bool) error {
	if dir == "" {
		return errors.New("audit: keys directory must not be empty")
	}

	targets := []string{
		filepath.Join(dir, InvestigatorKeyFile),
		filepath.Join(dir, InvestigatorPubFile),
		filepath.Join(dir, ThirdPartyKeyFile),
		filepath.Join(dir, ThirdPartyPubFile),
	}

	if !force {
		for _, path := range targets {
			_, err := os.Lstat(path)
			if err == nil {
				return fmt.Errorf("audit: key file already exists (use --force to overwrite): %s", path)
			}
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("audit: stat key file %s: %w", path, err)
			}
		}
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("audit: create keys directory %s: %w", dir, err)
	}

	pubI, privI, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("audit: generate investigator key: %w", err)
	}
	defer zeroize(privI)

	pubT, privT, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("audit: generate third-party key: %w", err)
	}
	defer zeroize(privT)

	privIPEM, err := encodePrivateKeyPEM(privI)
	if err != nil {
		return fmt.Errorf("audit: encode investigator private key: %w", err)
	}
	defer zeroize(privIPEM)

	pubIPEM, err := encodePublicKeyPEM(pubI)
	if err != nil {
		return fmt.Errorf("audit: encode investigator public key: %w", err)
	}

	privTPEM, err := encodePrivateKeyPEM(privT)
	if err != nil {
		return fmt.Errorf("audit: encode third-party private key: %w", err)
	}
	defer zeroize(privTPEM)

	pubTPEM, err := encodePublicKeyPEM(pubT)
	if err != nil {
		return fmt.Errorf("audit: encode third-party public key: %w", err)
	}

	type fileSpec struct {
		path string
		data []byte
		perm os.FileMode
	}
	files := []fileSpec{
		{targets[0], privIPEM, 0o600},
		{targets[1], pubIPEM, 0o644},
		{targets[2], privTPEM, 0o600},
		{targets[3], pubTPEM, 0o644},
	}

	if !force {
		var created []string
		for _, f := range files {
			if err := writeKeyFileExclusive(f.path, f.data, f.perm); err != nil {
				for _, p := range created {
					_ = os.Remove(p)
				}
				return err
			}
			created = append(created, f.path)
		}
		return nil
	}

	// force == true: write all 4 temporary files first so I/O failures do not corrupt existing keys.
	tmpPaths := make([]string, 0, len(files))
	cleanupTmp := func() {
		for _, tp := range tmpPaths {
			_ = os.Remove(tp)
		}
	}

	for _, f := range files {
		tp, err := writeKeyTempFile(dir, f.data, f.perm)
		if err != nil {
			cleanupTmp()
			return err
		}
		tmpPaths = append(tmpPaths, tp)
	}

	for i, f := range files {
		if err := os.Rename(tmpPaths[i], f.path); err != nil {
			cleanupTmp()
			return fmt.Errorf("audit: replace key file %s: %w", f.path, err)
		}
	}

	return nil
}

// LoadPrivateKey reads a PKCS#8 PEM-encoded Ed25519 private key from path.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("audit: read private key %s: %w", path, err)
	}
	defer zeroize(data)

	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("audit: invalid private key PEM in %s", path)
	}
	defer zeroize(block.Bytes)

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("audit: parse PKCS#8 private key %s: %w", path, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("audit: key in %s is not Ed25519 private key", path)
	}
	return priv, nil
}

// LoadPublicKey reads a PKIX PEM-encoded Ed25519 public key from path.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("audit: read public key %s: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("audit: invalid public key PEM in %s", path)
	}

	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("audit: parse PKIX public key %s: %w", path, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("audit: key in %s is not Ed25519 public key", path)
	}
	return pub, nil
}

// LoadInvestigatorPrivateKey loads investigator.key from keysDir.
func LoadInvestigatorPrivateKey(keysDir string) (ed25519.PrivateKey, error) {
	return LoadPrivateKey(filepath.Join(keysDir, InvestigatorKeyFile))
}

// LoadInvestigatorPublicKey loads investigator.pub from keysDir.
func LoadInvestigatorPublicKey(keysDir string) (ed25519.PublicKey, error) {
	return LoadPublicKey(filepath.Join(keysDir, InvestigatorPubFile))
}

// LoadThirdPartyPrivateKey loads thirdparty.key from keysDir.
func LoadThirdPartyPrivateKey(keysDir string) (ed25519.PrivateKey, error) {
	return LoadPrivateKey(filepath.Join(keysDir, ThirdPartyKeyFile))
}

// LoadThirdPartyPublicKey loads thirdparty.pub from keysDir.
func LoadThirdPartyPublicKey(keysDir string) (ed25519.PublicKey, error) {
	return LoadPublicKey(filepath.Join(keysDir, ThirdPartyPubFile))
}

func encodePrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	defer zeroize(der)
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

func encodePublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}), nil
}

func writeKeyFileExclusive(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return fmt.Errorf("audit: open key file %s: %w", path, err)
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(path)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("audit: write key file %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("audit: sync key file %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("audit: close key file %s: %w", path, err)
	}
	cleanup = false
	return nil
}

func writeKeyTempFile(dir string, data []byte, perm os.FileMode) (string, error) {
	f, err := os.CreateTemp(dir, ".cryptoseal-key-*.tmp")
	if err != nil {
		return "", fmt.Errorf("audit: create temp key file: %w", err)
	}
	tmpPath := f.Name()

	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("audit: chmod temp key file %s: %w", tmpPath, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("audit: write temp key file %s: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("audit: sync temp key file %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("audit: close temp key file %s: %w", tmpPath, err)
	}
	cleanup = false
	return tmpPath, nil
}

func zeroize(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
