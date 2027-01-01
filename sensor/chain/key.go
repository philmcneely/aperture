// Package chain implements the sensor-side append-only hash ledger for
// redacted record digests and metadata-only enforcement decisions, plus
// direct signed shipping to the standalone append-only collector.
//
// Privacy: local records are hashed/anchored by digest only (never duplicated
// to the collector), and enforcement decisions contain class/rule/host
// metadata only — never prompts, commands, or secrets. The sensor signing
// seed stays in a mode-0600 file; only signatures/public keys leave the host.
package chain

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
)

const (
	SeedFileEnv = "APERTURE_SENSOR_CHAIN_SEED_FILE"
	// DefaultSeedName is the private chain signing seed under the sensor state dir.
	DefaultSeedName = "chain-signing.seed"
	// DefaultPublicName is the matching raw ML-DSA-65 public key file.
	DefaultPublicName = "chain-signing.pub"
)

// Key is the sensor's ML-DSA-65 record-chain signing key.
type Key struct {
	pair        *apcrypto.SignKeyPair
	PublicKey   []byte
	Fingerprint string
}

// KeyFingerprint returns the first 16 hex chars of SHA-256(public key),
// matching the server/collector fingerprint convention.
func KeyFingerprint(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])[:16]
}

// GenerateKey creates a fresh ML-DSA-65 sensor chain signing key.
func GenerateKey() (*Key, error) {
	pair, err := apcrypto.GenerateSignKey(apcrypto.MLDSA65)
	if err != nil {
		return nil, err
	}
	pub := append([]byte(nil), pair.PublicBytes()...)
	return &Key{pair: pair, PublicKey: pub, Fingerprint: KeyFingerprint(pub)}, nil
}

// ResolveSeedPath applies the seed-file env override or the state-dir default.
func ResolveSeedPath(stateDir string) string {
	if override := strings.TrimSpace(os.Getenv(SeedFileEnv)); override != "" {
		return override
	}
	return filepath.Join(stateDir, DefaultSeedName)
}

// LoadKeyFile reads a base64 32-byte ML-DSA-65 seed file. Symlinks,
// non-regular files and group/other permission bits are refused.
func LoadKeyFile(path string) (*Key, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("chain signing seed: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("chain signing seed must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("chain signing seed must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("chain signing seed permissions must be 0600 (or stricter)")
	}
	if info.Size() > 512 {
		return nil, fmt.Errorf("chain signing seed file is too large")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read chain signing seed: %w", err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != 32 {
		return nil, fmt.Errorf("chain signing seed file must contain base64 of a 32-byte ML-DSA-65 seed")
	}
	pair, err := apcrypto.GenerateSignKeyFromSeed(apcrypto.MLDSA65, seed)
	if err != nil {
		return nil, err
	}
	pub := append([]byte(nil), pair.PublicBytes()...)
	return &Key{pair: pair, PublicKey: pub, Fingerprint: KeyFingerprint(pub)}, nil
}

// LoadPublicKeysFile reads a pinned ML-DSA-65 public-key set file for key
// rotation windows: one or more raw 1952-byte concatenated keys, or base64
// key lines/tokens (comments starting with # allowed). Duplicate fingerprints
// are removed while order is preserved.
func LoadPublicKeysFile(path string) ([][]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("public key file must be a regular non-symlink file")
	}
	if info.Size() > 256*1024 {
		return nil, fmt.Errorf("public key file is too large")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	var keys [][]byte
	if len(raw) >= 1952 && len(raw)%1952 == 0 {
		for offset := 0; offset < len(raw); offset += 1952 {
			keys = append(keys, append([]byte(nil), raw[offset:offset+1952]...))
		}
	} else {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			for _, token := range strings.FieldsFunc(line, func(r rune) bool {
				return r == ' ' || r == '\t' || r == ','
			}) {
				token = strings.TrimSpace(token)
				if token == "" {
					continue
				}
				decoded, err := base64.StdEncoding.DecodeString(token)
				if err != nil || len(decoded) != 1952 {
					return nil, fmt.Errorf("public key must be a raw 1952-byte ML-DSA-65 key or base64 text (one or more keys)")
				}
				keys = append(keys, decoded)
			}
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("public key file contains no ML-DSA-65 keys")
	}
	seen := map[string]bool{}
	out := make([][]byte, 0, len(keys))
	for _, key := range keys {
		fp := KeyFingerprint(key)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, key)
	}
	return out, nil
}

// LoadPublicKeyFile reads a single raw 1952-byte ML-DSA-65 public key or its
// base64 text.
func LoadPublicKeyFile(path string) ([]byte, error) {
	keys, err := LoadPublicKeysFile(path)
	if err != nil {
		return nil, err
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("public key file must contain exactly one ML-DSA-65 key")
	}
	return keys[0], nil
}

// WriteKeyPair writes a new signing seed (base64, 0600) and raw public key
// (0600) without overwriting existing paths.
func WriteKeyPair(seedPath, pubPath string) (*Key, error) {
	if strings.TrimSpace(seedPath) == "" || strings.TrimSpace(pubPath) == "" {
		return nil, fmt.Errorf("chain keygen: seed and public-key paths are required")
	}
	key, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	for _, p := range []string{seedPath, pubPath} {
		if _, err := os.Lstat(p); err == nil {
			return nil, fmt.Errorf("chain keygen: refusing to overwrite %s", p)
		}
	}
	// Access the seed once through the pair (never stored in Key).
	seed := key.pair.PrivateSeed()
	for _, p := range []string{seedPath, pubPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(seedPath, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(pubPath, key.PublicKey, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// Sign signs message with deterministic ML-DSA-65.
func (k *Key) Sign(message []byte) ([]byte, error) {
	if k == nil || k.pair == nil {
		return nil, fmt.Errorf("chain signing key unavailable")
	}
	return k.pair.Sign(message)
}
