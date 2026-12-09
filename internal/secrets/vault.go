package secrets

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const vaultKeyAccount = "vault-key"

type vaultFile struct {
	Version int                   `json:"v"`
	Entries map[string]vaultEntry `json:"entries"`
}

type vaultEntry struct {
	Nonce  string `json:"n"`
	Cipher string `json:"c"`
}

// Vault stores application secrets encrypted with AES-GCM.
// The 32-byte key lives in the native store, not in the vault file.
type Vault struct {
	path string
	key  []byte
}

// OpenVault loads or creates the key in store, then opens path.
// If the file already exists and the key cannot be read, OpenVault fails
// instead of minting a new key that would orphan the ciphertext.
func OpenVault(ctx context.Context, path string, store Store) (*Vault, error) {
	if store == nil {
		return nil, ErrUnavailable
	}
	raw, err := store.Get(ctx, vaultKeyAccount)
	fileExists := false
	if st, statErr := os.Stat(path); statErr == nil && !st.IsDir() {
		fileExists = true
	}
	if err != nil || raw == "" {
		if fileExists {
			return nil, fmt.Errorf("coffre présent, clé native illisible")
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		encoded := hex.EncodeToString(key)
		if err := store.Put(ctx, vaultKeyAccount, encoded); err != nil {
			return nil, err
		}
		return &Vault{path: path, key: key}, nil
	}
	key, err := hex.DecodeString(raw)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("clé de coffre invalide")
	}
	return &Vault{path: path, key: key}, nil
}

// Put encrypts secret under account and writes the file atomically.
func (v *Vault) Put(account, secret string) error {
	if v == nil {
		return ErrUnavailable
	}
	if err := validateAccount(account); err != nil {
		return err
	}
	if secret == "" || account == vaultKeyAccount {
		return fmt.Errorf("secret refusé")
	}
	doc, err := v.load()
	if err != nil {
		return err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	gcm, err := v.aead()
	if err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, []byte(secret), []byte(account))
	doc.Entries[account] = vaultEntry{
		Nonce:  base64.StdEncoding.EncodeToString(nonce),
		Cipher: base64.StdEncoding.EncodeToString(ct),
	}
	return v.store(doc)
}

// Get decrypts account. The plaintext is returned to the caller and is not logged.
func (v *Vault) Get(account string) (string, error) {
	if v == nil {
		return "", ErrUnavailable
	}
	if err := validateAccount(account); err != nil {
		return "", err
	}
	doc, err := v.load()
	if err != nil {
		return "", err
	}
	entry, ok := doc.Entries[account]
	if !ok {
		return "", fmt.Errorf("secret absent")
	}
	nonce, err := base64.StdEncoding.DecodeString(entry.Nonce)
	if err != nil {
		return "", err
	}
	ct, err := base64.StdEncoding.DecodeString(entry.Cipher)
	if err != nil {
		return "", err
	}
	gcm, err := v.aead()
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(account))
	if err != nil {
		return "", fmt.Errorf("déchiffrement refusé")
	}
	return string(plain), nil
}

func (v *Vault) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(v.key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (v *Vault) load() (vaultFile, error) {
	doc := vaultFile{Version: 1, Entries: map[string]vaultEntry{}}
	b, err := os.ReadFile(v.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return doc, nil
		}
		return doc, err
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return doc, fmt.Errorf("coffre illisible")
	}
	if doc.Entries == nil {
		doc.Entries = map[string]vaultEntry{}
	}
	return doc, nil
}

func (v *Vault) store(doc vaultFile) error {
	doc.Version = 1
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(v.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(v.path), "vault-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, v.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
