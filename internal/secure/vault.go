package secure

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Vault stores credentials encrypted with Windows DPAPI. The ciphertext is
// bound to the current Windows user and cannot be decrypted by another user.
type Vault struct {
	mu   sync.Mutex
	path string
}

type vaultFile struct {
	Version int               `json:"version"`
	Items   map[string][]byte `json:"items"`
}

func OpenVault(path string) (*Vault, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("凭据库路径不能为空")
	}
	return &Vault{path: path}, nil
}

func validCredentialID(id string) bool {
	return id != "" && len(id) <= 128 && strings.TrimSpace(id) == id && !strings.ContainsAny(id, "\\\x00")
}

func (v *Vault) read() (vaultFile, error) {
	f := vaultFile{Version: 1, Items: map[string][]byte{}}
	b, err := os.ReadFile(v.path)
	if os.IsNotExist(err) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	if err = json.Unmarshal(b, &f); err != nil {
		return f, fmt.Errorf("读取凭据库失败：%w", err)
	}
	if f.Version != 1 || f.Items == nil {
		return f, errors.New("凭据库版本或内容无效")
	}
	return f, nil
}

func (v *Vault) write(f vaultFile) error {
	if err := os.MkdirAll(filepath.Dir(v.path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp := v.path + ".tmp"
	if err = os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	if err = os.Rename(tmp, v.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (v *Vault) Set(id, secret string) error {
	if !validCredentialID(id) {
		return errors.New("凭据 ID 无效")
	}
	if secret == "" {
		return errors.New("凭据不能为空")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	cipher, err := Protect([]byte(secret))
	if err != nil {
		return err
	}
	f, err := v.read()
	if err != nil {
		return err
	}
	f.Items[id] = cipher
	return v.write(f)
}

func (v *Vault) Get(id string) (string, error) {
	if !validCredentialID(id) {
		return "", errors.New("凭据 ID 无效")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	f, err := v.read()
	if err != nil {
		return "", err
	}
	cipher, ok := f.Items[id]
	if !ok {
		return "", os.ErrNotExist
	}
	plain, err := Unprotect(cipher)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (v *Vault) Has(id string) (bool, error) {
	if !validCredentialID(id) {
		return false, errors.New("凭据 ID 无效")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	f, err := v.read()
	if err != nil {
		return false, err
	}
	_, ok := f.Items[id]
	return ok, nil
}

func (v *Vault) Delete(id string) error {
	if !validCredentialID(id) {
		return errors.New("凭据 ID 无效")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	f, err := v.read()
	if err != nil {
		return err
	}
	delete(f.Items, id)
	return v.write(f)
}
