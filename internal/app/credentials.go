package app

import (
	"errors"
	"fmt"
	"os"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

// CredentialStore is the minimal secret storage contract used by the UI.
type CredentialStore interface {
	Get(id string) (string, error)
	Set(id, secret string) error
	Delete(id string) error
}

type credentialPresence interface {
	Has(id string) (bool, error)
}

// CredentialState reports whether secrets are currently stored for a server.
// It never contains the secret values themselves.
type CredentialState struct {
	PasswordSet      bool
	KeyPassphraseSet bool
}

func (s CredentialState) Summary() string {
	state := func(set bool) string {
		if set {
			return "已设置"
		}
		return "未设置"
	}
	return fmt.Sprintf("密码：%s；私钥口令：%s", state(s.PasswordSet), state(s.KeyPassphraseSet))
}

// CredentialChanges describes a save operation from the asset form. Empty
// values keep existing credentials, non-empty values replace them, and Clear
// flags explicitly remove them.
type CredentialChanges struct {
	Password           string
	KeyPassphrase      string
	ClearPassword      bool
	ClearKeyPassphrase bool
}

// PasswordCredentialID is the vault key for a server's login password.
func PasswordCredentialID(serverID string) string { return serverID }

// KeyPassphraseCredentialID is the vault key for a server's private-key passphrase.
func KeyPassphraseCredentialID(serverID string) string { return serverID + ":key-passphrase" }

func hasCredential(store CredentialStore, id string) (bool, error) {
	if id == "" {
		return false, nil
	}
	if p, ok := store.(credentialPresence); ok {
		return p.Has(id)
	}
	_, err := store.Get(id)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// CredentialStatus inspects a store without revealing secret values.
func CredentialStatus(store CredentialStore, serverID string) (CredentialState, error) {
	if store == nil || serverID == "" {
		return CredentialState{}, nil
	}
	var state CredentialState
	var err error
	state.PasswordSet, err = hasCredential(store, PasswordCredentialID(serverID))
	if err != nil {
		return CredentialState{}, fmt.Errorf("读取密码凭据状态失败：%w", err)
	}
	state.KeyPassphraseSet, err = hasCredential(store, KeyPassphraseCredentialID(serverID))
	if err != nil {
		return CredentialState{}, fmt.Errorf("读取私钥口令凭据状态失败：%w", err)
	}
	return state, nil
}

// LoadSecrets fills a server's in-memory credentials from the store.
func LoadSecrets(store CredentialStore, target *model.Server) error {
	if store == nil || target == nil || target.ID == "" {
		return nil
	}
	password, err := store.Get(PasswordCredentialID(target.ID))
	if err == nil {
		target.Password = password
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("读取本地密码凭据失败：%w", err)
	}
	passphrase, err := store.Get(KeyPassphraseCredentialID(target.ID))
	if err == nil {
		target.KeyPassphrase = passphrase
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("读取本地私钥口令凭据失败：%w", err)
	}
	return nil
}

func applyCredential(store CredentialStore, id, value string, clear bool) error {
	if clear {
		if err := store.Delete(id); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if value == "" {
		return nil
	}
	return store.Set(id, value)
}

// ApplyCredentials updates/clears stored credentials according to the form.
func ApplyCredentials(store CredentialStore, serverID string, changes CredentialChanges) error {
	if store == nil {
		return errors.New("凭据存储不可用")
	}
	if serverID == "" {
		return errors.New("服务器 ID 不能为空")
	}
	if err := applyCredential(store, PasswordCredentialID(serverID), changes.Password, changes.ClearPassword); err != nil {
		return fmt.Errorf("保存密码凭据失败：%w", err)
	}
	if err := applyCredential(store, KeyPassphraseCredentialID(serverID), changes.KeyPassphrase, changes.ClearKeyPassphrase); err != nil {
		return fmt.Errorf("保存私钥口令凭据失败：%w", err)
	}
	return nil
}

// DeleteCredentials removes both credentials for a deleted server. Missing
// entries are ignored.
func DeleteCredentials(store CredentialStore, serverID string) error {
	if store == nil || serverID == "" {
		return nil
	}
	var firstErr error
	for _, id := range []string{PasswordCredentialID(serverID), KeyPassphraseCredentialID(serverID)} {
		if err := store.Delete(id); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
