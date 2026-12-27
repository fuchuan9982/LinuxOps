package sshclient

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type Client struct{ *ssh.Client }

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func expandHome(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "~" || strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if path == "~" {
			return home, nil
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}

func Dial(s model.Server, passphrase string, timeout time.Duration) (*Client, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return nil, e
	}
	cb, e := knownhosts.New(home + string(os.PathSeparator) + ".ssh" + string(os.PathSeparator) + "known_hosts")
	if e != nil {
		return nil, fmt.Errorf("读取 known_hosts 失败：%w", e)
	}
	methods := []ssh.AuthMethod{}
	if s.Password != "" {
		methods = append(methods, ssh.Password(s.Password))
	}
	if strings.TrimSpace(s.KeyPath) != "" {
		keyPath, e := expandHome(s.KeyPath)
		if e != nil {
			return nil, e
		}
		b, e := os.ReadFile(keyPath)
		if e != nil {
			return nil, e
		}
		var signer ssh.Signer
		if passphrase != "" {
			signer, e = ssh.ParsePrivateKeyWithPassphrase(b, []byte(passphrase))
		} else {
			signer, e = ssh.ParsePrivateKey(b)
		}
		if e != nil {
			return nil, fmt.Errorf("解析私钥失败：%w", e)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("未配置密码或私钥")
	}
	port := s.Port
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(s.Address, fmt.Sprint(port))
	cfg := &ssh.ClientConfig{User: s.Username, Auth: methods, HostKeyCallback: cb, Timeout: timeout}
	c, e := ssh.Dial("tcp", addr, cfg)
	if e != nil {
		return nil, e
	}
	return &Client{c}, nil
}
func (c *Client) Run(cmd string) (string, int, error) {
	s, e := c.NewSession()
	if e != nil {
		return "", -1, e
	}
	defer s.Close()
	b, e := s.CombinedOutput(cmd)
	if e == nil {
		return string(b), 0, nil
	}
	if x, ok := e.(*ssh.ExitError); ok {
		return string(b), x.ExitStatus(), e
	}
	return string(b), -1, e
}

// RunContext executes a remote command and closes the SSH session when ctx is cancelled.
func (c *Client) RunContext(ctx context.Context, cmd string) (string, int, error) {
	if err := ctx.Err(); err != nil {
		return "", -1, err
	}
	s, err := c.NewSession()
	if err != nil {
		return "", -1, err
	}
	defer s.Close()
	var output lockedBuffer
	s.Stdout = &output
	s.Stderr = &output
	if err = s.Start(cmd); err != nil {
		return output.String(), -1, err
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case err = <-done:
		if err == nil {
			return output.String(), 0, nil
		}
		if exit, ok := err.(*ssh.ExitError); ok {
			return output.String(), exit.ExitStatus(), err
		}
		return output.String(), -1, err
	case <-ctx.Done():
		_ = s.Close()
		<-done
		return output.String(), -1, ctx.Err()
	}
}
