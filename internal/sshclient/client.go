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
	"github.com/fuchuan9982/LinuxOps/internal/pathutil"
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

// Dial connects to a server using a password and/or private key.
func Dial(s model.Server, passphrase string, timeout time.Duration) (*Client, error) {
	return DialContext(context.Background(), s, passphrase, timeout)
}

// DialContext is Dial with cancellation support for connection establishment.
func DialContext(ctx context.Context, s model.Server, passphrase string, timeout time.Duration) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if strings.TrimSpace(s.Address) == "" || strings.TrimSpace(s.Username) == "" {
		return nil, fmt.Errorf("服务器地址和用户名不能为空")
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return nil, e
	}
	cb, e := knownhosts.New(filepath.Join(home, ".ssh", "known_hosts"))
	if e != nil {
		return nil, fmt.Errorf("读取 known_hosts 失败：%w", e)
	}
	methods := []ssh.AuthMethod{}
	if s.Password != "" {
		methods = append(methods, ssh.Password(s.Password))
	}
	if strings.TrimSpace(s.KeyPath) != "" {
		keyPath, e := pathutil.ExpandHome(s.KeyPath)
		if e != nil {
			return nil, e
		}
		b, e := os.ReadFile(keyPath)
		if e != nil {
			return nil, fmt.Errorf("读取私钥失败：%w", e)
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
	dialer := net.Dialer{Timeout: timeout}
	conn, e := dialer.DialContext(ctx, "tcp", addr)
	if e != nil {
		return nil, e
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	// Tie the SSH banner/handshake phase to ctx so cancellation cannot wait for
	// the full dial timeout.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	sshConn, chans, reqs, e := ssh.NewClientConn(conn, addr, cfg)
	stopped := stopCancel()
	if e != nil {
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, e
	}
	if !stopped {
		_ = sshConn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("SSH 连接已取消")
	}
	_ = conn.SetDeadline(time.Time{})
	return &Client{ssh.NewClient(sshConn, chans, reqs)}, nil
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
	// Cancellation must also unblock session setup / exec request if the
	// server is slow to answer, not only the Wait phase below.
	stopStart := context.AfterFunc(ctx, func() {
		_ = s.Close()
		// Some servers can leave the exec request unanswered; closing the
		// transport guarantees Start and Wait unblock promptly.
		_ = c.Close()
	})
	err = s.Start(cmd)
	stopped := stopStart()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return output.String(), -1, ctxErr
		}
		return output.String(), -1, err
	}
	if !stopped {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return output.String(), -1, ctxErr
		}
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
		// Ask the server to close the session channel. Some servers do not
		// interrupt a running non-PTY child until the transport closes, so do
		// not block here waiting for Wait(); callers close the Client promptly
		// on cancellation, which tears down the underlying connection and
		// unblocks the Wait goroutine.
		_ = s.Close()
		_ = c.Close()
		return output.String(), -1, ctx.Err()
	}
}
