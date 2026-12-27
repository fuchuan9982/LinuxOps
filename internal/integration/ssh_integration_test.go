//go:build integration && linux

package integration_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/batch"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	sftptransfer "github.com/fuchuan9982/LinuxOps/internal/sftp"
	"github.com/fuchuan9982/LinuxOps/internal/sshclient"
)

const (
	integrationPassword    = "LinuxOps-Integration-Password-42!"
	integrationPassphrase  = "LinuxOps-Integration-Key-Passphrase-42!"
	integrationWrongSecret = "definitely-wrong-secret"
)

var errPrivilegeUnavailable = errors.New("passwordless sudo is required to launch sshd and create the temporary test account")

type testSSHD struct {
	dir           string
	clientHome    string
	knownHosts    string
	user          string
	port          int
	hostKeyPub    string
	clientKey     string
	clientKeyPub  string
	password      string
	keyPassphrase string
	useSudo       bool
	sshdPath      string
	pidFile       string
	logPath       string
}

var integrationSSHD *testSSHD

func TestMain(m *testing.M) {
	srv, err := startTestSSHD()
	if err != nil {
		if errors.Is(err, errPrivilegeUnavailable) {
			fmt.Fprintln(os.Stderr, "integration: skipped: "+err.Error())
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "integration: setup failed:", err)
		os.Exit(1)
	}
	integrationSSHD = srv
	originalHome := os.Getenv("HOME")
	if err := os.Setenv("HOME", srv.clientHome); err != nil {
		srv.cleanup()
		fmt.Fprintln(os.Stderr, "integration: set HOME:", err)
		os.Exit(1)
	}
	code := m.Run()
	integrationSSHD = nil
	_ = os.Setenv("HOME", originalHome)
	srv.cleanup()
	os.Exit(code)
}

func firstExisting(paths ...string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func startTestSSHD() (*testSSHD, error) {
	if os.Geteuid() != 0 {
		if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
			return nil, errPrivilegeUnavailable
		}
	}
	sshdPath := firstExisting("/usr/sbin/sshd", "/usr/local/sbin/sshd")
	if sshdPath == "" {
		if p, err := exec.LookPath("sshd"); err == nil {
			sshdPath = p
		}
	}
	if sshdPath == "" {
		return nil, errors.New("sshd binary not found")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		return nil, fmt.Errorf("ssh-keygen not found: %w", err)
	}
	dir, err := os.MkdirTemp("", "linuxops-sshd-")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	clientHome := filepath.Join(dir, "client-home")
	if err := os.MkdirAll(filepath.Join(clientHome, ".ssh"), 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	s := &testSSHD{
		dir:           dir,
		clientHome:    clientHome,
		knownHosts:    filepath.Join(clientHome, ".ssh", "known_hosts"),
		user:          fmt.Sprintf("lopsit%d", os.Getpid()),
		port:          port,
		password:      integrationPassword,
		keyPassphrase: integrationPassphrase,
		useSudo:       os.Geteuid() != 0,
		sshdPath:      sshdPath,
		pidFile:       filepath.Join(dir, "sshd.pid"),
		logPath:       filepath.Join(dir, "sshd.log"),
	}
	hostKey := filepath.Join(dir, "host_ed25519")
	s.clientKey = filepath.Join(dir, "client_ed25519")
	s.clientKeyPub = s.clientKey + ".pub"
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("generate host key: %w: %s", err, out)
	}
	hostPubBytes, err := os.ReadFile(hostKey + ".pub")
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	s.hostKeyPub = strings.TrimSpace(string(hostPubBytes))
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", s.keyPassphrase, "-f", s.clientKey).CombinedOutput(); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("generate encrypted client key: %w: %s", err, out)
	}
	clientPub, err := os.ReadFile(s.clientKeyPub)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	authorizedKeys := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authorizedKeys, clientPub, 0o644); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if err := s.writeKnownHosts(s.hostKeyPub); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if s.useSudo {
		if out, err := s.rootCmd("chown", "root:root", hostKey).CombinedOutput(); err != nil {
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("chown host key: %w: %s", err, out)
		}
		if out, err := s.rootCmd("mkdir", "-p", "/run/sshd").CombinedOutput(); err != nil {
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("create /run/sshd: %w: %s", err, out)
		}
	}
	// Remove a stale account left by an interrupted previous run with this PID.
	_ = s.rootCmd("userdel", "-r", s.user).Run()
	if out, err := s.rootCmd("useradd", "-m", "-s", "/bin/bash", s.user).CombinedOutput(); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("useradd: %w: %s", err, out)
	}
	chpasswd := s.rootCmd("chpasswd")
	chpasswd.Stdin = strings.NewReader(s.user + ":" + s.password + "\n")
	if out, err := chpasswd.CombinedOutput(); err != nil {
		_ = s.rootCmd("userdel", "-r", s.user).Run()
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("set test password: %w: %s", err, out)
	}
	configPath := filepath.Join(dir, "sshd_config")
	config := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile %s
AuthorizedKeysFile %s
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM yes
StrictModes no
AllowUsers %s
LoginGraceTime 15
MaxAuthTries 3
LogLevel VERBOSE
Subsystem sftp internal-sftp
`, s.port, hostKey, s.pidFile, authorizedKeys, s.user)
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		_ = s.rootCmd("userdel", "-r", s.user).Run()
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if out, err := s.rootCmd(s.sshdPath, "-t", "-f", configPath).CombinedOutput(); err != nil {
		_ = s.rootCmd("userdel", "-r", s.user).Run()
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("sshd config test: %w: %s", err, out)
	}
	start := s.rootCmd(s.sshdPath, "-f", configPath, "-E", s.logPath)
	if out, err := start.CombinedOutput(); err != nil {
		logBytes, _ := os.ReadFile(s.logPath)
		_ = s.rootCmd("userdel", "-r", s.user).Run()
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("start sshd: %w: %s; log: %s", err, out, logBytes)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.port)), 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			logBytes, _ := os.ReadFile(s.logPath)
			s.cleanup()
			return nil, fmt.Errorf("sshd did not listen on 127.0.0.1:%d: %v; log: %s", s.port, err, logBytes)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return s, nil
}

func (s *testSSHD) rootCmd(name string, args ...string) *exec.Cmd {
	if s.useSudo {
		return exec.Command("sudo", append([]string{"-n", name}, args...)...)
	}
	return exec.Command(name, args...)
}

func (s *testSSHD) writeKnownHosts(hostKeyLine string) error {
	line := fmt.Sprintf("[127.0.0.1]:%d %s\n", s.port, strings.TrimSpace(hostKeyLine))
	return os.WriteFile(s.knownHosts, []byte(line), 0o600)
}

func (s *testSSHD) cleanup() {
	if s.pidFile != "" {
		if b, err := os.ReadFile(s.pidFile); err == nil {
			if pid := strings.TrimSpace(string(b)); pid != "" {
				_ = s.rootCmd("kill", pid).Run()
			}
		}
	}
	time.Sleep(150 * time.Millisecond)
	if s.user != "" {
		// A canceled remote command can leave a short-lived child process owned
		// by the temporary account; kill it so userdel does not fail or leave a
		// stale account behind on the runner.
		_ = s.rootCmd("pkill", "-KILL", "-u", s.user).Run()
		for attempt := 0; attempt < 15; attempt++ {
			_ = s.rootCmd("userdel", "-r", s.user).Run()
			if _, err := user.Lookup(s.user); err != nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	if s.dir != "" {
		if err := os.RemoveAll(s.dir); err != nil {
			_ = s.rootCmd("rm", "-rf", s.dir).Run()
		}
	}
}

func (s *testSSHD) server(id string) model.Server {
	return model.Server{
		ID:       id,
		Name:     id,
		Address:  "127.0.0.1",
		Port:     s.port,
		Username: s.user,
		Enabled:  true,
	}
}

func requireExec(t *testing.T, c *sshclient.Client, command, want string) {
	t.Helper()
	out, code, err := c.Run(command)
	if err != nil || code != 0 {
		t.Fatalf("command %q failed (code=%d, err=%v): %s", command, code, err, out)
	}
	if want != "" && !strings.Contains(out, want) {
		t.Fatalf("command %q output = %q, want substring %q", command, out, want)
	}
}

func TestSSHIntegration(t *testing.T) {
	srv := integrationSSHD
	if srv == nil {
		t.Fatal("integration sshd harness not initialized")
	}

	t.Run("password provisioned", func(t *testing.T) {
		u, err := user.Lookup(srv.user)
		if err != nil {
			t.Fatalf("lookup test account: %v", err)
		}
		if u.Username != srv.user {
			t.Fatalf("unexpected user %q", u.Username)
		}
	})

	t.Run("password auth and command output", func(t *testing.T) {
		s := srv.server("password")
		s.Password = srv.password
		c, err := sshclient.Dial(s, "", 8*time.Second)
		if err != nil {
			t.Fatalf("password dial: %v", err)
		}
		defer c.Close()
		requireExec(t, c, "printf password-auth-ok", "password-auth-ok")
		out, code, err := c.RunContext(context.Background(), "printf context-ok; exit 7")
		if err == nil || code != 7 {
			t.Fatalf("RunContext exit code=%d err=%v", code, err)
		}
		if !strings.Contains(out, "context-ok") {
			t.Fatalf("RunContext output=%q", out)
		}
	})

	t.Run("wrong password rejected", func(t *testing.T) {
		s := srv.server("bad-password")
		s.Password = integrationWrongSecret
		if c, err := sshclient.Dial(s, "", 8*time.Second); err == nil {
			_ = c.Close()
			t.Fatal("wrong password unexpectedly accepted")
		}
	})

	t.Run("encrypted private key auth", func(t *testing.T) {
		s := srv.server("key")
		s.KeyPath = srv.clientKey
		c, err := sshclient.Dial(s, srv.keyPassphrase, 8*time.Second)
		if err != nil {
			t.Fatalf("encrypted key dial: %v", err)
		}
		defer c.Close()
		requireExec(t, c, "printf key-auth-ok", "key-auth-ok")
	})

	t.Run("wrong key passphrase rejected", func(t *testing.T) {
		s := srv.server("bad-key")
		s.KeyPath = srv.clientKey
		if c, err := sshclient.Dial(s, integrationWrongSecret, 8*time.Second); err == nil {
			_ = c.Close()
			t.Fatal("wrong key passphrase unexpectedly accepted")
		}
	})

	t.Run("unknown and mismatched known_hosts rejected", func(t *testing.T) {
		correct, err := os.ReadFile(srv.knownHosts)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.writeKnownHosts(strings.TrimSpace(strings.SplitN(string(correct), " ", 2)[1])) }()
		if err := os.WriteFile(srv.knownHosts, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		s := srv.server("unknown-host")
		s.KeyPath = srv.clientKey
		if c, err := sshclient.Dial(s, srv.keyPassphrase, 8*time.Second); err == nil {
			_ = c.Close()
			t.Fatal("connection without known_hosts entry unexpectedly accepted")
		}
		otherKey := filepath.Join(srv.dir, "wrong_host_ed25519")
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", otherKey).CombinedOutput(); err != nil {
			t.Fatalf("generate alternate host key: %v: %s", err, out)
		}
		wrongPub, err := os.ReadFile(otherKey + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.writeKnownHosts(string(wrongPub)); err != nil {
			t.Fatal(err)
		}
		if c, err := sshclient.Dial(s, srv.keyPassphrase, 8*time.Second); err == nil {
			_ = c.Close()
			t.Fatal("mismatched known_hosts entry unexpectedly accepted")
		}
	})

	t.Run("batch success timeout bypass and cancellation", func(t *testing.T) {
		target := func(id string) model.Server {
			s := srv.server(id)
			s.KeyPath = srv.clientKey
			s.KeyPassphrase = srv.keyPassphrase
			return s
		}
		results := (batch.Runner{Concurrency: 2, Timeout: 5 * time.Second}).Execute(
			context.Background(), []model.Server{target("batch-a"), target("batch-b")}, "printf batch-ok", nil)
		if len(results) != 2 {
			t.Fatalf("got %d batch results", len(results))
		}
		for i, r := range results {
			if r.Status != "success" || r.ExitCode != 0 || !strings.Contains(r.Output, "batch-ok") {
				t.Fatalf("batch result %d = %+v", i, r)
			}
		}

		started := time.Now()
		timed := (batch.Runner{Concurrency: 1, Timeout: 450 * time.Millisecond}).Execute(
			context.Background(), []model.Server{target("timeout")}, "sleep 10", nil)
		if len(timed) != 1 || timed[0].Status != "timeout" {
			t.Fatalf("timeout result = %+v", timed)
		}
		// Allow generous CI scheduling overhead but stay far below the 10s
		// remote command duration, proving cancellation does not wait for it.
		if elapsed := time.Since(started); elapsed > 4*time.Second {
			t.Fatalf("per-host timeout took too long: %s", elapsed)
		}

		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(450*time.Millisecond, cancel)
		cancelStarted := time.Now()
		cancelled := (batch.Runner{Concurrency: 1, Timeout: 10 * time.Second}).Execute(
			ctx, []model.Server{target("cancelled")}, "sleep 10", nil)
		if len(cancelled) != 1 || cancelled[0].Status != "cancelled" {
			t.Fatalf("cancelled result = %+v", cancelled)
		}
		if elapsed := time.Since(cancelStarted); elapsed > 4*time.Second {
			t.Fatalf("batch cancellation took too long: %s", elapsed)
		}
	})

	t.Run("sftp upload download overwrite and cleanup", func(t *testing.T) {
		s := srv.server("sftp")
		s.KeyPath = srv.clientKey
		c, err := sshclient.Dial(s, srv.keyPassphrase, 8*time.Second)
		if err != nil {
			t.Fatalf("sftp dial: %v", err)
		}
		defer c.Close()
		remoteDir := filepath.Join("/home", srv.user, fmt.Sprintf("linuxops-integration-%d", time.Now().UnixNano()))
		remotePath := remoteDir + "/roundtrip.bin"
		defer func() {
			_, _, _ = c.Run("rm -rf " + remoteDir)
		}()

		localDir := t.TempDir()
		src := filepath.Join(localDir, "source.bin")
		payload := bytes.Repeat([]byte("LinuxOps integration payload 0123456789\n"), 4096)
		if err := os.WriteFile(src, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		var progressCalls int
		progress := func(done, total int64) {
			if done < 0 || total != int64(len(payload)) {
				t.Errorf("invalid progress done=%d total=%d", done, total)
			}
			progressCalls++
		}
		if err := sftptransfer.UploadContext(context.Background(), c.Client, src, remotePath, progress); err != nil {
			t.Fatalf("upload: %v", err)
		}
		if progressCalls == 0 {
			t.Fatal("upload progress callback was not called")
		}
		downloaded := filepath.Join(localDir, "downloaded.bin")
		progressCalls = 0
		if err := sftptransfer.DownloadContext(context.Background(), c.Client, remotePath, downloaded, progress); err != nil {
			t.Fatalf("download: %v", err)
		}
		got, err := os.ReadFile(downloaded)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("round-trip content differs: got %d bytes, want %d", len(got), len(payload))
		}
		if progressCalls == 0 {
			t.Fatal("download progress callback was not called")
		}

		// A second upload must atomically replace the previous remote file.
		replacement := filepath.Join(localDir, "replacement.bin")
		if err := os.WriteFile(replacement, []byte("replacement-content"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := sftptransfer.Upload(c.Client, replacement, remotePath, nil); err != nil {
			t.Fatalf("overwrite upload: %v", err)
		}
		replacedDst := filepath.Join(localDir, "replaced.bin")
		if err := sftptransfer.Download(c.Client, remotePath, replacedDst, nil); err != nil {
			t.Fatalf("download replacement: %v", err)
		}
		if got, _ := os.ReadFile(replacedDst); string(got) != "replacement-content" {
			t.Fatalf("replacement content = %q", got)
		}

		// Canceled uploads leave neither the destination nor a .part file behind.
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		remoteFail := remoteDir + "/must-not-exist.bin"
		if err := sftptransfer.UploadContext(cancelledCtx, c.Client, src, remoteFail, nil); err == nil {
			t.Fatal("canceled upload unexpectedly succeeded")
		}
		requireExec(t, c, "test ! -e "+remoteFail, "")
		out, _, _ := c.Run("ls -1A " + remoteDir)
		if strings.Contains(out, ".part") || strings.Contains(out, "must-not-exist") {
			t.Fatalf("upload failure cleanup left artifacts: %q", out)
		}

		// Failed downloads keep the old local destination and remove temporary files.
		existing := filepath.Join(localDir, "existing.bin")
		if err := os.WriteFile(existing, []byte("original"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := sftptransfer.DownloadContext(cancelledCtx, c.Client, remotePath, existing, nil); err == nil {
			t.Fatal("canceled download unexpectedly succeeded")
		}
		if got, _ := os.ReadFile(existing); string(got) != "original" {
			t.Fatalf("failed download replaced existing file: %q", got)
		}
		entries, err := os.ReadDir(localDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.Contains(entry.Name(), ".part") {
				t.Fatalf("download failure cleanup left temp file %q", entry.Name())
			}
		}
		missing := filepath.Join(localDir, "missing-download.bin")
		if err := sftptransfer.DownloadContext(context.Background(), c.Client, remoteDir+"/missing.bin", missing, nil); err == nil {
			t.Fatal("missing remote download unexpectedly succeeded")
		}
		if _, err := os.Stat(missing); !os.IsNotExist(err) {
			t.Fatalf("missing remote download created destination (err=%v)", err)
		}
	})
}
