// Package sshx 提供严格校验主机指纹的 SSH 命令执行，
// 支持密码与私钥（可带口令）两种认证，可被单机与批量执行共用。
package sshx

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Target 是一台目标服务器。
type Target struct {
	Host string
	Port int
	User string
}

// Auth 是认证材料。Password 与 KeyPath 至少提供一个；两者都提供时先试私钥。
type Auth struct {
	Password      string
	KeyPath       string // 私钥文件路径，支持 ~/ 前缀
	KeyPassphrase string // 私钥口令，无口令时留空
}

// Addr 返回 host:port（IPv6 自动加括号）。
func (t Target) Addr() string {
	port := t.Port
	if port <= 0 {
		port = 22
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(port))
}

// ExpandHome 展开路径开头的 ~/。
func ExpandHome(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "~" || strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("无法定位用户目录: %w", err)
		}
		if path == "~" {
			return home, nil
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}

// authMethods 按 Auth 构造认证方法列表（私钥优先）。
func authMethods(auth Auth) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if strings.TrimSpace(auth.KeyPath) != "" {
		keyPath, err := ExpandHome(auth.KeyPath)
		if err != nil {
			return nil, err
		}
		pem, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("读取私钥失败: %w", err)
		}
		var signer ssh.Signer
		if auth.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(pem, []byte(auth.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(pem)
		}
		if err != nil {
			return nil, fmt.Errorf("解析私钥失败（口令错误或格式不支持）: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if auth.Password != "" {
		methods = append(methods, ssh.Password(auth.Password))
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("未提供认证方式：请填写密码或选择私钥文件")
	}
	return methods, nil
}

// hostKeyCallback 严格校验 ~/.ssh/known_hosts，不自动信任未知主机。
func hostKeyCallback() (ssh.HostKeyCallback, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("无法定位用户目录: %w", err)
	}
	knownHosts := filepath.Join(home, ".ssh", "known_hosts")
	cb, err := knownhosts.New(knownHosts)
	if err != nil {
		return nil, fmt.Errorf("无法读取 SSH 主机指纹文件 %s，请先用系统 SSH 连接该服务器并确认指纹: %w", knownHosts, err)
	}
	return cb, nil
}

// Run 连接目标并执行一条命令，返回合并的 stdout+stderr。
// timeout 同时用作连接超时与命令总时限；ctx 取消时中断等待。
func Run(ctx context.Context, target Target, auth Auth, command string, timeout time.Duration) (string, error) {
	if strings.TrimSpace(target.Host) == "" || strings.TrimSpace(target.User) == "" {
		return "", fmt.Errorf("服务器地址和用户名不能为空")
	}
	if strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("命令不能为空")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	methods, err := authMethods(auth)
	if err != nil {
		return "", err
	}
	cb, err := hostKeyCallback()
	if err != nil {
		return "", err
	}
	cfg := &ssh.ClientConfig{
		User:            target.User,
		Auth:            methods,
		HostKeyCallback: cb,
		Timeout:         timeout,
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", target.Addr())
	if err != nil {
		return "", fmt.Errorf("连接失败: %w", err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, target.Addr(), cfg)
	if err != nil {
		conn.Close()
		return "", fmt.Errorf("SSH 握手/认证失败: %w", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("创建会话失败: %w", err)
	}
	defer session.Close()

	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := session.CombinedOutput(command)
		done <- result{out, err}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-done:
		if r.err != nil {
			return string(r.out), fmt.Errorf("命令执行返回错误: %w", r.err)
		}
		return string(r.out), nil
	case <-timer.C:
		session.Close()
		client.Close()
		return "", fmt.Errorf("命令执行超时（%s）", timeout)
	case <-ctx.Done():
		session.Close()
		client.Close()
		return "", ctx.Err()
	}
}
