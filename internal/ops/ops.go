package ops

import (
	"fmt"
	"context"
	"github.com/fuchuan9982/LinuxOps/internal/sshclient"
	"strings"
)

func Install(c *sshclient.Client, pkg string) (string, error) { return InstallContext(context.Background(), c, pkg) }

func InstallContext(ctx context.Context, c *sshclient.Client, pkg string) (string, error) {
	if !valid(pkg) {
		return "", fmt.Errorf("无效软件包名")
	}
	o, _, e := c.RunContext(ctx, "if command -v apt-get >/dev/null; then sudo -n apt-get update && sudo -n apt-get install -y -- " + pkg + "; elif command -v dnf >/dev/null; then sudo -n dnf install -y -- " + pkg + "; else echo unsupported; exit 2; fi")
	return o, e
}
func Service(c *sshclient.Client, name, action string) (string, error) {
	if !valid(name) {
		return "", fmt.Errorf("无效服务名")
	}
	switch action {
	case "status", "start", "stop", "restart":
	default:
		return "", fmt.Errorf("不支持的服务操作")
	}
	o, _, e := c.Run("sudo -n systemctl " + action + " " + name)
	return o, e
}
func Reboot(c *sshclient.Client, confirmed bool) error { return RebootContext(context.Background(), c, confirmed) }

func RebootContext(ctx context.Context, c *sshclient.Client, confirmed bool) error {
	if !confirmed {
		return fmt.Errorf("重启必须经过二次确认")
	}
	_, _, e := c.RunContext(ctx, "sudo -n systemctl reboot")
	return e
}
func valid(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._+-", r)) {
			return false
		}
	}
	return true
}