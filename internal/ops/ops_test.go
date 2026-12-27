package ops

import "testing"

func TestPackageValidation(t *testing.T) {
	for _, s := range []string{"nginx", "openssh-server", "python3.12", "bad;reboot", "$(id)", ""} {
		got := valid(s)
		want := s != "bad;reboot" && s != "$(id)" && s != ""
		if got != want {
			t.Fatalf("valid(%q)=%v want %v", s, got, want)
		}
	}
}
