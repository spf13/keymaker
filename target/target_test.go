package target

import (
	"errors"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		spec   string
		host   string
		path   string
		errMsg string
	}{
		{spec: "/etc/app.env", path: "/etc/app.env"},
		{spec: "app.env", path: "app.env"},
		{spec: "relative/dir:odd", errMsg: "bad target: host"},
		{spec: `C:\secrets\app.env`, path: `C:\secrets\app.env`},
		{spec: "C:/secrets/app.env", path: "C:/secrets/app.env"},
		{spec: "host.example:/etc/app.env", host: "host.example", path: "/etc/app.env"},
		{spec: "user@host:/etc/app.env", host: "user@host", path: "/etc/app.env"},
		{spec: "[::1]:/etc/app.env", host: "[::1]", path: "/etc/app.env"},
		{spec: "user@[2001:db8::1]:/etc/app.env", host: "user@[2001:db8::1]", path: "/etc/app.env"},
		{spec: "", errMsg: "bad target: empty"},
		{spec: "host.example:", errMsg: "needs a path"},
		{spec: "-oProxyCommand=evil:/etc/app.env", errMsg: "bad target: host"},
		{spec: "bad host:/etc/app.env", errMsg: "bad target: host"},
		{spec: "host$/etc:x", errMsg: "bad target: host"},
	}
	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			tgt, err := Parse(tt.spec)
			if tt.errMsg != "" {
				if err == nil {
					t.Fatalf("Parse(%q) = %v, want error", tt.spec, tgt)
				}
				if !strings.Contains(err.Error(), tt.errMsg) {
					t.Fatalf("Parse(%q) error = %q, want %q", tt.spec, err, tt.errMsg)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tgt.Host() != tt.host || tgt.Path() != tt.path {
				t.Errorf("Parse(%q) = host %q path %q; want host %q path %q", tt.spec, tgt.Host(), tgt.Path(), tt.host, tt.path)
			}
			if tgt.String() != tt.spec {
				t.Errorf("String() = %q, want %q", tgt.String(), tt.spec)
			}
			if tgt.Remote() != (tt.host != "") {
				t.Errorf("Remote() = %t for host %q", tgt.Remote(), tt.host)
			}
		})
	}
}

func TestRemoteWriteCmdStagesAndChecksSize(t *testing.T) {
	got := remoteWriteCmd("/srv/it's.env", 42, 0o600)
	for _, want := range []string{
		`f='/srv/it'\''s.env'`,
		"umask 077",
		`mktemp "$(dirname -- "$f")/.keymaker.XXXXXX"`,
		`trap 'rm -f -- "$t"' EXIT`,
		`= 42 ] && cat -- "$t" > "$f"`,
		`&& chmod 600 -- "$f"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("remoteWriteCmd missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(remoteWriteCmd("/a", 1, 0), "chmod") {
		t.Error("mode 0 must not chmod")
	}
}

func TestClassifySSH(t *testing.T) {
	if err := classifySSH(errors.New("exec: not found"), ""); err.Error() != "exec: not found" {
		t.Errorf("non-exit error = %v", err)
	}
}
