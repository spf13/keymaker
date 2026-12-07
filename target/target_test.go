package target

import (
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
		{spec: "relative/dir:odd", errMsg: "bad host"},
		{spec: `C:\secrets\app.env`, path: `C:\secrets\app.env`},
		{spec: "C:/secrets/app.env", path: "C:/secrets/app.env"},
		{spec: "host.example:/etc/app.env", host: "host.example", path: "/etc/app.env"},
		{spec: "user@host:/etc/app.env", host: "user@host", path: "/etc/app.env"},
		{spec: "[::1]:/etc/app.env", host: "[::1]", path: "/etc/app.env"},
		{spec: "user@[2001:db8::1]:/etc/app.env", host: "user@[2001:db8::1]", path: "/etc/app.env"},
		{spec: "", errMsg: "empty target"},
		{spec: "host.example:", errMsg: "needs a path"},
		{spec: "-oProxyCommand=evil:/etc/app.env", errMsg: "bad host"},
		{spec: "bad host:/etc/app.env", errMsg: "bad host"},
		{spec: "host$/etc:x", errMsg: "bad host"},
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
