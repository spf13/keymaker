package limitedbuf

import "testing"

func TestBufferCapAndClear(t *testing.T) {
	b := New(5)
	n, err := b.Write([]byte("abc"))
	if err != nil || n != 3 || b.Truncated() || string(b.Bytes()) != "abc" {
		t.Fatalf("first write: n=%d err=%v trunc=%v got=%q", n, err, b.Truncated(), b.Bytes())
	}
	n, err = b.Write([]byte("defgh"))
	if err != nil || n != 5 || !b.Truncated() || string(b.Bytes()) != "abcde" {
		t.Fatalf("second write: n=%d err=%v trunc=%v got=%q", n, err, b.Truncated(), b.Bytes())
	}
	backing := b.Bytes()
	b.Clear()
	if len(b.Bytes()) != 0 || b.Truncated() {
		t.Fatalf("after Clear: len=%d trunc=%v", len(b.Bytes()), b.Truncated())
	}
	for i, c := range backing {
		if c != 0 {
			t.Fatalf("Clear left byte %d = %x", i, c)
		}
	}
}
