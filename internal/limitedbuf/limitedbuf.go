// Package limitedbuf provides a size-bounded byte buffer that silently
// discards writes past its cap and zeroes its backing storage on Clear.
package limitedbuf

import "bytes"

// Buffer captures up to max bytes and discards excess output so a chatty or
// hostile subprocess cannot exhaust memory.
type Buffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

// New returns a Buffer that retains at most max bytes.
func New(max int) *Buffer {
	return &Buffer{max: max}
}

func (b *Buffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if rem := b.max - b.buf.Len(); rem > 0 {
		if len(p) > rem {
			p = p[:rem]
			b.truncated = true
		}
		_, _ = b.buf.Write(p)
	} else if len(p) > 0 {
		b.truncated = true
	}
	return origLen, nil
}

// Bytes returns the retained bytes.
func (b *Buffer) Bytes() []byte { return b.buf.Bytes() }

// Truncated reports whether any written bytes were discarded past the cap.
func (b *Buffer) Truncated() bool { return b.truncated }

// Clear overwrites retained bytes with zeroes and resets the buffer.
func (b *Buffer) Clear() {
	clear(b.buf.Bytes())
	b.buf.Reset()
	b.truncated = false
}
