package processcapture

// Buffer retains at most Limit bytes and never short-writes. OnTruncate,
// when set, runs only on the first discarded byte. One writer owns each buffer.
type Buffer struct {
	Limit      int
	data       []byte
	Truncated  bool
	OnTruncate func()
}

func (b *Buffer) Write(p []byte) (int, error) {
	remaining := max(0, b.Limit-len(b.data))
	if len(p) > remaining && !b.Truncated {
		b.Truncated = true
		if b.OnTruncate != nil {
			b.OnTruncate()
		}
	}
	if n := min(remaining, len(p)); n > 0 {
		b.data = append(b.data, p[:n]...)
	}
	return len(p), nil
}

func (b *Buffer) Bytes() []byte { return b.data }
