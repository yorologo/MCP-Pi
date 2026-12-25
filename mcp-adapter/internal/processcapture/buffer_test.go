package processcapture

import "testing"

func TestLimitedBufferTruncatesWithoutShortWrite(t *testing.T) {
	var buffer Buffer
	buffer.Limit = 4
	n, err := buffer.Write([]byte("abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if n != 6 {
		t.Fatalf("reported write=%d want=6", n)
	}
	if !buffer.Truncated {
		t.Fatal("discarded bytes not marked")
	}
	if got := string(buffer.Bytes()); got != "abcd" {
		t.Fatalf("buffer=%q want=abcd", got)
	}
}

func TestBufferTruncationCallbackOnceAcrossWrites(t *testing.T) {
	for _, limit := range []int{0, 4, 9} {
		calls := 0
		b := Buffer{Limit: limit, OnTruncate: func() { calls++ }}
		for _, s := range []string{"", "abcd", "ef", "ghi", "j", "kl"} {
			n, err := b.Write([]byte(s))
			if n != len(s) || err != nil {
				t.Fatalf("write %d %v", n, err)
			}
			if len(b.Bytes()) > limit {
				t.Fatal("retained too much")
			}
		}
		if !b.Truncated || calls != 1 || string(b.Bytes()) != "abcdefghijkl"[:limit] {
			t.Fatalf("limit=%d bytes=%q calls=%d", limit, b.Bytes(), calls)
		}
	}
}
