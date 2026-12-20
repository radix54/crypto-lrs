package lrs

import (
	"bytes"
	"errors"
	"testing"
)

func TestNewRingSortsAndDeduplicates(t *testing.T) {
	keys := [][]byte{{3, 3}, {1, 1}, {2, 2}, {1, 1}}
	r, err := NewRing(keys, 2)
	if err != nil {
		t.Fatal(err)
	}
	if r.Len() != 3 {
		t.Fatalf("Len = %d, want 3", r.Len())
	}
	for i, want := range [][]byte{{1, 1}, {2, 2}, {3, 3}} {
		if !bytes.Equal(r.Key(i), want) {
			t.Errorf("Key(%d) = %v, want %v", i, r.Key(i), want)
		}
	}
	if got := r.Index([]byte{2, 2}); got != 1 {
		t.Errorf("Index = %d, want 1", got)
	}
	if got := r.Index([]byte{9, 9}); got != -1 {
		t.Errorf("Index of non-member = %d, want -1", got)
	}
}

func TestNewRingRejectsBadInput(t *testing.T) {
	if _, err := NewRing(nil, 2); !errors.Is(err, ErrEmptyRing) {
		t.Errorf("empty: err = %v", err)
	}
	if _, err := NewRing([][]byte{{1}}, 2); !errors.Is(err, ErrKeySize) {
		t.Errorf("short key: err = %v", err)
	}
}

func TestRingDoesNotAliasInput(t *testing.T) {
	k := []byte{5, 5}
	r, _ := NewRing([][]byte{k}, 2)
	k[0] = 9
	if r.Key(0)[0] != 5 {
		t.Fatal("ring shares memory with its input")
	}
}

func TestEncode(t *testing.T) {
	r, _ := NewRing([][]byte{{2, 2}, {1, 1}}, 2)
	want := []byte{0, 0, 0, 2, 1, 1, 2, 2}
	if got := r.Encode(); !bytes.Equal(got, want) {
		t.Fatalf("Encode = %v, want %v", got, want)
	}
}

func TestDecodeRingRoundTrip(t *testing.T) {
	r, _ := NewRing([][]byte{{3, 3}, {1, 1}, {2, 2}}, 2)
	enc := r.Encode()
	got, err := DecodeRing(enc, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got.Len() != r.Len() || !bytes.Equal(got.Encode(), enc) {
		t.Fatalf("DecodeRing(Encode()) = %v, want %v", got.Encode(), enc)
	}
	for i := range r.Len() {
		if !bytes.Equal(got.Key(i), r.Key(i)) {
			t.Errorf("Key(%d) = %v, want %v", i, got.Key(i), r.Key(i))
		}
	}
}

func TestDecodeRingRejects(t *testing.T) {
	cases := []struct {
		name    string
		in      []byte
		keySize int
		want    error
	}{
		{"nil", nil, 2, ErrRingEncoding},
		{"short count", []byte{0, 0, 1}, 2, ErrRingEncoding},
		{"no members", []byte{0, 0, 0, 0}, 2, ErrEmptyRing},
		{"missing byte", []byte{0, 0, 0, 2, 1, 1, 2}, 2, ErrRingEncoding},
		{"extra byte", []byte{0, 0, 0, 1, 1, 1, 2}, 2, ErrRingEncoding},
		{"count too large", []byte{0xff, 0xff, 0xff, 0xff, 1, 1}, 2, ErrRingEncoding},
		{"unsorted", []byte{0, 0, 0, 2, 2, 2, 1, 1}, 2, ErrRingEncoding},
		{"duplicate", []byte{0, 0, 0, 2, 1, 1, 1, 1}, 2, ErrRingEncoding},
		{"zero key size", []byte{0, 0, 0, 1}, 0, ErrKeySize},
		{"negative key size", []byte{0, 0, 0, 1, 1}, -1, ErrKeySize},
	}
	for _, c := range cases {
		if _, err := DecodeRing(c.in, c.keySize); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestDecodeRingDoesNotAliasInput(t *testing.T) {
	enc := []byte{0, 0, 0, 1, 5, 5}
	r, err := DecodeRing(enc, 2)
	if err != nil {
		t.Fatal(err)
	}
	enc[4] = 9
	if r.Key(0)[0] != 5 {
		t.Fatal("ring shares memory with its input")
	}
}

// FuzzDecodeRing checks that DecodeRing accepts exactly the encodings that
// Encode can produce. The oracle splits the input after the count into keys,
// builds a ring with NewRing and encodes it: the input is canonical exactly when
// that gives the input back, and then DecodeRing must accept it and return a
// ring with the same encoding. Every other input must be refused.
func FuzzDecodeRing(f *testing.F) {
	f.Add([]byte{0, 0, 0, 2, 1, 1, 2, 2})
	f.Add([]byte{0, 0, 0, 2, 2, 2, 1, 1})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, in []byte) {
		const keySize = 2
		r, err := DecodeRing(in, keySize)
		canonical := isRingEncoding(in, keySize)
		if (err == nil) != canonical {
			t.Fatalf("DecodeRing(%x): err = %v, but canonical = %v", in, err, canonical)
		}
		if err == nil && !bytes.Equal(r.Encode(), in) {
			t.Fatalf("Encode(DecodeRing(%x)) = %x", in, r.Encode())
		}
	})
}

// isRingEncoding is the fuzz oracle: it reports whether in is what Encode
// writes for the ring that NewRing builds from the keys after the count.
func isRingEncoding(in []byte, keySize int) bool {
	if len(in) < 4 || (len(in)-4)%keySize != 0 {
		return false
	}
	var keys [][]byte
	for body := in[4:]; len(body) > 0; body = body[keySize:] {
		keys = append(keys, body[:keySize])
	}
	r, err := NewRing(keys, keySize)
	return err == nil && bytes.Equal(r.Encode(), in)
}
