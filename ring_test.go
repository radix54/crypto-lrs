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
