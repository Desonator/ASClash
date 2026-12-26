//go:build cgo && rustcompute

package main

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRustGroupedAND(t *testing.T) {
	const valid = " - AND,((NETWORK,udp),(IP-CIDR,192.0.2.0/24)) # ok\r\n"
	for _, tail := range []string{
		"AND,((DST-PORT,53),(IP-CIDR,10.0.0.0/8))",
		"AND,((IP-CIDR,10.0.0.0/8),(NETWORK,TCP),(DST-PORT,53,80-90))",
		"AND,((IP-CIDR,10.0.0.0/08),(NETWORK,tcp))",
		"AND,((IP-CIDR,10.0.0.0/8),(NETWORK,tcp),(NETWORK,udp))",
		"AND,((IP-CIDR,256.0.0.0/8),(NETWORK,tcp))",
		strings.Repeat("x", 1<<20),
	} {
		input := strings.Repeat(valid, 3000) + tail
		var want, got bytes.Buffer
		a := goPrepareClassicalAND(strings.NewReader(input), &want)
		b := prepareClassicalAND(strings.NewReader(input), &got)
		if fmt.Sprint(a) != fmt.Sprint(b) || (a == nil && !bytes.Equal(want.Bytes(), got.Bytes())) {
			t.Fatalf("AND mismatch at input length %d: %v vs %v", len(input), a, b)
		}
	}
}

func TestRustExtraction(t *testing.T) {
	input := strings.Repeat(" - IP-CIDR, 1. 2.3.4/32 , no-resolve\r\n-\n11.22.33.44 # comment\nIP-CIDR,1.2.3.4,src\n", 5000)
	for _, text := range []string{input + "IP-CIDR,10.0.0.0/8", input + "IP-CIDR,\xff", strings.Repeat("x", 1<<20)} {
		for _, classical := range []bool{false, true} {
			base, candidate := goProvider, scanProvider
			if classical {
				base, candidate = goClassical, scanClassicalProvider
			}
			var want, got bytes.Buffer
			a := extractProvider(strings.NewReader(text), &want, base)
			b := extractProvider(strings.NewReader(text), &got, candidate)
			if fmt.Sprint(a) != fmt.Sprint(b) || !bytes.Equal(want.Bytes(), got.Bytes()) {
				t.Fatalf("classical=%t: Go %d bytes (%v), Rust %d bytes (%v)", classical, want.Len(), a, got.Len(), b)
			}
			if b == nil && candidate(strings.NewReader(text), func(string) error { return io.ErrClosedPipe }) != io.ErrClosedPipe {
				t.Fatal("lost downstream error")
			}
		}
	}
}

func TestRustRanges(t *testing.T) {
	rng := rand.New(rand.NewSource(91))
	var ranges []ipv4Range
	for i := 0; i < 30000; i++ {
		v := rng.Uint32()
		ranges = append(ranges, ipv4Range{v &^ 255, v})
	}
	ranges = append(ranges, ipv4Range{0, 0}, ipv4Range{1, 2}, ipv4Range{0xffffffff, 0xffffffff})
	if !slices.Equal(mergeIPv4Ranges(slices.Clone(ranges)), rustNormalize(slices.Clone(ranges))) {
		t.Fatal("different normalized ranges")
	}
	dir := t.TempDir()
	left, right := filepath.Join(dir, "left"), filepath.Join(dir, "right")
	for _, step := range []int{3, 5} {
		var data bytes.Buffer
		for _, i := range rng.Perm(20000) {
			fmt.Fprintf(&data, "%s/32\n", ipv4RangeAddress(uint32(i*step)))
		}
		path := left
		if step == 5 {
			path = right
		}
		if err := os.WriteFile(path, data.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var want, got bytes.Buffer
	if err := goIntersect(left, right, &want); err != nil {
		t.Fatal(err)
	}
	if err := intersectCIDRs(left, right, &got); err != nil || !bytes.Equal(want.Bytes(), got.Bytes()) {
		t.Fatalf("different intersection across batch boundaries: %v", err)
	}
}
