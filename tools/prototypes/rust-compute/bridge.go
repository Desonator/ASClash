//go:build cgo && rustcompute

package main

/*
#include <stdint.h>
#include <stddef.h>
size_t provider(const void *, size_t, void *, int);
size_t normalize(void *, size_t);
void sort_mrs(void *, size_t);
size_t nft_ranges(const void *, size_t, void *);
size_t simple_and(const void *, size_t, void *);
size_t intersections(const void *, size_t, const void *, size_t, void *, void *, size_t);
*/
import "C"

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math/bits"
	"slices"
	"strconv"
	"unsafe"
)

// A single call crosses the ABI per batch, never per address. All slices
// contain plain data, have distinct storage and are borrowed synchronously.
func scanProvider(input io.Reader, emit func(string) error) error {
	return scanBatch(input, emit, 0)
}

func scanClassicalProvider(input io.Reader, emit func(string) error) error {
	return scanBatch(input, emit, 1)
}

func batchScanner(input io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(input)
	s.Buffer(make([]byte, 65536), 1<<20)
	s.Split(func(data []byte, eof bool) (int, []byte, error) {
		if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i+1], nil
		}
		if eof && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	return s
}

func scanBatch(input io.Reader, emit func(string) error, classical C.int) error {
	s := batchScanner(input)
	var out []byte
	for s.Scan() {
		data := s.Bytes()
		if cap(out) < len(data)+1 {
			out = make([]byte, len(data)+1)
		}
		n := C.provider(unsafe.Pointer(&data[0]), C.size_t(len(data)), unsafe.Pointer(&out[0]), classical)
		// Unicode case folding, TrimSpace and replacement of malformed
		// runes must match Go exactly, including non-ASCII option names.
		if n == ^C.size_t(0) {
			if err := goClassical(bytes.NewReader(data), emit); err != nil {
				return err
			}
			continue
		}
		for rows := out[:n]; len(rows) > 0; {
			row, rest, ok := bytes.Cut(rows, []byte{'\n'})
			if !ok {
				return io.ErrUnexpectedEOF
			}
			if err := emit(string(row)); err != nil {
				return err
			}
			rows = rest
		}
	}
	return s.Err()
}

func rustSortMRS[T ~[19]byte](rows []T) {
	if len(rows) > 1 {
		C.sort_mrs(unsafe.Pointer(&rows[0]), C.size_t(len(rows)))
	}
}

func prepareClassicalAND(input io.Reader, output io.Writer) error {
	s := batchScanner(input)
	var out []byte
	for s.Scan() {
		data := s.Bytes()
		if cap(out) < len(data)+1 {
			out = make([]byte, len(data)+1)
		}
		n := C.simple_and(unsafe.Pointer(&data[0]), C.size_t(len(data)), unsafe.Pointer(&out[0]))
		if n == ^C.size_t(0) {
			if err := goPrepareClassicalAND(bytes.NewReader(data), output); err != nil {
				return err
			}
		} else if n != 0 {
			if _, err := output.Write(out[:n]); err != nil {
				return err
			}
		}
	}
	return s.Err()
}

func renderSet(w *bufio.Writer, path, name string) error {
	ranges, err := readRanges(path)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "add set inet clash %s { type ipv4_addr; flags interval; auto-merge; }\n", name); err != nil {
		return err
	}
	var out [512 * 33]byte
	for batch := range slices.Chunk(ranges, 28000) {
		fmt.Fprintf(w, "add element inet clash %s { ", name)
		first := true
		for rows := range slices.Chunk(batch, 512) {
			if !first {
				w.WriteString(", ")
			}
			first = false
			n := C.nft_ranges(unsafe.Pointer(&rows[0]), C.size_t(len(rows)), unsafe.Pointer(&out[0]))
			if _, err := w.Write(out[:n]); err != nil {
				return err
			}
		}
		if _, err := w.WriteString(" }\n"); err != nil {
			return err
		}
	}
	return nil
}

func rustNormalize(rows []ipv4Range) []ipv4Range {
	if len(rows) == 0 {
		return rows
	}
	n := C.normalize(unsafe.Pointer(&rows[0]), C.size_t(len(rows)))
	return rows[:n]
}

func intersectCIDRs(leftPath, rightPath string, output io.Writer) error {
	left, err := readRanges(leftPath)
	if err != nil {
		return err
	}
	right, err := readRanges(rightPath)
	if err != nil || len(left) == 0 || len(right) == 0 {
		return err
	}
	var pos [2]C.size_t
	var batch [1024]ipv4Range
	var buf [19]byte
	w := bufio.NewWriter(output)
	for {
		n := C.intersections(unsafe.Pointer(&left[0]), C.size_t(len(left)),
			unsafe.Pointer(&right[0]), C.size_t(len(right)), unsafe.Pointer(&pos[0]),
			unsafe.Pointer(&batch[0]), C.size_t(len(batch)))
		for _, span := range batch[:n] {
			first, last := uint64(span.first), uint64(span.last)
			for first <= last {
				power := min(bits.TrailingZeros64(first), bits.Len64(last-first+1)-1)
				line := ipv4RangeAddress(uint32(first)).AppendTo(buf[:0])
				line = strconv.AppendUint(append(line, '/'), uint64(32-power), 10)
				if _, err := w.Write(append(line, '\n')); err != nil {
					return err
				}
				first += uint64(1) << power
			}
		}
		if n < C.size_t(len(batch)) {
			return w.Flush()
		}
	}
}
