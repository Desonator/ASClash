//go:build listparser

package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func fixtureDNSResponse(query []byte, rcode byte, kind uint16, data []byte) []byte {
	reply := bytes.Clone(query)
	reply[2], reply[3] = 0x81, 0x80|rcode
	if kind == 0 {
		return reply
	}
	if kind == 6 {
		reply[9] = 1 // One authority record.
	} else {
		reply[7] = 1 // One answer record.
	}
	reply = append(reply, 0xc0, 12)
	reply = binary.BigEndian.AppendUint16(reply, kind)
	reply = binary.BigEndian.AppendUint16(reply, 1)
	reply = binary.BigEndian.AppendUint32(reply, 1)
	reply = binary.BigEndian.AppendUint16(reply, uint16(len(data)))
	return append(reply, data...)
}

func TestFreshDNSUsesNewQuestionAndRejectsEmptyNegative(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	seen := make(chan []byte, 3)
	go func() {
		for i := 0; i < 3; i++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var size [2]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				conn.Close()
				return
			}
			query := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(conn, query); err != nil {
				conn.Close()
				return
			}
			seen <- query[12:]
			var reply []byte
			switch i {
			case 0:
				reply = fixtureDNSResponse(query, 0, 16, []byte{1, 'x'})
			case 1:
				reply = fixtureDNSResponse(query, 3, 6, make([]byte, 22))
			default:
				reply = fixtureDNSResponse(query, 3, 0, nil)
			}
			_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
			conn.Close()
		}
	}()
	for i, want := range []bool{true, true, false} {
		if got := freshDNSRoundTrip(listener.Addr().String(), "example.com"); got != want {
			t.Fatalf("round trip %d: got %v; want %v", i, got, want)
		}
	}
	if q1, q2 := <-seen, <-seen; bytes.Equal(q1, q2) {
		t.Fatal("health probe reused a cached question")
	}
}
