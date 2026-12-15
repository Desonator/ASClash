//go:build listparser

package main

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
)

func TestDNSHealthPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rcode  byte
		soa    bool
		expect dnsHealthState
	}{
		{"refused", 5, false, dnsUnknown},
		{"synthetic-empty-NXDOMAIN", 3, false, dnsUnknown},
		{"SERVFAIL-across-all-controls", 2, false, dnsNotReachable},
		{"independent-zone-SOA-with-TXT-denied", 5, true, dnsHealthy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						var h [2]byte
						if _, err := io.ReadFull(conn, h[:]); err != nil {
							return
						}
						query := make([]byte, binary.BigEndian.Uint16(h[:]))
						if _, err := io.ReadFull(conn, query); err != nil {
							return
						}
						response := append([]byte(nil), query...)
						response[2], response[3] = 0x81, 0x80|tc.rcode
						if tc.soa && strings.Contains(string(query), "\x07example\x03net") &&
							binary.BigEndian.Uint16(query[len(query)-4:]) == 6 {
							response[3], response[9] = 0x83, 1
							response = append(response, 0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 30, 0, 22)
							response = append(response, make([]byte, 22)...)
						}
						_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...))
					}()
				}
			}()
			host, port, _ := net.SplitHostPort(listener.Addr().String())
			got, err := classifyCoreDNSHealth(host, port)
			if err != nil || got != tc.expect {
				t.Fatalf("got %q (%v), want %q", got, err, tc.expect)
			}
		})
	}
}
