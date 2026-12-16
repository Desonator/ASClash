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
		name     string
		tcp, udp string
		expect   dnsHealthState
	}{
		{"refused", "refused", "refused", dnsUnknown},
		{"synthetic-empty-NXDOMAIN", "nxdomain", "nxdomain", dnsUnknown},
		{"SERVFAIL-across-all-controls", "servfail", "servfail", dnsNotReachable},
		{"independent-zone-SOA-with-TXT-denied", "soa", "soa", dnsHealthy},
		{"UDP timeout with healthy TCP", "soa", "drop", dnsNotReachable},
		{"TCP unavailable with healthy UDP", "drop", "soa", dnsNotReachable},
		{"UDP REFUSED with healthy TCP", "soa", "refused", dnsUnknown},
		{"UDP truncation with successful TCP fallback", "soa", "truncated", dnsHealthy},
		{"UDP truncation with policy-only fallback", "refused", "truncated", dnsUnknown},
		{"Unmatched truncated response", "soa", "unmatched", dnsUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			udp, err := net.ListenPacket("udp4", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			go func() {
				var packet [4096]byte
				for {
					n, addr, err := udp.ReadFrom(packet[:])
					if err != nil {
						return
					}
					if reply := dnsHealthTestReply(packet[:n], tc.udp); reply != nil {
						_, _ = udp.WriteTo(reply, addr)
					}
				}
			}()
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
						if response := dnsHealthTestReply(query, tc.tcp); response != nil {
							_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...))
						}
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

func dnsHealthTestReply(query []byte, behavior string) []byte {
	if behavior == "drop" || len(query) < 17 {
		return nil
	}
	reply := append([]byte(nil), query...)
	reply[2], reply[3] = 0x81, 0x85 // REFUSED unless the case says otherwise.
	switch behavior {
	case "soa":
		if strings.Contains(string(query), "\x07example\x03net") &&
			binary.BigEndian.Uint16(query[len(query)-4:]) == 6 {
			reply[3], reply[9] = 0x83, 1
			reply = append(reply, 0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 30, 0, 22)
			reply = append(reply, make([]byte, 22)...)
		}
	case "nxdomain":
		reply[3] = 0x83
	case "servfail":
		reply[3] = 0x82
	case "truncated", "unmatched":
		reply[2], reply[3] = 0x83, 0x80
		if behavior == "unmatched" {
			reply[0] ^= 0xff
		}
	}
	return reply
}
