//go:build listparser

package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

func writeDNSDiagnostics(output io.Writer, targets []string) error {
	addresses, _ := net.InterfaceAddrs()
	for i, name := range []string{"main", "core", "wan"} {
		target := targets[i]
		if target != "disabled" && !localDNSDiagnosticTarget(target, addresses) {
			target = "unavailable"
		}
		if _, err := fmt.Fprintf(output, "target|%s|%s\n", name, target); err != nil {
			return err
		}
		if target == "disabled" || target == "unavailable" {
			continue
		}
		for _, network := range []string{"udp", "tcp"} {
			var id [2]byte
			if _, err := rand.Read(id[:]); err != nil {
				return err
			}
			// A fixed public A query measures the local listener, including any cache or Fake-IP answer.
			query := []byte{id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
			start := time.Now()
			var reply []byte
			if network == "tcp" {
				reply = dnsTCPRoundTrip(target, query, time.Second)
			} else {
				reply = dnsDiagnosticUDP(target, query)
			}
			if _, err := fmt.Fprintf(output, "probe|%s|%s|%s|%d\n", name, network,
				dnsDiagnosticOutcome(query, reply), time.Since(start).Milliseconds()); err != nil {
				return err
			}
		}
	}
	return nil
}

func localDNSDiagnosticTarget(target string, addresses []net.Addr) bool {
	endpoint, err := netip.ParseAddrPort(target)
	if err != nil || !endpoint.Addr().Is4() || endpoint.Port() == 0 {
		return false
	}
	if endpoint.Addr().IsLoopback() {
		return true
	}
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr() == endpoint.Addr() {
			return true
		}
	}
	return false
}

func dnsDiagnosticUDP(target string, query []byte) []byte {
	conn, err := net.DialTimeout("udp4", target, time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if conn.SetDeadline(time.Now().Add(time.Second)) != nil {
		return nil
	}
	if _, err := conn.Write(query); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func dnsDiagnosticOutcome(query, reply []byte) string {
	if len(reply) == 0 {
		return "no-reply"
	}
	if len(reply) < len(query) || reply[0] != query[0] || reply[1] != query[1] ||
		reply[2]&0xf8 != 0x80 || binary.BigEndian.Uint16(reply[4:]) != 1 ||
		!strings.EqualFold(string(reply[12:len(query)]), string(query[12:])) {
		return "invalid"
	}
	if reply[2]&2 != 0 {
		return "truncated"
	}
	if code := reply[3] & 15; code != 0 {
		return fmt.Sprintf("rcode-%d", code)
	}
	if binary.BigEndian.Uint16(reply[6:]) == 0 {
		return "empty"
	}
	end := skipDNSName(reply, len(query))
	if end < 0 || end+10 > len(reply) || end+10+int(binary.BigEndian.Uint16(reply[end+8:])) > len(reply) {
		return "invalid"
	}
	return "answer"
}

func probeFreshCoreDNSUpstream(host, port string) error {
	address, err := netip.ParseAddr(host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || !address.Is4() || portErr != nil || number == 0 {
		return errors.New("invalid Mihomo DNS listener")
	}
	for _, zone := range []string{"cloudflare.com", "google.com"} {
		if freshDNSRoundTrip(net.JoinHostPort(host, port), zone) {
			return nil
		}
	}
	return errors.New("Mihomo DNS returned no fresh upstream answer")
}

// A random TXT name bypasses positive answers still in Mihomo's cache.
// An authoritative negative response is useful too, but a synthetic empty
// NXDOMAIN, REFUSED or SERVFAIL is not evidence of a working upstream.
func freshDNSRoundTrip(target, zone string) bool {
	var nonce [10]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false
	}
	query := make([]byte, 12, 72)
	copy(query[:2], nonce[:2])
	query[2], query[5] = 1, 1 // Recursion Desired, one question.
	for _, label := range strings.Split("asclash-check-"+hex.EncodeToString(nonce[2:])+"."+zone, ".") {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0, 0, 16, 0, 1) // TXT, IN.
	return freshDNSReplyOK(query, dnsTCPRoundTrip(target, query, time.Second))
}

func dnsTCPRoundTrip(target string, query []byte, timeout time.Duration) []byte {
	conn, err := net.DialTimeout("tcp4", target, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if conn.SetDeadline(time.Now().Add(timeout)) != nil {
		return nil
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err = conn.Write(append(frame, query...)); err != nil {
		return nil
	}
	var size [2]byte
	if _, err = io.ReadFull(conn, size[:]); err != nil {
		return nil
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < 12 || n > 4096 {
		return nil
	}
	reply := make([]byte, n)
	if _, err = io.ReadFull(conn, reply); err != nil {
		return nil
	}
	return reply
}

// Only skip a wire name: following compression pointers is unnecessary
// for finding resource record types and could permit pointer loops.
func skipDNSName(msg []byte, off int) int {
	for off < len(msg) {
		n := int(msg[off])
		switch {
		case n == 0:
			return off + 1
		case n&0xc0 == 0xc0:
			if off+1 < len(msg) && ((n&0x3f)<<8|int(msg[off+1])) < off {
				return off + 2
			}
			return -1
		case n > 63:
			return -1
		}
		off += n + 1
	}
	return -1
}

func freshDNSReplyOK(query, reply []byte) bool {
	if len(query) < 12 || len(reply) < 12 || binary.BigEndian.Uint16(query) != binary.BigEndian.Uint16(reply) ||
		reply[2]&0xfa != 0x80 || binary.BigEndian.Uint16(reply[4:]) != 1 {
		return false
	}
	rcode := reply[3] & 15
	if rcode != 0 && rcode != 3 {
		return false
	}
	end := skipDNSName(reply, 12)
	if end < 0 || end+4 != len(query) || end+4 > len(reply) ||
		!strings.EqualFold(string(query[12:]), string(reply[12:end+4])) {
		return false
	}
	off := end + 4
	answers, authority := int(binary.BigEndian.Uint16(reply[6:])), int(binary.BigEndian.Uint16(reply[8:]))
	for i := 0; i < answers+authority; i++ {
		head := skipDNSName(reply, off)
		if head < 0 || head+10 > len(reply) {
			return false
		}
		kind, class := binary.BigEndian.Uint16(reply[head:]), binary.BigEndian.Uint16(reply[head+2:])
		dataLen := int(binary.BigEndian.Uint16(reply[head+8:]))
		off = head + 10 + dataLen
		if off > len(reply) {
			return false
		}
		if class == 1 && ((i < answers && rcode == 0 && kind == 16 && dataLen > 0) ||
			(i >= answers && kind == 6 && dataLen >= 22)) {
			return true
		}
	}
	return false
}
