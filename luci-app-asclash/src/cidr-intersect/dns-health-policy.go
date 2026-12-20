//go:build listparser

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type dnsHealthState string

const (
	dnsHealthy      dnsHealthState = "healthy"
	dnsUnknown      dnsHealthState = "inconclusive"
	dnsNotReachable dnsHealthState = "failed"
)

func classifyCoreDNSHealth(host, port string) (dnsHealthState, error) {
	address, addrErr := netip.ParseAddr(host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if addrErr != nil || !address.Is4() || portErr != nil || number == 0 {
		return dnsUnknown, errors.New("invalid Mihomo DNS listener")
	}
	target := net.JoinHostPort(host, port)
	tcpResult := make(chan dnsHealthState, 1)
	go func() { tcpResult <- classifyDNSHealthTransport("tcp4", target) }()
	udp := classifyDNSHealthTransport("udp4", target)
	tcp := <-tcpResult
	switch {
	case tcp == dnsNotReachable || udp == dnsNotReachable:
		return dnsNotReachable, nil
	case tcp == dnsHealthy && udp == dnsHealthy:
		return dnsHealthy, nil
	default:
		return dnsUnknown, nil
	}
}

func classifyDNSHealthTransport(network, target string) dnsHealthState {
	type control struct {
		zone string
		kind uint16
	}
	// A third independent zone and a different record type avoid treating a
	// TXT filter or a domain policy as a total DNS failure. Do not probe A or
	// AAAA: Mihomo could answer those locally in Fake-IP mode.
	controls := []control{{"cloudflare.com", 16}, {"google.com", 16}, {"example.net", 6}}
	results := make(chan dnsHealthState, len(controls))
	for _, c := range controls {
		go func() { results <- dnsHealthExchange(network, target, c.zone, c.kind) }()
	}
	outcome := dnsNotReachable
	for range controls {
		switch <-results {
		case dnsHealthy:
			return dnsHealthy
		case dnsUnknown:
			outcome = dnsUnknown
		}
	}
	return outcome
}

func dnsHealthExchange(network, target, zone string, kind uint16) dnsHealthState {
	var nonce [10]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return dnsUnknown
	}
	query := make([]byte, 12, 72)
	copy(query[:2], nonce[:2])
	query[2], query[5] = 1, 1
	for _, label := range strings.Split("asclash-check-"+hex.EncodeToString(nonce[2:])+"."+zone, ".") {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = binary.BigEndian.AppendUint16(append(query, 0), kind)
	query = binary.BigEndian.AppendUint16(query, 1)

	deadline := time.Now().Add(2 * time.Second)
	outcome, truncated := dnsHealthRoundTrip(network, target, query, kind, deadline)
	if !truncated {
		return outcome
	}
	// A matching truncated UDP response proves the UDP path can reply but
	// the full records must come from TCP. A failed fallback is inconclusive
	// for UDP; the independent TCP probes judge overall TCP health.
	outcome, _ = dnsHealthRoundTrip("tcp4", target, query, kind, deadline)
	if outcome == dnsHealthy {
		return dnsHealthy
	}
	return dnsUnknown
}

func dnsHealthRoundTrip(network, target string, query []byte, kind uint16, deadline time.Time) (dnsHealthState, bool) {
	timeout := min(time.Until(deadline), time.Second)
	if timeout <= 0 {
		return dnsNotReachable, false
	}
	conn, err := net.DialTimeout(network, target, timeout)
	if err != nil {
		return dnsNotReachable, false
	}
	defer conn.Close()
	if conn.SetDeadline(deadline) != nil {
		return dnsUnknown, false
	}
	if network == "udp4" {
		if _, err = conn.Write(query); err != nil {
			return dnsNotReachable, false
		}
		var packet [4096]byte
		n, err := conn.Read(packet[:])
		if err != nil {
			return dnsNotReachable, false
		}
		reply := packet[:n]
		if matchesDNSHealthReply(query, reply) && reply[2]&0x02 != 0 {
			return dnsUnknown, true
		}
		return assessDNSHealthReply(query, reply, kind), false
	}
	if _, err = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return dnsNotReachable, false
	}
	var size [2]byte
	if _, err = io.ReadFull(conn, size[:]); err != nil {
		return dnsNotReachable, false
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < len(query) || n > 4096 {
		return dnsUnknown, false
	}
	reply := make([]byte, n)
	if _, err = io.ReadFull(conn, reply); err != nil {
		return dnsNotReachable, false
	}
	return assessDNSHealthReply(query, reply, kind), false
}

func skipHealthDNSName(msg []byte, off int) int {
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

func matchesDNSHealthReply(query, reply []byte) bool {
	return len(query) >= 17 && len(reply) >= len(query) && bytes.Equal(query[:2], reply[:2]) &&
		reply[2]&0xf8 == 0x80 && binary.BigEndian.Uint16(reply[4:]) == 1 &&
		bytes.EqualFold(query[12:], reply[12:len(query)])
}

func assessDNSHealthReply(query, reply []byte, kind uint16) dnsHealthState {
	if !matchesDNSHealthReply(query, reply) || reply[2]&0x02 != 0 {
		return dnsUnknown
	}
	rcode := reply[3] & 15
	switch rcode {
	case 2: // SERVFAIL, unlike REFUSED, is an explicit resolution failure.
		return dnsNotReachable
	case 0, 3:
	default:
		return dnsUnknown
	}
	off := len(query)
	answers, authority := int(binary.BigEndian.Uint16(reply[6:])), int(binary.BigEndian.Uint16(reply[8:]))
	found := false
	for i := 0; i < answers+authority; i++ {
		head := skipHealthDNSName(reply, off)
		if head < 0 || head+10 > len(reply) {
			return dnsUnknown
		}
		typ, class := binary.BigEndian.Uint16(reply[head:]), binary.BigEndian.Uint16(reply[head+2:])
		dataLen := int(binary.BigEndian.Uint16(reply[head+8:]))
		off = head + 10 + dataLen
		if off > len(reply) {
			return dnsUnknown
		}
		if class == 1 && ((i < answers && rcode == 0 && typ == kind &&
			((kind == 16 && dataLen > 0) || (kind == 6 && dataLen >= 22))) ||
			(i >= answers && typ == 6 && dataLen >= 22)) {
			found = true
		}
	}
	if found {
		return dnsHealthy
	}
	// An empty, well-formed negative answer can be synthesized by policy.
	// Neither let it open the DNS handoff nor use it to condemn the upstream.
	return dnsUnknown
}
