//go:build listparser

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Decode the DNS section, not the provider paths. Check only a known local loop.
// The probe address differs from the bind address for a wildcard listener.
func dnsListenerSpec(input io.Reader, managedDNS ...string) (string, error) {
	var config struct {
		DNS struct {
			Enable           bool
			Listen           string
			Nameserver       []string
			Fallback         []string
			NameserverPolicy map[string]any `yaml:"nameserver-policy"`
			DirectNameserver []string       `yaml:"direct-nameserver"`
		}
	}
	dec := yaml.NewDecoder(io.LimitReader(input, maxListBytes+1))
	if err := dec.Decode(&config); err != nil {
		return "", errors.New("could not read DNS listener from YAML")
	}
	if dec.Decode(new(yaml.Node)) != io.EOF {
		return "", errors.New("expected one YAML document")
	}
	// The preflight caller supplies all three dnsmasq fields, even when empty.
	if len(managedDNS) == 3 {
		listen := strings.TrimSpace(config.DNS.Listen)
		if i := strings.LastIndexByte(listen, ':'); i >= 0 && strings.TrimLeft(listen[i+1:], "0") == "1053" {
			return "reserved|1053", nil
		}
	}
	if !config.DNS.Enable {
		return "", nil
	}
	host, portValue, err := net.SplitHostPort(strings.TrimSpace(config.DNS.Listen))
	if err != nil {
		return "", errors.New("enabled DNS requires an IPv4 listen address and port")
	}
	port, err := strconv.ParseUint(portValue, 10, 16)
	if err != nil || port == 0 {
		return "", errors.New("invalid DNS listen port")
	}
	switch host {
	case "", "*":
		host = "0.0.0.0"
	case "localhost":
		host = "127.0.0.1"
	}
	address, err := netip.ParseAddr(host)
	if err != nil || !address.Is4() {
		return "", errors.New("DNS listen address must be IPv4")
	}
	probe := address
	if address.IsUnspecified() {
		probe = netip.MustParseAddr("127.0.0.1")
	}
	spec := fmt.Sprintf("%s|%s|%d", address, probe, port)
	var listenAddresses, localAddresses []string
	if len(managedDNS) >= 2 {
		listenAddresses = strings.Fields(managedDNS[1])
	}
	if len(managedDNS) == 3 {
		localAddresses = strings.Fields(managedDNS[2])
	}
	if len(managedDNS) > 0 && managedDNS[0] != "" && len(config.DNS.Fallback) == 0 &&
		len(config.DNS.NameserverPolicy) == 0 && len(config.DNS.DirectNameserver) == 0 &&
		onlyManagedDNS(config.DNS.Nameserver, managedDNS[0], listenAddresses, localAddresses) {
		return "loop|" + spec, nil
	}
	return spec, nil
}

// Only literal local IPv4 TCP/UDP DNS to the managed listener is conclusive.
// Do not resolve names or interpret encrypted URLs, routing fragments or policies.
func onlyManagedDNS(servers []string, port string, addresses, localAddresses []string) bool {
	if len(servers) == 0 {
		return false
	}
	wildcard := len(addresses) == 0 || slices.Contains(addresses, "0.0.0.0")
	for _, server := range servers {
		server = strings.TrimSpace(server)
		if strings.Contains(server, "://") {
			endpoint, err := url.Parse(server)
			if err != nil || (endpoint.Scheme != "udp" && endpoint.Scheme != "tcp") ||
				endpoint.User != nil || endpoint.Path != "" || endpoint.RawQuery != "" ||
				endpoint.ForceQuery || strings.Contains(server, "#") {
				return false
			}
			server = endpoint.Host
		}
		host, upstreamPort := server, "53"
		if strings.Contains(server, ":") {
			var err error
			host, upstreamPort, err = net.SplitHostPort(server)
			if err != nil {
				return false
			}
		}
		address, err := netip.ParseAddr(host)
		if err != nil || !address.Is4() || upstreamPort != port {
			return false
		}
		if !address.IsLoopback() && !slices.Contains(localAddresses, host) {
			return false
		}
		if !wildcard && !slices.Contains(addresses, host) {
			return false
		}
	}
	return true
}

// Skip only a proven plain rules list. The scan is bounded and sections
// refer to the same file; fallback never needs a full extra copy of the YAML.
func dnsReducedReader(file io.ReaderAt, size int64) (io.Reader, bool) {
	if size < configBudgetThreshold || size > maxListBytes {
		return nil, false
	}
	scan := bufio.NewReaderSize(io.NewSectionReader(file, 0, size), 16<<10)
	start, end, ok := scanPlainCoreRules(int(size), func() ([]byte, int, bool) {
		line, err := scan.ReadSlice('\n')
		return bytes.TrimSuffix(line, []byte("\n")), len(line), err == nil || err == io.EOF
	}, nil)
	if !ok {
		return nil, false
	}
	return io.MultiReader(io.NewSectionReader(file, 0, int64(start)),
		bytes.NewReader(emptyCoreRules),
		io.NewSectionReader(file, int64(end), size-int64(end))), true
}

func dnsListenerFileSpec(file *os.File, info os.FileInfo, managedDNS ...string) (string, error) {
	if reduced, ok := dnsReducedReader(file, info.Size()); ok {
		if spec, err := dnsListenerSpec(reduced, managedDNS...); err == nil {
			// Same open file, and no result reused across config revisions.
			if after, err := file.Stat(); err == nil && after.Size() == info.Size() && after.ModTime().Equal(info.ModTime()) {
				return spec, nil
			}
		}
	}
	return dnsListenerSpec(file, managedDNS...)
}

func runDNSListener(args []string, output io.Writer) error {
	if len(args) == 4 && args[0] == "diagnostics" {
		return writeDNSDiagnostics(output, args[1:])
	}
	if len(args) >= 3 && args[0] == "ready" {
		for _, host := range args[2:] {
			if err := probeLocalDNSListener(host, args[1]); err != nil {
				return err
			}
		}
		return nil
	}
	if len(args) == 4 && args[0] == "local-zone" {
		return probeLocalDNSListener(args[1], args[2], args[3])
	}
	if len(args) == 3 && args[0] == "upstream-fresh" {
		return probeFreshCoreDNSUpstream(args[1], args[2])
	}
	if len(args) == 3 && args[0] == "upstream" {
		return probeCoreDNSUpstream(args[1], args[2])
	}
	if len(args) == 3 && args[0] == "upstream-health" {
		outcome, err := classifyCoreDNSHealth(args[1], args[2])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(output, outcome)
		return err
	}

	if len(args) >= 2 && len(args) <= 5 && args[0] == "config" {
		file, err := os.Open(args[1])
		if err != nil {
			return errors.New("could not open configuration for the DNS listener check")
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxListBytes {
			return errors.New("invalid configuration file for the DNS listener check")
		}
		spec, err := dnsListenerFileSpec(file, info, args[2:]...)
		if err != nil {
			return err
		}
		if spec != "" {
			_, err = fmt.Fprintln(output, spec)
		}
		return err
	}
	// A netstat IPv6 wildcard may be IPv6-only. Ask the kernel only
	// in this ambiguous case, with the same address family as our policy.
	if len(args) == 4 && args[0] == "probe" {
		addr, err := netip.ParseAddr(args[2])
		port, perr := strconv.ParseUint(args[3], 10, 16)
		if err != nil || !addr.Is4() || perr != nil || port == 0 {
			return errors.New("invalid DNS bind probe")
		}
		endpoint := net.JoinHostPort(addr.String(), strconv.FormatUint(port, 10))
		switch args[1] {
		case "tcp":
			conn, err := net.Listen("tcp4", endpoint)
			if err != nil {
				return err
			}
			return conn.Close()
		case "udp":
			conn, err := net.ListenPacket("udp4", endpoint)
			if err != nil {
				return err
			}
			return conn.Close()
		}
	}
	return errors.New("usage: dns-listener config FILE [MANAGED_PORT [LISTEN_ADDRESSES [LOCAL_ADDRESSES]]] | probe tcp|udp IPv4 PORT | ready PORT IPv4 [IPv4 ...] | local-zone IPv4 PORT DOMAIN")
}

func probeLocalDNSListener(host, port string, zone ...string) error {
	address, err := netip.ParseAddr(host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || !address.Is4() || portErr != nil || number == 0 {
		return errors.New("invalid local DNS listener")
	}
	target := net.JoinHostPort(host, port)
	const timeout = 200 * time.Millisecond
	name := "localhost"
	if len(zone) != 0 {
		name = "asclash-local-check." + strings.TrimSuffix(zone[0], ".")
	}
	if len(name) > 253 {
		return errors.New("invalid local DNS name")
	}
	// Do not request recursion. The local answer must work without external DNS.
	query := make([]byte, 12, 64)
	query[5] = 1
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("invalid local DNS label")
		}
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0, 0, 1, 0, 1)
	if _, err := rand.Read(query[:2]); err != nil {
		return err
	}
	matches := func(reply []byte) bool {
		if len(zone) != 0 {
			return matchesDNSHealthReply(query, reply) && reply[2]&0x02 == 0 &&
				(reply[3]&15 == 0 || reply[3]&15 == 3)
		}
		return len(reply) >= 12 && bytes.Equal(reply[:2], query[:2]) && reply[2]&0xf8 == 0x80
	}
	conn, err := net.DialTimeout("udp4", target, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := conn.Write(query); err != nil {
		return err
	}
	var packet [512]byte
	n, err := conn.Read(packet[:])
	if err != nil || !matches(packet[:n]) {
		return errors.New("local DNS listener did not answer over UDP")
	}
	if !matches(dnsTCPRoundTrip(target, query, timeout)) {
		return errors.New("local DNS listener did not answer over TCP")
	}
	return nil
}

func probeCoreDNSUpstream(host, port string) error {
	address, err := netip.ParseAddr(host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || !address.Is4() || portErr != nil || number == 0 {
		return errors.New("invalid Mihomo DNS listener")
	}
	target := net.JoinHostPort(host, port)
	dialer := &net.Dialer{}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, target)
	}}
	// TXT records exercise upstream DNS even when Fake-IP can answer A locally.
	for _, name := range []string{"cloudflare.com.", "google.com."} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		records, err := resolver.LookupTXT(ctx, name)
		cancel()
		if err == nil && len(records) > 0 {
			return nil
		}
	}
	// Some profiles filter TXT or route both control domains through a
	// different path. Still require positive upstream evidence before handoff.
	if outcome, err := classifyCoreDNSHealth(host, port); err == nil && outcome == dnsHealthy {
		return nil
	}
	return errors.New("Mihomo DNS returned no verified upstream answer")
}
