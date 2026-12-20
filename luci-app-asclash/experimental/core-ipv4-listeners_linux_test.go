//go:build listparser

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func coreReusePortOption() int {
	if runtime.GOARCH == "mips" || runtime.GOARCH == "mipsle" {
		return 0x200
	}
	return 15
}

func TestCoreIPv4Listeners(t *testing.T) {
	check := func(tcp, udp int, transparent string) error {
		return checkCoreIPv4Listeners(os.Getpid(), tcp, udp, transparent, func() ([]string, error) {
			return []string{"asclash-lan"}, nil
		})
	}
	socket := func(t *testing.T, family, kind, v6only int, listen, transparent bool, bind ...string) int {
		t.Helper()
		fd, err := syscall.Socket(family, kind|syscall.SOCK_CLOEXEC, 0)
		if err == syscall.EAFNOSUPPORT {
			t.Skip("IPv6 sockets are unavailable")
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { syscall.Close(fd) })
		var address syscall.Sockaddr = &syscall.SockaddrInet4{}
		if family == syscall.AF_INET6 {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, v6only); err != nil {
				t.Fatal(err)
			}
			address = &syscall.SockaddrInet6{}
		}
		if transparent {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TRANSPARENT, 1); err != nil {
				if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
					t.Skipf("setting the transparent socket flag requires privileges: %v", err)
				}
				t.Fatal(err)
			}
		}
		if len(bind) != 0 {
			ip := netip.MustParseAddr(bind[0])
			switch sa := address.(type) {
			case *syscall.SockaddrInet4:
				sa.Addr = ip.As4()
			case *syscall.SockaddrInet6:
				sa.Addr = ip.As16()
			}
		}
		if len(bind) > 1 {
			if err := syscall.BindToDevice(fd, bind[1]); err != nil {
				t.Fatal(err)
			}
		}
		if err := syscall.Bind(fd, address); err != nil {
			t.Fatal(err)
		}
		if listen {
			if err := syscall.Listen(fd, 1); err != nil {
				t.Fatal(err)
			}
		}
		addr, err := syscall.Getsockname(fd)
		if err != nil {
			t.Fatal(err)
		}
		if ipv4, ok := addr.(*syscall.SockaddrInet4); ok {
			return ipv4.Port
		}
		return addr.(*syscall.SockaddrInet6).Port
	}
	tcp := socket(t, syscall.AF_INET6, syscall.SOCK_STREAM, 0, true, false)
	udp := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 0, false, false)
	if err := check(tcp, udp, "none"); err != nil {
		if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("pidfd inspection unavailable: %v", err)
		}
		t.Fatalf("dual-stack listeners: %v", err)
	}

	tcp6 := socket(t, syscall.AF_INET6, syscall.SOCK_STREAM, 1, true, false)
	udp6 := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 1, false, false)
	tcpUnlistening := socket(t, syscall.AF_INET6, syscall.SOCK_STREAM, 0, false, false)
	udp4 := socket(t, syscall.AF_INET, syscall.SOCK_DGRAM, 0, false, false)
	tcp4Loopback := socket(t, syscall.AF_INET, syscall.SOCK_STREAM, 0, true, false, "127.0.0.1")
	tcpMappedLoopback := socket(t, syscall.AF_INET6, syscall.SOCK_STREAM, 0, true, false, "::ffff:127.0.0.1")
	for _, tc := range []struct {
		name        string
		tcp         int
		udp         int
		transparent string
	}{
		{"IPv6-only TCP", tcp6, udp, "none"},
		{"IPv6-only UDP", tcp, udp6, "none"},
		{"bound TCP without listen", tcpUnlistening, udp, "none"},
		{"REDIRECT TCP bound to IPv4 loopback", tcp4Loopback, 0, "none"},
		{"REDIRECT TCP bound to mapped IPv4 loopback", tcpMappedLoopback, 0, "none"},
		{"ordinary IPv4 UDP", tcp, udp4, "udp"},
		{"ordinary dual-stack TCP", tcp, udp, "tcp"},
		{"ordinary dual-stack UDP", tcp, udp, "udp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := check(tc.tcp, tc.udp, tc.transparent); err == nil {
				t.Fatal("socket incorrectly accepted for IPv4 interception")
			}
		})
	}
	t.Run("transparent IPv4 and dual-stack sockets", func(t *testing.T) {
		tcp4 := socket(t, syscall.AF_INET, syscall.SOCK_STREAM, 0, true, true)
		udp6 := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 0, false, true)
		if err := check(tcp4, udp6, "both"); err != nil {
			t.Fatal(err)
		}
		if err := checkCoreIPv4Listeners(os.Getpid(), tcp4, udp6, "both", func() ([]string, error) {
			return nil, errors.New("unrestricted listeners do not need an nft snapshot")
		}); err != nil {
			t.Fatal(err)
		}
		if err := check(tcp, udp6, "udp"); err != nil {
			t.Fatalf("ordinary REDIRECT TCP with transparent UDP: %v", err)
		}
		loopbackTCP := socket(t, syscall.AF_INET, syscall.SOCK_STREAM, 0, true, true, "127.0.0.1")
		loopbackUDP := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 0, false, true, "::ffff:127.0.0.1")
		if err := check(loopbackTCP, loopbackUDP, "both"); err != nil {
			t.Fatalf("TPROXY loopback and mapped loopback: %v", err)
		}
		lanTCP := socket(t, syscall.AF_INET, syscall.SOCK_STREAM, 0, true, true, "192.0.2.1")
		lanUDP := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 0, false, true, "::ffff:192.0.2.1")
		if err := check(lanTCP, loopbackUDP, "both"); err == nil {
			t.Error("TPROXY accepted TCP bound only to a LAN address")
		}
		if err := check(loopbackTCP, lanUDP, "both"); err == nil {
			t.Error("TPROXY accepted UDP bound only to a mapped LAN address")
		}
		if err := check(lanTCP, loopbackUDP, "udp"); err == nil {
			t.Error("REDIRECT TCP accepted a listener restricted to one LAN address")
		}
		loTCP := socket(t, syscall.AF_INET, syscall.SOCK_STREAM, 0, true, true, "127.0.0.1", "lo")
		loUDP := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 0, false, true, "::ffff:127.0.0.1", "lo")
		if err := check(loTCP, loopbackUDP, "both"); err == nil {
			t.Error("TPROXY accepted TCP bound to the loopback device")
		}
		if err := check(loopbackTCP, loUDP, "both"); err == nil {
			t.Error("TPROXY accepted UDP bound to the loopback device")
		}
		if iface, err := net.InterfaceByName("asclash-lan"); err == nil {
			lanUDP := socket(t, syscall.AF_INET, syscall.SOCK_DGRAM, 0, false, true, "127.0.0.1", iface.Name)
			if err := check(loopbackTCP, lanUDP, "both"); err != nil {
				t.Fatalf("TPROXY UDP bound to the ingress device: %v", err)
			}
			for _, other := range []string{"asclash-guest", "lo"} {
				devices := func() ([]string, error) { return []string{iface.Name, other}, nil }
				if err := checkCoreIPv4Listeners(os.Getpid(), loopbackTCP, lanUDP, "both", devices); err == nil {
					t.Errorf("accepted UDP without a listener for %s", other)
				}
				if err := checkCoreIPv4Listeners(os.Getpid(), loopbackTCP, loopbackUDP, "both", devices); err != nil {
					t.Errorf("unrestricted listener did not cover %s: %v", other, err)
				}
			}
		}
	})
	t.Run("REDIRECT TCP must cover LAN and loopback", func(t *testing.T) {
		for _, family := range []int{syscall.AF_INET, syscall.AF_INET6} {
			unbound := socket(t, family, syscall.SOCK_STREAM, 0, true, false)
			if err := check(unbound, 0, "none"); err != nil {
				t.Fatalf("address and device wildcard (family %d): %v", family, err)
			}
			address := "0.0.0.0"
			if family == syscall.AF_INET6 {
				address = "::"
			}
			bound := socket(t, family, syscall.SOCK_STREAM, 0, true, false, address, "lo")
			if err := check(bound, 0, "none"); err == nil {
				t.Errorf("REDIRECT accepted a socket restricted to lo (family %d)", family)
			}
		}
	})
	t.Run("REDIRECT requires one IPv4-capable socket", func(t *testing.T) {
		config := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
			var sockErr error
			if err := conn.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, coreReusePortOption(), 1)
			}); err != nil {
				return err
			}
			return sockErr
		}}
		listen := func(t *testing.T, network, host string, port int) *net.TCPListener {
			t.Helper()
			ln, err := config.Listen(context.Background(), network, net.JoinHostPort(host, fmt.Sprint(port)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			return ln.(*net.TCPListener)
		}
		core := listen(t, "tcp4", "0.0.0.0", 0)
		port := core.Addr().(*net.TCPAddr).Port
		dup, err := core.File()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dup.Close() })
		listen(t, "tcp6", "::", port)
		if err := check(port, 0, "none"); err != nil {
			t.Fatalf("a duplicate descriptor and an IPv6-only socket must coexist: %v", err)
		}
		for _, host := range []string{"127.0.0.1", "0.0.0.0"} {
			t.Run(host, func(t *testing.T) {
				listen(t, "tcp4", host, port)
				if err := check(port, 0, "none"); err == nil {
					t.Error("REDIRECT confirmed readiness with a second IPv4 TCP listener")
				}
			})
		}
	})
	t.Run("shared TPROXY ports", func(t *testing.T) {
		for _, tc := range []struct {
			protocol, firstAddr, secondAddr string
			kind, family                    int
		}{
			{"tcp", "::", "::", syscall.SOCK_STREAM, syscall.AF_INET6},
			{"udp", "127.0.0.1", "127.0.0.1", syscall.SOCK_DGRAM, syscall.AF_INET},
			{"tcp", "::", "::ffff:127.0.0.1", syscall.SOCK_STREAM, syscall.AF_INET6},
			{"udp", "0.0.0.0", "127.0.0.1", syscall.SOCK_DGRAM, syscall.AF_INET},
		} {
			t.Run(fmt.Sprintf("%s/%s/%s", tc.protocol, tc.firstAddr, tc.secondAddr), func(t *testing.T) {
				open := func(port int, host string, transparent bool) (int, int) {
					fd, err := syscall.Socket(tc.family, tc.kind|syscall.SOCK_CLOEXEC, 0)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { syscall.Close(fd) })
					if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, coreReusePortOption(), 1); err != nil {
						t.Fatal(err)
					}
					if transparent {
						if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TRANSPARENT, 1); err != nil {
							if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
								t.Skipf("setting the transparent socket flag requires privileges: %v", err)
							}
							t.Fatal(err)
						}
					}
					ip := netip.MustParseAddr(host)
					var address syscall.Sockaddr
					if tc.family == syscall.AF_INET6 {
						if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0); err != nil {
							t.Fatal(err)
						}
						address = &syscall.SockaddrInet6{Port: port, Addr: ip.As16()}
					} else {
						address = &syscall.SockaddrInet4{Port: port, Addr: ip.As4()}
					}
					if err := syscall.Bind(fd, address); err != nil {
						t.Fatal(err)
					}
					if tc.kind == syscall.SOCK_STREAM {
						if err := syscall.Listen(fd, 1); err != nil {
							t.Fatal(err)
						}
					}
					_, listener := coreIPv4Listener(fd)
					return fd, int(listener.Port())
				}
				_, port := open(0, tc.firstAddr, true)
				open(port, "127.0.0.2", false)
				tcp, udp := port, 0
				if tc.protocol == "udp" {
					tcp, udp = 0, port
				}
				if err := check(tcp, udp, tc.protocol); err != nil {
					t.Fatalf("ordinary socket on a different address: %v", err)
				}
				plain, _ := open(port, tc.secondAddr, false)
				if err := check(tcp, udp, tc.protocol); err == nil {
					t.Error("overlapping transparent and ordinary listeners confirmed as ready")
				}
				if err := syscall.SetsockoptInt(plain, syscall.IPPROTO_IP, syscall.IP_TRANSPARENT, 1); err != nil {
					t.Fatal(err)
				}
				if err := check(tcp, udp, tc.protocol); err != nil {
					t.Fatalf("all overlapping listeners are transparent: %v", err)
				}
			})
		}
	})
	t.Run("foreign wildcard sockets", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			port   int
			v6only bool
		}{
			{"IPv6-only", udp6, true},
			{"dual-stack", udp, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// BusyBox prints "udp" for an IPv6 socket too.
				snapshot := fmt.Sprintf("udp 0 0 :::%d :::* %d/fixture\n", tc.port, os.Getpid())
				err := checkForeignCoreListeners(os.Getpid()+1, 0, tc.port, "udp", strings.NewReader(snapshot))
				if (err == nil) != tc.v6only {
					t.Fatalf("foreign %s wildcard: %v", tc.name, err)
				}
			})
		}
		for _, tc := range []struct {
			port   int
			v6only bool
		}{{tcp6, true}, {tcp, false}} {
			snapshot := fmt.Sprintf("tcp 0 0 :::%d :::* LISTEN %d/fixture\n", tc.port, os.Getpid())
			for _, protocol := range []string{"none", "udp"} {
				err := checkForeignCoreListeners(os.Getpid()+1, tc.port, 0, protocol, strings.NewReader(snapshot))
				if (err == nil) != tc.v6only {
					t.Errorf("foreign REDIRECT TCP wildcard (IPv6-only=%t, transparent=%s): %v", tc.v6only, protocol, err)
				}
			}
		}
	})
}

func TestForeignCoreListeners(t *testing.T) {
	for _, tc := range []struct {
		name, snapshot, protocol string
		conflict                 bool
	}{
		{"owned by core", "udp 0 0 127.0.0.1:7894 0.0.0.0:* 42/clash", "udp", false},
		{"foreign wildcard", "udp 0 0 0.0.0.0:7894 0.0.0.0:* 43/dnsmasq", "udp", true},
		{"mapped IPv4", "udp6 0 0 ::ffff:127.0.0.1:7894 :::* 43/other", "udp", true},
		{"unknown owner", "udp 0 0 127.0.0.1:7894 0.0.0.0:* -", "udp", true},
		{"unavailable foreign owner", "udp 0 0 :::7894 :::* 999999999/other", "udp", true},
		{"other address", "udp 0 0 192.0.2.1:7894 0.0.0.0:* 43/other", "udp", false},
		{"IPv6 loopback", "udp 0 0 ::1:7894 :::* 43/other", "udp", false},
		{"foreign REDIRECT wildcard", "tcp 0 0 0.0.0.0:7894 0.0.0.0:* LISTEN 43/other", "udp", true},
		{"foreign REDIRECT LAN address", "tcp 0 0 192.0.2.1:7894 0.0.0.0:* LISTEN 43/other", "none", true},
		{"foreign REDIRECT mapped LAN address", "tcp6 0 0 ::ffff:192.0.2.1:7894 :::* LISTEN 43/other", "udp", true},
		{"REDIRECT unknown owner", "tcp 0 0 192.0.2.1:7894 0.0.0.0:* LISTEN -", "none", true},
		{"REDIRECT owned by core", "tcp 0 0 0.0.0.0:7894 0.0.0.0:* LISTEN 42/clash", "none", false},
		{"REDIRECT IPv6 address", "tcp 0 0 ::1:7894 :::* LISTEN 43/other", "none", false},
		{"REDIRECT independent UDP", "udp 0 0 192.0.2.1:7894 0.0.0.0:* 43/other", "none", false},
		{"other TCP port", "tcp 0 0 192.0.2.1:17893 0.0.0.0:* LISTEN 43/other", "none", false},
		{"TCP TPROXY ignores other address", "tcp 0 0 192.0.2.1:7894 0.0.0.0:* LISTEN 43/other", "tcp", false},
		{"foreign TCP", "tcp 0 0 127.0.0.1:7894 0.0.0.0:* LISTEN 43/other", "tcp", true},
		{"TCP connection", "tcp 0 0 127.0.0.1:7894 192.0.2.1:88 ESTABLISHED 43/other", "tcp", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkForeignCoreListeners(42, 7894, 7894, tc.protocol, strings.NewReader(tc.snapshot))
			if (err != nil) != tc.conflict {
				t.Fatalf("conflict = %v, error = %v", tc.conflict, err)
			}
		})
	}
}

func TestCoreTPROXYIngress(t *testing.T) {
	const explicit = `{"rule":{"family":"inet","table":"clash","chain":"mangle","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lan0"}},{"jump":{"target":"CLASH_MARK"}}]}}`
	const output = `{"rule":{"family":"inet","table":"clash","chain":"output","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":3}}]}}`
	const exclude = `{"rule":{"family":"inet","table":"clash","chain":"mangle","expr":[{"jump":{"target":"CLASH_MARK"}}]}}`
	for _, tc := range []struct {
		name, rules string
		want        []string
	}{
		{"one ingress", explicit, []string{"lan0"}},
		{"ingress with local output", explicit + "," + output, []string{"lan0", "lo"}},
		{"exclude ignores bound socket", exclude, nil},
		{"no verified ingress", output, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := coreTPROXYIngress([]byte(`{"nftables":[` + tc.rules + `]}`))
			if (err != nil) != (tc.want == nil) || !slices.Equal(got, tc.want) {
				t.Fatalf("ingress = %v, error = %v, want %v", got, err, tc.want)
			}
		})
	}
}
