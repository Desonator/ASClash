//go:build listparser

package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
)

func TestCoreIPv4Listeners(t *testing.T) {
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
	if err := checkCoreIPv4Listeners(os.Getpid(), tcp, udp, "none"); err != nil {
		if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("pidfd inspection unavailable: %v", err)
		}
		t.Fatalf("dual-stack listeners: %v", err)
	}

	tcp6 := socket(t, syscall.AF_INET6, syscall.SOCK_STREAM, 1, true, false)
	udp6 := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 1, false, false)
	tcpUnlistening := socket(t, syscall.AF_INET6, syscall.SOCK_STREAM, 0, false, false)
	udp4 := socket(t, syscall.AF_INET, syscall.SOCK_DGRAM, 0, false, false)
	for _, tc := range []struct {
		name        string
		tcp         int
		udp         int
		transparent string
	}{
		{"IPv6-only TCP", tcp6, udp, "none"},
		{"IPv6-only UDP", tcp, udp6, "none"},
		{"bound TCP without listen", tcpUnlistening, udp, "none"},
		{"ordinary IPv4 UDP", tcp, udp4, "udp"},
		{"ordinary dual-stack TCP", tcp, udp, "tcp"},
		{"ordinary dual-stack UDP", tcp, udp, "udp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkCoreIPv4Listeners(os.Getpid(), tc.tcp, tc.udp, tc.transparent); err == nil {
				t.Fatal("socket incorrectly accepted for IPv4 interception")
			}
		})
	}
	t.Run("transparent IPv4 and dual-stack sockets", func(t *testing.T) {
		tcp4 := socket(t, syscall.AF_INET, syscall.SOCK_STREAM, 0, true, true)
		udp6 := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 0, false, true)
		if err := checkCoreIPv4Listeners(os.Getpid(), tcp4, udp6, "both"); err != nil {
			t.Fatal(err)
		}
		if err := checkCoreIPv4Listeners(os.Getpid(), tcp, udp6, "udp"); err != nil {
			t.Fatalf("ordinary REDIRECT TCP with transparent UDP: %v", err)
		}
		loopbackTCP := socket(t, syscall.AF_INET, syscall.SOCK_STREAM, 0, true, true, "127.0.0.1")
		loopbackUDP := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 0, false, true, "::ffff:127.0.0.1")
		if err := checkCoreIPv4Listeners(os.Getpid(), loopbackTCP, loopbackUDP, "both"); err != nil {
			t.Fatalf("TPROXY loopback and mapped loopback: %v", err)
		}
		lanTCP := socket(t, syscall.AF_INET, syscall.SOCK_STREAM, 0, true, true, "192.0.2.1")
		lanUDP := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 0, false, true, "::ffff:192.0.2.1")
		if err := checkCoreIPv4Listeners(os.Getpid(), lanTCP, loopbackUDP, "both"); err == nil {
			t.Error("TPROXY accepted TCP bound only to a LAN address")
		}
		if err := checkCoreIPv4Listeners(os.Getpid(), loopbackTCP, lanUDP, "both"); err == nil {
			t.Error("TPROXY accepted UDP bound only to a mapped LAN address")
		}
		if err := checkCoreIPv4Listeners(os.Getpid(), lanTCP, loopbackUDP, "udp"); err != nil {
			t.Fatalf("REDIRECT TCP must not inherit the TPROXY bind check: %v", err)
		}
		loTCP := socket(t, syscall.AF_INET, syscall.SOCK_STREAM, 0, true, true, "127.0.0.1", "lo")
		loUDP := socket(t, syscall.AF_INET6, syscall.SOCK_DGRAM, 0, false, true, "::ffff:127.0.0.1", "lo")
		if err := checkCoreIPv4Listeners(os.Getpid(), loTCP, loopbackUDP, "both"); err == nil {
			t.Error("TPROXY accepted TCP bound to the loopback device")
		}
		if err := checkCoreIPv4Listeners(os.Getpid(), loopbackTCP, loUDP, "both"); err == nil {
			t.Error("TPROXY accepted UDP bound to the loopback device")
		}
		if iface, err := net.InterfaceByName("asclash-lan"); err == nil {
			lanUDP := socket(t, syscall.AF_INET, syscall.SOCK_DGRAM, 0, false, true, "127.0.0.1", iface.Name)
			if err := checkCoreIPv4Listeners(os.Getpid(), loopbackTCP, lanUDP, "both"); err != nil {
				t.Fatalf("TPROXY UDP bound to the ingress device: %v", err)
			}
		}
	})
}
