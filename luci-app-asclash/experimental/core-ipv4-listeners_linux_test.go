//go:build listparser

package main

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

func TestCoreIPv4Listeners(t *testing.T) {
	socket := func(t *testing.T, kind, v6only int, listen bool) int {
		t.Helper()
		fd, err := syscall.Socket(syscall.AF_INET6, kind|syscall.SOCK_CLOEXEC, 0)
		if err == syscall.EAFNOSUPPORT {
			t.Skip("IPv6 sockets are unavailable")
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { syscall.Close(fd) })
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, v6only); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Bind(fd, &syscall.SockaddrInet6{}); err != nil {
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
		return addr.(*syscall.SockaddrInet6).Port
	}
	tcp := socket(t, syscall.SOCK_STREAM, 0, true)
	udp := socket(t, syscall.SOCK_DGRAM, 0, false)
	if err := checkCoreIPv4Listeners(os.Getpid(), tcp, udp); err != nil {
		if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("pidfd inspection unavailable: %v", err)
		}
		t.Fatalf("dual-stack listeners: %v", err)
	}

	tcp6 := socket(t, syscall.SOCK_STREAM, 1, true)
	udp6 := socket(t, syscall.SOCK_DGRAM, 1, false)
	tcpUnlistening := socket(t, syscall.SOCK_STREAM, 0, false)
	for _, tc := range []struct {
		name string
		tcp  int
		udp  int
	}{
		{"IPv6-only TCP", tcp6, udp},
		{"IPv6-only UDP", tcp, udp6},
		{"bound TCP without listen", tcpUnlistening, udp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkCoreIPv4Listeners(os.Getpid(), tc.tcp, tc.udp); err == nil {
				t.Fatal("socket incorrectly accepted for IPv4 interception")
			}
		})
	}
}
