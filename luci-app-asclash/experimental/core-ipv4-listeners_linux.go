//go:build listparser

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func runCoreIPv4Listeners(args []string) error {
	if len(args) != 4 {
		return errors.New("usage: core-ipv4-listeners PID TCP_PORT_OR_0 UDP_PORT_OR_0 none|tcp|udp|both")
	}
	pid, pidErr := strconv.ParseInt(args[0], 10, 32)
	tcp, tcpErr := strconv.ParseUint(args[1], 10, 16)
	udp, udpErr := strconv.ParseUint(args[2], 10, 16)
	if pidErr != nil || pid < 2 || tcpErr != nil || udpErr != nil || tcp == 0 && udp == 0 {
		return errors.New("invalid core PID or listener ports")
	}
	switch args[3] {
	case "none", "tcp", "udp", "both":
		return checkCoreIPv4Listeners(int(pid), int(tcp), int(udp), args[3])
	default:
		return errors.New("invalid transparent listener protocol")
	}
}

func checkCoreIPv4Listeners(pid, tcp, udp int, transparent string) error {
	// The supported OpenWrt architectures use the common syscall numbers,
	// with the Linux o32 syscall base on MIPS.
	var base uintptr
	switch runtime.GOARCH {
	case "amd64", "arm", "arm64":
	case "mips", "mipsle":
		base = 4000
	default:
		return errors.New("core IPv4 listener inspection is unavailable on this architecture")
	}
	const pidfdOpen, pidfdGetfd = 434, 438
	pidfd, _, errno := syscall.Syscall(base+pidfdOpen, uintptr(pid), 0, 0)
	if errno != 0 {
		return fmt.Errorf("open core PID for IPv4 listener inspection: %w", errno)
	}
	defer syscall.Close(int(pidfd))

	dir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read core socket descriptors: %w", err)
	}
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(dir, entry.Name()))
		if err != nil || !strings.HasPrefix(target, "socket:[") {
			continue
		}
		fd, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil {
			continue
		}
		copyFD, _, errno := syscall.Syscall(base+pidfdGetfd, pidfd, uintptr(fd), 0)
		if errno == syscall.EBADF {
			continue // The core closed this descriptor after the directory read.
		}
		if errno != 0 {
			return fmt.Errorf("inspect core socket for IPv4 support: %w", errno)
		}
		kind, port := coreIPv4Listener(int(copyFD))
		if kind == syscall.SOCK_STREAM && tcp != 0 && port == tcp {
			if transparent != "tcp" && transparent != "both" || coreSocketTransparent(int(copyFD)) {
				tcp = 0
			}
		}
		if kind == syscall.SOCK_DGRAM && udp != 0 && port == udp {
			if transparent != "udp" && transparent != "both" || coreSocketTransparent(int(copyFD)) {
				udp = 0
			}
		}
		syscall.Close(int(copyFD))
		if tcp == 0 && udp == 0 {
			return nil
		}
	}
	return fmt.Errorf("core has no confirmed IPv4 listener for TCP port %d or UDP port %d (transparent: %s, zero means not required)", tcp, udp, transparent)
}

func coreSocketTransparent(fd int) bool {
	enabled, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TRANSPARENT)
	return err == nil && enabled == 1
}

func coreIPv4Listener(fd int) (kind, port int) {
	addr, err := syscall.Getsockname(fd)
	if err != nil {
		return 0, 0
	}
	switch ip := addr.(type) {
	case *syscall.SockaddrInet4:
		port = ip.Port
	case *syscall.SockaddrInet6:
		if ip.Addr != [16]byte{} && !netip.AddrFrom16(ip.Addr).Is4In6() {
			return 0, 0
		}
		v6only, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
		if err != nil || v6only != 0 {
			return 0, 0
		}
		port = ip.Port
	default:
		return 0, 0
	}
	kind, err = syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil {
		return 0, 0
	}
	if kind == syscall.SOCK_STREAM {
		accept, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
		if err != nil || accept != 1 {
			return 0, 0
		}
	}
	return kind, port
}
