//go:build listparser

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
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
		if err := checkForeignCoreListeners(int(pid), int(tcp), int(udp), args[3], os.Stdin); err != nil {
			return err
		}
		return checkCoreIPv4Listeners(int(pid), int(tcp), int(udp), args[3], liveCoreTPROXYIngress)
	default:
		return errors.New("invalid transparent listener protocol")
	}
}

func visitProcessSockets(pid int, inspect func(int) (bool, error)) error {
	// The supported OpenWrt architectures use the common syscall numbers,
	// with the Linux o32 syscall base on MIPS.
	var base uintptr
	switch runtime.GOARCH {
	case "amd64", "arm", "arm64":
	case "mips", "mipsle":
		base = 4000
	default:
		return errors.New("IPv4 listener inspection is unavailable on this architecture")
	}
	const pidfdOpen, pidfdGetfd = 434, 438
	pidfd, _, errno := syscall.Syscall(base+pidfdOpen, uintptr(pid), 0, 0)
	if errno != 0 {
		return fmt.Errorf("open PID %d for IPv4 listener inspection: %w", pid, errno)
	}
	defer syscall.Close(int(pidfd))

	dir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read socket descriptors for PID %d: %w", pid, err)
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
			return fmt.Errorf("inspect IPv4 socket for PID %d: %w", pid, errno)
		}
		done, err := inspect(int(copyFD))
		syscall.Close(int(copyFD))
		if done || err != nil {
			return err
		}
	}
	return nil
}

func checkCoreIPv4Listeners(pid, tcp, udp int, transparent string, ingress func() ([]string, error)) error {
	tcpDevices, udpDevices := make(map[string]bool), make(map[string]bool)
	tcpTransparent := tcp != 0 && (transparent == "tcp" || transparent == "both")
	udpTransparent := udp != 0 && (transparent == "udp" || transparent == "both")
	tcpReady, udpReady := tcp == 0, udp == 0
	var redirectInode uint64
	reuseGroups := make(map[coreReusePortGroup]bool)
	err := visitProcessSockets(pid, func(fd int) (bool, error) {
		kind, listener := coreIPv4Listener(fd)
		port := int(listener.Port())
		var checkErr error
		switch {
		case kind == syscall.SOCK_STREAM && tcp != 0 && port == tcp:
			if !tcpTransparent {
				var stat syscall.Stat_t
				if err := syscall.Fstat(fd, &stat); err != nil {
					return false, fmt.Errorf("identify REDIRECT socket: %w", err)
				}
				inode := uint64(stat.Ino)
				if redirectInode != 0 {
					if inode != redirectInode {
						return false, fmt.Errorf("multiple IPv4-capable TCP listeners share REDIRECT port %d in core PID %d", tcp, pid)
					}
					break // Another descriptor for the same socket.
				}
				redirectInode = inode
				// REDIRECT targets the ingress address in prerouting and loopback in output.
				if !listener.Addr().IsUnspecified() {
					break
				}
			}
			tcpReady, checkErr = confirmCoreListener(fd, kind, listener, tcpTransparent, tcpReady, tcpDevices, reuseGroups)
		case kind == syscall.SOCK_DGRAM && udp != 0 && port == udp:
			udpReady, checkErr = confirmCoreListener(fd, kind, listener, udpTransparent, udpReady, udpDevices, reuseGroups)
		}
		return false, checkErr
	})
	if err != nil {
		return err
	}
	if tcpReady && udpReady {
		return nil
	}
	if (tcpReady || len(tcpDevices) != 0) && (udpReady || len(udpDevices) != 0) {
		devices, err := ingress()
		if err != nil {
			return err
		}
		for _, name := range devices {
			if !tcpReady && !tcpDevices[name] || !udpReady && !udpDevices[name] {
				return fmt.Errorf("core has no TPROXY listener for ingress %s", name)
			}
		}
		return nil
	}
	return fmt.Errorf("core has no confirmed IPv4 listener for TCP port %d or UDP port %d (transparent: %s, zero means not required)", tcp, udp, transparent)
}

func checkForeignCoreListeners(pid, tcp, udp int, transparent string, input io.Reader) error {
	checked := make(map[[3]int]bool)
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 {
			continue
		}
		var kind, port int
		mode := "TPROXY"
		switch fields[0] {
		case "tcp", "tcp6":
			if tcp == 0 || len(fields) < 6 || fields[5] != "LISTEN" {
				continue
			}
			kind, port = syscall.SOCK_STREAM, tcp
			if transparent == "none" || transparent == "udp" {
				mode = "REDIRECT"
			}
		case "udp", "udp6":
			if udp == 0 || (transparent != "udp" && transparent != "both") {
				continue
			}
			kind, port = syscall.SOCK_DGRAM, udp
		default:
			continue
		}
		local := fields[3]
		colon := strings.LastIndexByte(local, ':')
		if colon < 0 || local[colon+1:] != strconv.Itoa(port) {
			continue
		}
		owner, _, _ := strings.Cut(fields[len(fields)-1], "/")
		ownerPID, _ := strconv.Atoi(owner)
		if ownerPID == pid {
			continue
		}
		host := strings.Trim(local[:colon], "[]")
		address, err := netip.ParseAddr(host)
		if err == nil && address.Is4In6() {
			address = address.Unmap()
		}
		if err == nil && !address.IsUnspecified() {
			// REDIRECT can target any ingress IPv4 address. TPROXY targets loopback.
			if !address.Is4() || (mode == "TPROXY" && address != netip.AddrFrom4([4]byte{127, 0, 0, 1})) {
				continue
			}
		}
		if err != nil || address.Is4() || ownerPID < 2 {
			return fmt.Errorf("%s %s listener at %s is not owned by core PID %d", mode, fields[0], local, pid)
		}
		// BusyBox can label both families tcp/udp, so identify IPv6 by the address.
		key := [3]int{ownerPID, kind, port}
		if !checked[key] {
			if err := verifyIPv6OnlyWildcard(ownerPID, kind, port); err != nil {
				return fmt.Errorf("cannot rule out IPv4 conflict with PID %d on %s: %w", ownerPID, local, err)
			}
			checked[key] = true
		}
	}
	return scanner.Err()
}

func verifyIPv6OnlyWildcard(pid, kind, port int) error {
	found := false
	err := visitProcessSockets(pid, func(fd int) (bool, error) {
		sockaddr, err := syscall.Getsockname(fd)
		address, ok := sockaddr.(*syscall.SockaddrInet6)
		if err != nil || !ok || address.Port != port || address.Addr != [16]byte{} || coreSocketKind(fd) != kind {
			return false, nil
		}
		v6only, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
		if err != nil {
			return true, err
		}
		if v6only != 1 {
			return true, errors.New("foreign dual-stack listener")
		}
		found = true
		return false, nil
	})
	if err != nil {
		return err
	}
	if !found {
		return errors.New("foreign IPv6 wildcard listener was not found")
	}
	return nil
}

type coreReusePortGroup struct {
	kind, family, device int
	endpoint             netip.AddrPort
	uid                  uint32
}

func coreReusePortOption() int {
	if runtime.GOARCH == "mips" || runtime.GOARCH == "mipsle" {
		return 0x200
	}
	return 15
}

// Restricted listeners cover only their own ingress device. Even after an
// unrestricted TPROXY listener is found, another socket can share its port.
func confirmCoreListener(fd, kind int, listener netip.AddrPort, tproxy, ready bool,
	devices map[string]bool, reuseGroups map[coreReusePortGroup]bool) (bool, error) {
	if !tproxy && kind != syscall.SOCK_STREAM {
		return true, nil
	}
	// clash-rules sends IPv4 TPROXY traffic to 127.0.0.1.
	address := listener.Addr()
	if !address.IsUnspecified() && address != netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		return ready, nil
	}
	// SO_BINDTOIFINDEX reports zero for an unrestricted socket.
	const bindToIfIndex = 62
	index, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, bindToIfIndex)
	if err != nil {
		return false, fmt.Errorf("read IPv4 listener ingress device: %w", err)
	}
	if !tproxy {
		// REDIRECT must accept both LAN ingress and router-local traffic.
		return ready || index == 0, nil
	}
	enabled, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TRANSPARENT)
	if err != nil {
		return false, fmt.Errorf("read TPROXY socket transparency: %w", err)
	}
	reuse, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, coreReusePortOption())
	if err != nil {
		return false, fmt.Errorf("read TPROXY port sharing: %w", err)
	}
	if reuse != 0 {
		family, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_DOMAIN)
		if err != nil {
			return false, fmt.Errorf("read TPROXY socket family: %w", err)
		}
		var stat syscall.Stat_t
		if err := syscall.Fstat(fd, &stat); err != nil {
			return false, fmt.Errorf("read TPROXY socket owner: %w", err)
		}
		key := coreReusePortGroup{kind: kind, family: family, device: index, endpoint: listener, uid: stat.Uid}
		if previous, found := reuseGroups[key]; found && previous != (enabled == 1) {
			return false, fmt.Errorf("mixed transparent and ordinary sockets share TPROXY endpoint %s via SO_REUSEPORT", listener)
		}
		reuseGroups[key] = enabled == 1
	}
	if enabled != 1 {
		return ready, nil
	}
	if index == 0 {
		return true, nil
	}
	device, err := net.InterfaceByIndex(index)
	if err == nil {
		devices[device.Name] = true
	}
	return ready, nil
}

func liveCoreTPROXYIngress() ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "nft", "-j", "-s", "-t", "list", "table", "inet", "clash").Output()
	if err != nil {
		return nil, fmt.Errorf("read active TPROXY ingress policy: %w", err)
	}
	return coreTPROXYIngress(data)
}

func coreTPROXYIngress(data []byte) ([]string, error) {
	snapshot, err := readNftClashSnapshot(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse active TPROXY ingress policy: %w", err)
	}
	var devices []string
	for _, rule := range snapshot.bypassRules["mangle"] {
		for _, raw := range rule {
			var action struct {
				Jump struct{ Target string }
				Goto struct{ Target string }
			}
			if err := json.Unmarshal(raw, &action); err != nil {
				return nil, err
			}
			if action.Goto.Target == "" && (action.Jump.Target == "" || action.Jump.Target == "device_bypass") {
				continue
			}
			var selector struct {
				Match struct {
					Op    string
					Left  struct{ Meta struct{ Key string } }
					Right string
				}
			}
			if len(rule) != 2 || action.Jump.Target != "CLASH_MARK" ||
				json.Unmarshal(rule[0], &selector) != nil || selector.Match.Op != "==" ||
				selector.Match.Left.Meta.Key != "iifname" || selector.Match.Right == "" {
				return nil, errors.New("TPROXY requires an unrestricted listener for non-explicit ingress")
			}
			devices = append(devices, selector.Match.Right)
		}
	}
	if len(devices) == 0 {
		return nil, errors.New("TPROXY requires an unrestricted listener when explicit ingress is unconfirmed")
	}
	for _, rule := range snapshot.bypassRules["output"] {
		for _, raw := range rule {
			var action struct{ Mangle, Jump, Goto json.RawMessage }
			if err := json.Unmarshal(raw, &action); err != nil {
				return nil, err
			}
			if action.Mangle != nil || action.Jump != nil || action.Goto != nil {
				return append(devices, "lo"), nil
			}
		}
	}
	return devices, nil
}

func coreIPv4Listener(fd int) (int, netip.AddrPort) {
	addr, err := syscall.Getsockname(fd)
	if err != nil {
		return 0, netip.AddrPort{}
	}
	var listener netip.AddrPort
	switch ip := addr.(type) {
	case *syscall.SockaddrInet4:
		listener = netip.AddrPortFrom(netip.AddrFrom4(ip.Addr), uint16(ip.Port))
	case *syscall.SockaddrInet6:
		ipv4 := netip.AddrFrom16(ip.Addr).Unmap()
		if ipv4.IsUnspecified() {
			ipv4 = netip.IPv4Unspecified()
		}
		if !ipv4.Is4() {
			return 0, netip.AddrPort{}
		}
		v6only, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
		if err != nil || v6only != 0 {
			return 0, netip.AddrPort{}
		}
		listener = netip.AddrPortFrom(ipv4, uint16(ip.Port))
	default:
		return 0, netip.AddrPort{}
	}
	return coreSocketKind(fd), listener
}

func coreSocketKind(fd int) int {
	kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil {
		return 0
	}
	if kind == syscall.SOCK_STREAM {
		accept, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
		if err != nil || accept != 1 {
			return 0
		}
	}
	if kind == syscall.SOCK_DGRAM {
		if _, err := syscall.Getpeername(fd); err != syscall.ENOTCONN {
			return 0
		}
	}
	return kind
}
