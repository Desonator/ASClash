//go:build listparser

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
		return checkCoreIPv4Listeners(int(pid), int(tcp), int(udp), args[3], liveCoreTPROXYIngress)
	default:
		return errors.New("invalid transparent listener protocol")
	}
}

func checkCoreIPv4Listeners(pid, tcp, udp int, transparent string, ingress func() ([]string, error)) error {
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
	tcpDevices, udpDevices := make(map[string]bool), make(map[string]bool)
	tcpTransparent := tcp != 0 && (transparent == "tcp" || transparent == "both")
	udpTransparent := udp != 0 && (transparent == "udp" || transparent == "both")
	tcpReady, udpReady := tcp == 0, udp == 0
	reuseGroups := make(map[coreReusePortGroup]bool)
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
		kind, listener := coreIPv4Listener(int(copyFD))
		port := int(listener.Port())
		var checkErr error
		switch {
		case kind == syscall.SOCK_STREAM && tcp != 0 && port == tcp:
			tcpReady, checkErr = confirmCoreListener(int(copyFD), kind, listener, tcpTransparent, tcpReady, tcpDevices, reuseGroups)
		case kind == syscall.SOCK_DGRAM && udp != 0 && port == udp:
			udpReady, checkErr = confirmCoreListener(int(copyFD), kind, listener, udpTransparent, udpReady, udpDevices, reuseGroups)
		}
		syscall.Close(int(copyFD))
		if checkErr != nil {
			return checkErr
		}
		if tcpReady && udpReady && !tcpTransparent && !udpTransparent {
			return nil
		}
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
	if !tproxy {
		return true, nil
	}
	// clash-rules sends IPv4 TPROXY traffic to 127.0.0.1.
	address := listener.Addr()
	if !address.IsUnspecified() && address != netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		return ready, nil
	}
	enabled, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TRANSPARENT)
	if err != nil {
		return false, fmt.Errorf("read TPROXY socket transparency: %w", err)
	}
	// SO_BINDTOIFINDEX reports zero for an unrestricted socket.
	const bindToIfIndex = 62
	index, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, bindToIfIndex)
	if err != nil {
		return false, fmt.Errorf("read TPROXY socket ingress device: %w", err)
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
	kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil {
		return 0, netip.AddrPort{}
	}
	if kind == syscall.SOCK_STREAM {
		accept, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
		if err != nil || accept != 1 {
			return 0, netip.AddrPort{}
		}
	}
	if kind == syscall.SOCK_DGRAM {
		if _, err := syscall.Getpeername(fd); err != syscall.ENOTCONN {
			return 0, netip.AddrPort{}
		}
	}
	return kind, listener
}
