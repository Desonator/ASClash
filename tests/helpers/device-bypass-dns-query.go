package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	protocol, source, name, expected := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	target := "192.0.2.1:53"
	if len(os.Args) > 5 {
		target = os.Args[5]
	}
	var local net.Addr = &net.UDPAddr{IP: net.ParseIP(source)}
	if protocol == "tcp" {
		local = &net.TCPAddr{IP: net.ParseIP(source)}
	}
	dialer := net.Dialer{LocalAddr: local}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, protocol+"4", target)
		},
	}
	for range 15 {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		addrs, err := resolver.LookupIP(ctx, "ip4", name+".")
		cancel()
		if err == nil && len(addrs) == 1 && addrs[0].String() == expected {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	fmt.Fprintf(os.Stderr, "%s DNS lookup from %s for %s did not return %s\n", protocol, source, name, expected)
	os.Exit(1)
}
