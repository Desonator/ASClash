package main

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

func init() {
	readNftGeneration = linuxNftGeneration
}

const nftNetlinkSubsystem = 10 << 8 // NFNL_SUBSYS_NFTABLES

func openNftNetlink() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return -1, err
	}
	if err = syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err == nil {
		err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 2})
	}
	if err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// linuxNftGeneration reads NFT_MSG_GETGEN without subscribing to notifications.
func linuxNftGeneration() (uint32, error) {
	const (
		nftNewGen   = nftNetlinkSubsystem | 15
		nftGetGen   = nftNetlinkSubsystem | 16
		nftGenID    = 1
		nfgenmsgLen = 4
		seq         = 1
	)
	fd, err := openNftNetlink()
	if err != nil {
		return 0, err
	}
	defer syscall.Close(fd)
	kernel := syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}

	order := binary.NativeEndian
	request := make([]byte, syscall.NLMSG_HDRLEN+nfgenmsgLen)
	order.PutUint32(request, uint32(len(request)))
	order.PutUint16(request[4:], nftGetGen)
	order.PutUint16(request[6:], syscall.NLM_F_REQUEST)
	order.PutUint32(request[8:], seq)
	if err := syscall.Sendto(fd, request, 0, &kernel); err != nil {
		return 0, err
	}

	var response [4096]byte
	n, sender, err := syscall.Recvfrom(fd, response[:], 0)
	if err != nil {
		return 0, err
	}
	if address, ok := sender.(*syscall.SockaddrNetlink); !ok || address.Pid != 0 {
		return 0, fmt.Errorf("unexpected sender for nft generation")
	}
	messages, err := syscall.ParseNetlinkMessage(response[:n])
	if err != nil {
		return 0, err
	}
	for _, msg := range messages {
		if msg.Header.Seq != seq {
			continue
		}
		if msg.Header.Type == syscall.NLMSG_ERROR && len(msg.Data) >= 4 {
			return 0, fmt.Errorf("nft generation: %w", syscall.Errno(-int32(order.Uint32(msg.Data))))
		}
		if msg.Header.Type != nftNewGen || len(msg.Data) < nfgenmsgLen {
			continue
		}
		for attrs := msg.Data[nfgenmsgLen:]; len(attrs) >= 4; {
			length := int(order.Uint16(attrs))
			padded := (length + 3) &^ 3
			if length < 4 || padded > len(attrs) {
				break
			}
			if order.Uint16(attrs[2:])&0x3fff == nftGenID && length == 8 {
				return binary.BigEndian.Uint32(attrs[4:8]), nil
			}
			attrs = attrs[padded:]
		}
	}
	return 0, fmt.Errorf("nft generation response did not contain a generation ID")
}
