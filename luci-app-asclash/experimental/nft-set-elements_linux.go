package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

func init() {
	readLiveNftIPv4Ranges = linuxNftIPv4Ranges
	applyNftSetUpdate = linuxApplyNftSetUpdate
	applyNftWANExclusions = linuxApplyNftWANExclusions
}

const (
	nftSetElemNew = nftNetlinkSubsystem | 12 // NFT_MSG_NEWSETELEM
	nftSetElemGet = nftNetlinkSubsystem | 13 // NFT_MSG_GETSETELEM
	nftSetElemDel = nftNetlinkSubsystem | 14 // NFT_MSG_DELSETELEM
	nftFamilyInet = 1                        // NFPROTO_INET
	netlinkSeq    = 1
	nftSetAckSeq  = 2
	netlinkHdr    = syscall.NLMSG_HDRLEN + 4 // struct nfgenmsg
)

func walkNftAttrs(attrs []byte, visit func(uint16, []byte) error) error {
	for len(attrs) != 0 {
		if len(attrs) < 4 {
			return fmt.Errorf("truncated nft attribute header")
		}
		length := int(binary.NativeEndian.Uint16(attrs))
		padded := (length + 3) &^ 3
		if length < 4 || padded > len(attrs) {
			return fmt.Errorf("invalid nft attribute length")
		}
		kind := binary.NativeEndian.Uint16(attrs[2:]) & 0x3fff
		if err := visit(kind, attrs[4:length]); err != nil {
			return err
		}
		attrs = attrs[padded:]
	}
	return nil
}

func readNftSetUpdate(input io.Reader) ([]nftSetChange, error) {
	var changes []nftSetChange
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		first, last, found := strings.Cut(scanner.Text(), " ")
		if first == "set" && ownedIPv4Set(last) &&
			(len(changes) == 0 || changes[len(changes)-1].name < last) {
			changes = append(changes, nftSetChange{name: last})
			continue
		}
		start, startErr := strconv.ParseUint(first, 10, 32)
		end, endErr := strconv.ParseUint(last, 10, 32)
		if !found || len(changes) == 0 || startErr != nil || endErr != nil || start > end {
			return nil, fmt.Errorf("invalid nft set update line %q", scanner.Text())
		}
		change := &changes[len(changes)-1]
		if n := len(change.after); n > 0 && start <= uint64(change.after[n-1].last)+1 {
			return nil, fmt.Errorf("nft set update intervals must be ordered and merged")
		}
		change.after = append(change.after, ipv4Range{uint32(start), uint32(end)})
	}
	return changes, scanner.Err()
}

func appendNftAttrHeader(buf []byte, kind uint16, length int) []byte {
	buf = binary.NativeEndian.AppendUint16(buf, uint16(4+length))
	return binary.NativeEndian.AppendUint16(buf, kind)
}

func appendNftUintAttr(buf []byte, kind uint16, value uint32) []byte {
	return binary.BigEndian.AppendUint32(appendNftAttrHeader(buf, kind, 4), value)
}

func appendNftBoundary(buf []byte, address uint32, end bool) []byte {
	const nested = 1 << 15
	length := 12 // Nested NFTA_SET_ELEM_KEY carrying NFTA_DATA_VALUE.
	if end {
		length += 8
	}
	buf = appendNftAttrHeader(buf, nested|1, length)
	buf = appendNftAttrHeader(buf, nested|1, 8)
	buf = appendNftUintAttr(buf, 1, address)
	if end {
		buf = appendNftUintAttr(buf, 3, 1) // NFT_SET_ELEM_INTERVAL_END
	}
	return buf
}

func appendNftBatchMessage(buf []byte, kind, flags uint16, seq uint32, family byte, attrs []byte) []byte {
	start := len(buf)
	buf = append(buf, make([]byte, netlinkHdr)...)
	binary.NativeEndian.PutUint32(buf[start:], uint32(netlinkHdr+len(attrs)))
	binary.NativeEndian.PutUint16(buf[start+4:], kind)
	binary.NativeEndian.PutUint16(buf[start+6:], syscall.NLM_F_REQUEST|flags)
	binary.NativeEndian.PutUint32(buf[start+8:], seq)
	buf[start+syscall.NLMSG_HDRLEN] = family
	binary.BigEndian.PutUint16(buf[start+syscall.NLMSG_HDRLEN+2:], nftNetlinkSubsystem>>8)
	return append(buf, attrs...)
}

func beginNftSetBatch(generation uint32) []byte {
	return appendNftBatchMessage(nil, 0x10, 0, 1, 0,
		appendNftUintAttr(nil, 1, generation)) // NFNL_BATCH_GENID
}

func endNftSetBatch(packet []byte) []byte {
	// Before Linux 6.10, BATCH_END does not send an ACK. The kernel sends
	// operation ACKs after processing the whole batch, including commit or abort.
	// Every set batch contains at least one mutation (a set flush).
	last := 0
	for offset := 0; offset < len(packet); {
		last = offset
		length := int(binary.NativeEndian.Uint32(packet[offset:]))
		offset += (length + 3) &^ 3
	}
	header := packet[last:]
	flags := binary.NativeEndian.Uint16(header[6:])
	binary.NativeEndian.PutUint16(header[6:], flags|syscall.NLM_F_ACK)
	binary.NativeEndian.PutUint32(header[8:], nftSetAckSeq)
	return appendNftBatchMessage(packet, 0x11, 0, nftSetAckSeq+1, 0, nil)
}

func appendNftSetElements(packet, attrs, elements []byte) []byte {
	if len(elements) == 0 {
		return packet
	}
	message := appendNftAttrHeader(slices.Clone(attrs), 1<<15|3, len(elements))
	message = append(message, elements...)
	return appendNftBatchMessage(packet, nftSetElemNew, syscall.NLM_F_CREATE, 1, nftFamilyInet, message)
}

func nftSetUpdateBatch(changes []nftSetChange, generation uint32) []byte {
	packet := beginNftSetBatch(generation)
	elements := make([]byte, 0, 16*1024)
	for _, change := range changes {
		attrs := appendNftStringAttr(nil, 1, "clash")
		attrs = appendNftStringAttr(attrs, 2, change.name)
		// DELSETELEM without an element list flushes the existing set.
		packet = appendNftBatchMessage(packet, nftSetElemDel, 0, 1, nftFamilyInet, attrs)
		elements = elements[:0]
		if len(change.after) > 0 && change.after[0].first > 0 {
			elements = appendNftBoundary(elements, 0, true)
		}
		for _, interval := range change.after {
			elements = appendNftBoundary(elements, interval.first, false)
			if interval.last < math.MaxUint32 {
				elements = appendNftBoundary(elements, interval.last+1, true)
			}
			if len(elements) >= 16*1024-36 {
				packet = appendNftSetElements(packet, attrs, elements)
				elements = elements[:0]
			}
		}
		packet = appendNftSetElements(packet, attrs, elements)
	}
	return endNftSetBatch(packet)
}

func linuxApplyNftWANExclusions(input io.Reader, generation uint32) error {
	const nested, ifNameBytes = 1 << 15, 16 // IFNAMSIZ, including NUL padding.
	attrs := appendNftStringAttr(nil, 1, "clash")
	attrs = appendNftStringAttr(attrs, 2, wanInterceptSet)
	packet := beginNftSetBatch(generation)
	packet = appendNftBatchMessage(packet, nftSetElemDel, 0, 1, nftFamilyInet, attrs)
	var elements []byte
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		name := scanner.Text()
		if name == "" || name == "lo" || name == "clash-tun" {
			continue
		}
		if !nftInterfaceName.MatchString(name) {
			return fmt.Errorf("invalid interface in WAN exclusions")
		}
		elements = appendNftAttrHeader(elements, nested|1, 8+ifNameBytes)
		elements = appendNftAttrHeader(elements, nested|1, 4+ifNameBytes)
		elements = appendNftAttrHeader(elements, 1, ifNameBytes)
		start := len(elements)
		elements = append(elements, make([]byte, ifNameBytes)...)
		copy(elements[start:], name)
		if len(elements) >= 16*1024 {
			packet = appendNftSetElements(packet, attrs, elements)
			elements = elements[:0]
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	packet = appendNftSetElements(packet, attrs, elements)
	return sendNftSetBatch(endNftSetBatch(packet))
}

func linuxApplyNftSetUpdate(input io.Reader, generation uint32) error {
	changes, err := readNftSetUpdate(input)
	if err != nil || len(changes) == 0 {
		return err
	}
	return sendNftSetBatch(nftSetUpdateBatch(changes, generation))
}

func sendNftSetBatch(packet []byte) error {
	fd, err := openNftNetlink()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	const solNetlink, netlinkCapAck = 270, 10 // SOL_NETLINK, NETLINK_CAP_ACK
	if err := syscall.SetsockoptInt(fd, solNetlink, netlinkCapAck, 1); err != nil {
		return fmt.Errorf("limit nft set acknowledgement size: %w", err)
	}
	size, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	if err != nil {
		return err
	}
	if len(packet)+32 > size {
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUFFORCE, len(packet)+32); err != nil {
			return fmt.Errorf("size nft set transaction socket: %w", err)
		}
	}
	kernel := syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Sendto(fd, packet, 0, &kernel); err != nil {
		return fmt.Errorf("submit nft set transaction: %w", err)
	}
	var response [4096]byte
	for {
		n, _, flags, sender, err := syscall.Recvmsg(fd, response[:], nil, 0)
		if err != nil {
			return fmt.Errorf("%w: %v", errNftSetUpdateUnconfirmed, err)
		}
		if address, ok := sender.(*syscall.SockaddrNetlink); !ok || address.Pid != 0 ||
			flags&syscall.MSG_TRUNC != 0 || n == 0 {
			return fmt.Errorf("%w: invalid netlink response", errNftSetUpdateUnconfirmed)
		}
		messages, err := syscall.ParseNetlinkMessage(response[:n])
		if err != nil {
			return fmt.Errorf("%w: %v", errNftSetUpdateUnconfirmed, err)
		}
		for _, msg := range messages {
			if msg.Header.Type != syscall.NLMSG_ERROR || len(msg.Data) < 4 {
				return fmt.Errorf("%w: unexpected netlink response", errNftSetUpdateUnconfirmed)
			}
			if status := int32(binary.NativeEndian.Uint32(msg.Data)); status != 0 {
				return fmt.Errorf("nft set transaction rejected: %w", syscall.Errno(-status))
			}
			if msg.Header.Seq == nftSetAckSeq {
				return nil
			}
		}
	}
}

func appendNftStringAttr(buf []byte, kind uint16, value string) []byte {
	length := 4 + len(value) + 1
	start := len(buf)
	buf = append(buf, make([]byte, (length+3)&^3)...)
	binary.NativeEndian.PutUint16(buf[start:], uint16(length))
	binary.NativeEndian.PutUint16(buf[start+2:], kind)
	copy(buf[start+4:], value)
	return buf
}

func nftIPv4ElementKey(data []byte) (uint32, error) {
	// NFTA_DATA_VALUE contains the IPv4 address in network byte order.
	if len(data) != 8 || binary.NativeEndian.Uint16(data) != 8 ||
		binary.NativeEndian.Uint16(data[2:])&0x3fff != 1 {
		return 0, fmt.Errorf("nft set element is not an IPv4 key")
	}
	return binary.BigEndian.Uint32(data[4:]), nil
}

type nftIntervalElements struct {
	// The low bit distinguishes a starting key from an exclusive end.
	// Sort ends first when adjacent intervals have the same boundary.
	boundaries []uint64
	ranges     []ipv4Range
}

func (elements *nftIntervalElements) add(kind uint16, attrs []byte) error {
	if kind != 1 { // NFTA_LIST_ELEM
		return fmt.Errorf("unexpected nft set-list attribute %d", kind)
	}
	var start, end, flags uint32
	var haveStart, haveEnd bool
	if err := walkNftAttrs(attrs, func(kind uint16, data []byte) error {
		var err error
		switch kind {
		case 1: // NFTA_SET_ELEM_KEY
			start, err = nftIPv4ElementKey(data)
			haveStart = true
		case 3: // NFTA_SET_ELEM_FLAGS
			if len(data) != 4 {
				return fmt.Errorf("invalid nft set element flags")
			}
			flags = binary.BigEndian.Uint32(data)
		case 6, 8: // Userdata and padding don't affect membership.
		case 10: // NFTA_SET_ELEM_KEY_END
			end, err = nftIPv4ElementKey(data)
			haveEnd = true
		default:
			return fmt.Errorf("unsupported nft set element attribute %d", kind)
		}
		return err
	}); err != nil {
		return err
	}
	if !haveStart || flags > 1 || (haveEnd && (flags != 0 || end < start)) {
		return fmt.Errorf("invalid nft IPv4 interval element")
	}
	if haveEnd {
		elements.ranges = append(elements.ranges, ipv4Range{first: start, last: end})
	} else if flags == 0 {
		elements.boundaries = append(elements.boundaries, uint64(start)<<1|1)
	} else if start != 0 {
		// The all-zero end marker is an nft rbtree no-match sentinel.
		elements.boundaries = append(elements.boundaries, uint64(start)<<1)
	}
	return nil
}

func (elements *nftIntervalElements) mergedRanges() ([]ipv4Range, error) {
	slices.Sort(elements.boundaries)
	// An unmatched top start extends through the last IPv4 address.
	for i := 0; i < len(elements.boundaries); i += 2 {
		start := elements.boundaries[i]
		if start&1 == 0 {
			return nil, fmt.Errorf("nft IPv4 interval is missing its start")
		}
		last := uint32(math.MaxUint32)
		if i+1 < len(elements.boundaries) {
			end := elements.boundaries[i+1]
			if end&1 != 0 || end>>1 <= start>>1 {
				return nil, fmt.Errorf("nft IPv4 interval is missing its end")
			}
			last = uint32(end>>1) - 1
		}
		elements.ranges = append(elements.ranges, ipv4Range{first: uint32(start >> 1), last: last})
	}
	return mergeIPv4Ranges(elements.ranges), nil
}

func linuxNftIPv4Ranges(name string) ([]ipv4Range, error) {
	fd, err := openNftNetlink()
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	request := make([]byte, netlinkHdr)
	request[syscall.NLMSG_HDRLEN] = nftFamilyInet
	request = appendNftStringAttr(request, 1, "clash")
	request = appendNftStringAttr(request, 2, name)
	setAttribute := name + "\x00"
	order := binary.NativeEndian
	order.PutUint32(request, uint32(len(request)))
	order.PutUint16(request[4:], nftSetElemGet)
	order.PutUint16(request[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	order.PutUint32(request[8:], netlinkSeq)
	kernel := syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Sendto(fd, request, 0, &kernel); err != nil {
		return nil, err
	}

	var elements nftIntervalElements
	var frame [65536]byte
	for {
		n, _, flags, sender, err := syscall.Recvmsg(fd, frame[:], nil, 0)
		if err != nil {
			return nil, err
		}
		if address, ok := sender.(*syscall.SockaddrNetlink); !ok || address.Pid != 0 ||
			flags&syscall.MSG_TRUNC != 0 || n == 0 {
			return nil, fmt.Errorf("incomplete nft set response")
		}
		messages, err := syscall.ParseNetlinkMessage(frame[:n])
		if err != nil {
			return nil, err
		}
		for _, msg := range messages {
			if msg.Header.Seq != netlinkSeq || msg.Header.Flags&0x10 != 0 { // NLM_F_DUMP_INTR
				return nil, fmt.Errorf("nft set dump was interrupted")
			}
			switch msg.Header.Type {
			case syscall.NLMSG_ERROR, syscall.NLMSG_DONE:
				if len(msg.Data) >= 4 {
					switch status := int32(order.Uint32(msg.Data)); {
					case status < 0:
						return nil, syscall.Errno(-status)
					case status > 0:
						return nil, fmt.Errorf("invalid nft set dump status %d", status)
					}
				}
				if msg.Header.Type == syscall.NLMSG_DONE {
					return elements.mergedRanges()
				}
				return nil, fmt.Errorf("unexpected nft set dump status")
			case nftSetElemNew:
				if len(msg.Data) < 4 || msg.Data[0] != nftFamilyInet {
					return nil, fmt.Errorf("invalid nft set response family")
				}
				var table, set, list bool
				if err := walkNftAttrs(msg.Data[4:], func(kind uint16, data []byte) error {
					switch kind {
					case 1: // NFTA_SET_ELEM_LIST_TABLE
						table = string(data) == "clash\x00"
					case 2: // NFTA_SET_ELEM_LIST_SET
						set = string(data) == setAttribute
					case 3: // NFTA_SET_ELEM_LIST_ELEMENTS
						if list {
							return fmt.Errorf("duplicate nft set element list")
						}
						list = true
						return walkNftAttrs(data, elements.add)
					}
					return nil
				}); err != nil {
					return nil, err
				}
				if !table || !set || !list {
					return nil, fmt.Errorf("unexpected table, set or elements in nft set response")
				}
			default:
				return nil, fmt.Errorf("unexpected nft set message type %d", msg.Header.Type)
			}
		}
	}
}
