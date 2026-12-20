// This laboratory tool traces only its own nft --check child. The capture
// and submission must both run in the same disposable network namespace.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
)

const (
	batchBegin   = 0x10
	batchEnd     = 0x11
	nftSubsystem = 10
	netlinkHdr   = syscall.NLMSG_HDRLEN + 4
	maxBatchSize = 16 << 20
)

var order = binary.NativeEndian

func readChild(pid int, address uint64, size int) ([]byte, error) {
	data := make([]byte, size)
	n, err := syscall.PtracePeekData(pid, uintptr(address), data)
	if err != nil {
		return nil, err
	}
	if n != size {
		return nil, fmt.Errorf("short read from nft child: %d of %d bytes", n, size)
	}
	return data, nil
}

func readBatchSend(pid int, address uint64) ([]byte, error) {
	// Linux/amd64 struct msghdr contains the iovec pointer and count at
	// offsets 16 and 24. An iovec is one pointer followed by its size.
	header, err := readChild(pid, address, 32)
	if err != nil {
		return nil, err
	}
	count := order.Uint64(header[24:])
	if count == 0 || count > 1024 {
		return nil, nil
	}
	vectors, err := readChild(pid, order.Uint64(header[16:]), int(count)*16)
	if err != nil {
		return nil, err
	}
	if order.Uint64(vectors[8:]) < netlinkHdr {
		return nil, nil
	}
	first, err := readChild(pid, order.Uint64(vectors), netlinkHdr)
	if err != nil || order.Uint16(first[4:]) != batchBegin {
		return nil, err
	}
	var data []byte
	for offset := 0; offset < len(vectors); offset += 16 {
		size := order.Uint64(vectors[offset+8:])
		if size > uint64(maxBatchSize-len(data)) {
			return nil, fmt.Errorf("nft batch exceeds the laboratory size limit")
		}
		part, err := readChild(pid, order.Uint64(vectors[offset:]), int(size))
		if err != nil {
			return nil, err
		}
		data = append(data, part...)
	}
	return data, nil
}

func captureNftBatch(path string) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command("nft", "--check", "--file", path)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	var status syscall.WaitStatus
	exited := false
	defer func() {
		if !exited {
			_ = cmd.Process.Kill()
			_, _ = syscall.Wait4(pid, &status, 0, nil)
		}
		_ = cmd.Process.Release()
	}()
	if _, err := syscall.Wait4(pid, &status, 0, nil); err != nil {
		return nil, err
	}
	if !status.Stopped() {
		exited = true
		return nil, fmt.Errorf("nft did not stop for tracing: %v", status)
	}
	if err := syscall.PtraceSetOptions(pid, syscall.PTRACE_O_TRACESYSGOOD); err != nil {
		return nil, err
	}
	var batch []byte
	var signal int
	for {
		if err := syscall.PtraceSyscall(pid, signal); err != nil {
			return nil, err
		}
		if _, err := syscall.Wait4(pid, &status, 0, nil); err != nil {
			return nil, err
		}
		if !status.Stopped() {
			exited = true
			if !status.Exited() || status.ExitStatus() != 0 {
				return nil, fmt.Errorf("nft --check failed: %v", status)
			}
			return batch, nil
		}
		signal = int(status.StopSignal())
		if signal != int(syscall.SIGTRAP)|0x80 {
			continue
		}
		signal = 0
		var regs syscall.PtraceRegs
		if err := syscall.PtraceGetRegs(pid, &regs); err != nil {
			return nil, err
		}
		if regs.Orig_rax != syscall.SYS_SENDMSG || regs.Rax != ^uint64(syscall.ENOSYS-1) {
			continue
		}
		data, err := readBatchSend(pid, regs.Rsi)
		if err != nil {
			return nil, err
		}
		if len(data) != 0 {
			if batch != nil {
				return nil, fmt.Errorf("nft emitted multiple batches")
			}
			batch = data
		}
	}
}

func validateNftCheckBatch(batch []byte) error {
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil || len(messages) < 2 {
		return fmt.Errorf("invalid or missing nft check batch")
	}
	begin := messages[0]
	if begin.Header.Type != batchBegin || len(begin.Data) != 4 ||
		binary.BigEndian.Uint16(begin.Data[2:]) != nftSubsystem {
		return fmt.Errorf("unexpected nft batch header")
	}
	for _, message := range messages[1:] {
		if message.Header.Type>>8 != nftSubsystem || len(message.Data) < 4 {
			return fmt.Errorf("nft --check batch has an unexpected message type %d", message.Header.Type)
		}
	}
	return nil
}

func guardedBatch(input []byte, generation uint32) ([]byte, error) {
	if err := validateNftCheckBatch(input); err != nil {
		return nil, err
	}
	batch := make([]byte, 0, len(input)+8+netlinkHdr)
	batch = append(batch, input[:netlinkHdr]...)
	order.PutUint32(batch, netlinkHdr+8)
	// NFNL_BATCH_GENID is a network-order u32 netlink attribute.
	batch = order.AppendUint16(batch, 8)
	batch = order.AppendUint16(batch, 1)
	batch = binary.BigEndian.AppendUint32(batch, generation)
	batch = append(batch, input[netlinkHdr:]...)
	end := make([]byte, netlinkHdr)
	order.PutUint32(end, netlinkHdr)
	order.PutUint16(end[4:], batchEnd)
	order.PutUint16(end[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	order.PutUint32(end[8:], ^uint32(0))
	binary.BigEndian.PutUint16(end[netlinkHdr-2:], nftSubsystem)
	return append(batch, end...), nil
}

func submit(batch []byte) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	kernel := syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, &kernel); err != nil {
		return err
	}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 2}); err != nil {
		return err
	}
	if err := syscall.SetsockoptInt(fd, 270, 10, 1); err != nil { // SOL_NETLINK, NETLINK_CAP_ACK.
		return err
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, len(batch)+32); err != nil {
		return err
	}
	if err := syscall.Sendto(fd, batch, 0, &kernel); err != nil {
		return err
	}
	var response [4096]byte
	for {
		n, _, flags, sender, err := syscall.Recvmsg(fd, response[:], nil, 0)
		if err != nil {
			return fmt.Errorf("commit unconfirmed: %w", err)
		}
		if from, ok := sender.(*syscall.SockaddrNetlink); !ok || from.Pid != 0 || flags&syscall.MSG_TRUNC != 0 {
			return fmt.Errorf("commit unconfirmed: invalid netlink response")
		}
		messages, err := syscall.ParseNetlinkMessage(response[:n])
		if err != nil {
			return err
		}
		for _, msg := range messages {
			if msg.Header.Type != syscall.NLMSG_ERROR || len(msg.Data) < 4 {
				return fmt.Errorf("unexpected netlink response")
			}
			if code := int32(order.Uint32(msg.Data)); code != 0 {
				return fmt.Errorf("batch rejected (netlink sequence %d): %w", msg.Header.Seq, syscall.Errno(-code))
			}
			if msg.Header.Seq == ^uint32(0) {
				return nil
			}
		}
	}
}

func run(args []string) error {
	if len(args) == 4 && args[1] == "capture" {
		batch, err := captureNftBatch(args[2])
		if err != nil {
			return err
		}
		if err := validateNftCheckBatch(batch); err != nil {
			return err
		}
		return os.WriteFile(args[3], batch, 0600)
	}
	if len(args) == 4 && args[1] == "submit" {
		generation, err := strconv.ParseUint(args[2], 10, 32)
		if err != nil || generation == 0 {
			return fmt.Errorf("expected a nonzero nft generation")
		}
		input, err := os.ReadFile(args[3])
		if err != nil {
			return err
		}
		batch, err := guardedBatch(input, uint32(generation))
		if err != nil {
			return err
		}
		return submit(batch)
	}
	return fmt.Errorf("usage: %s capture POLICY BATCH | submit GENERATION BATCH", args[0])
}

func main() {
	if err := run(os.Args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, syscall.ERESTART) {
			os.Exit(3)
		}
		os.Exit(1)
	}
}
