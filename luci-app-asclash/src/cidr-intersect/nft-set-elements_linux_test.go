package main

import (
	"encoding/binary"
	"syscall"
	"testing"
)

func TestNftSetUpdateBatchAcknowledgesLastOperation(t *testing.T) {
	for _, test := range []struct {
		name    string
		ranges  []ipv4Range
		lastOp  uint16
		opCount int
	}{
		{"flush", nil, nftSetElemDel, 1},
		{"replace", []ipv4Range{{1, 5}}, nftSetElemNew, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			const generation = 0x01020304
			packet := nftSetUpdateBatch([]nftSetChange{{name: "fakeip_whitelist", after: test.ranges}}, generation)
			messages, err := syscall.ParseNetlinkMessage(packet)
			if err != nil || len(messages) != test.opCount+2 {
				t.Fatalf("decoded %d messages, want %d: %v", len(messages), test.opCount+2, err)
			}
			begin, last, end := messages[0], messages[len(messages)-2], messages[len(messages)-1]
			if begin.Header.Type != 0x10 || len(begin.Data) != 12 || binary.BigEndian.Uint32(begin.Data[8:]) != generation {
				t.Fatalf("batch start lost the generation guard: %+v", begin)
			}
			if last.Header.Type != test.lastOp || last.Header.Flags&syscall.NLM_F_ACK == 0 {
				t.Fatalf("last mutation must request the acknowledgment: %+v", last.Header)
			}
			if end.Header.Type != 0x11 {
				t.Fatalf("missing batch end: %+v", end.Header)
			}
			for i, msg := range messages {
				if i == len(messages)-2 {
					continue
				}
				if msg.Header.Flags&syscall.NLM_F_ACK != 0 || msg.Header.Seq == last.Header.Seq {
					t.Fatalf("message %d can be confused with the terminal ACK: %+v", i, msg.Header)
				}
			}
		})
	}
}
