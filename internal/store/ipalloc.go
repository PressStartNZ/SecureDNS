package store

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// virtualIPRange computes the inclusive [start, end] uint32 IPv4 addresses for
// allocating device virtual IPs inside prefix.
// For a prefix like 100.64.200.0/16, it preserves the specified starting network
// offset (100.64.200.1) through the broadcast-1 address of the containing prefix
// (100.64.255.254).
func virtualIPRange(prefix netip.Prefix) (uint32, uint32, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return 0, 0, fmt.Errorf("invalid IPv4 device subnet prefix: %v", prefix)
	}
	masked := prefix.Masked()
	baseBytes := masked.Addr().As4()
	base := binary.BigEndian.Uint32(baseBytes[:])

	hostBits := 32 - prefix.Bits()
	if hostBits < 2 {
		return 0, 0, fmt.Errorf("device subnet prefix %s is too small (need at least /30)", prefix)
	}
	var hostMask uint32
	if hostBits == 32 {
		hostMask = ^uint32(0)
	} else {
		hostMask = (uint32(1) << hostBits) - 1
	}
	broadcast := base | hostMask

	specifiedBytes := prefix.Addr().As4()
	specified := binary.BigEndian.Uint32(specifiedBytes[:])

	start := specified + 1
	if specified < base || specified >= broadcast {
		start = base + 1
	}
	end := broadcast - 1
	if start > end {
		return 0, 0, fmt.Errorf("no usable host addresses in device subnet prefix %s", prefix)
	}
	return start, end, nil
}

func uint32ToIPv4(v uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b).String()
}
