package netutil

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// ParsePortRange parses a port range expression.
// Supported formats:
// - "80-443"
// - "9-548"
// - "80,443,445"
// - "22" (single port)
func ParsePortRange(expr string) ([]int, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, fmt.Errorf("empty port range")
	}

	var ports []int
	chunks := strings.Split(expr, ",")
	for _, c := range chunks {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if strings.Contains(c, "-") {
			parts := strings.SplitN(c, "-", 2)
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid range: %q", c)
			}
			start, err := strconv.Atoi(strings.TrimSpace(parts[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid start port in %q: %w", c, err)
			}
			end, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid end port in %q: %w", c, err)
			}
			if start < 0 || start > 65535 || end < 0 || end > 65535 {
				return nil, fmt.Errorf("port out of range in %q", c)
			}
			if end < start {
				start, end = end, start
			}
			for p := start; p <= end; p++ {
				ports = append(ports, p)
			}
		} else {
			p, err := strconv.Atoi(c)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", c, err)
			}
			if p < 0 || p > 65535 {
				return nil, fmt.Errorf("port out of range: %d", p)
			}
			ports = append(ports, p)
		}
	}

	uniq := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		uniq[p] = struct{}{}
	}
	out := make([]int, 0, len(uniq))
	for p := range uniq {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// EnumerateIPv4 returns all IPs for the given CIDR (excluding network/broadcast for prefixes <= 30).
// Only IPv4 is supported.
func EnumerateIPv4(cidr string) ([]net.IP, error) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return nil, fmt.Errorf("parse CIDR: %w", err)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("only IPv4 CIDR is supported: %s", cidr)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("only IPv4 CIDR is supported: %s", cidr)
	}
	if ones < 0 || ones > 32 {
		return nil, fmt.Errorf("invalid prefix length: %s", cidr)
	}

	start := ipv4ToUint32(ip4)
	maskOnes := uint32(ones)
	hostBits := uint32(32) - maskOnes
	if hostBits == 0 {
		return []net.IP{ip4}, nil
	}

	network := start & ^uint32(0)<<(32-ones)
	broadcast := network | (1<<hostBits - 1)

	var ips []net.IP
	// Common convention: skip network and broadcast for "normal" subnets.
	if ones <= 30 {
		for v := network + 1; v <= broadcast-1; v++ {
			ips = append(ips, uint32ToIPv4(v))
		}
	} else {
		for v := network; v <= broadcast; v++ {
			ips = append(ips, uint32ToIPv4(v))
		}
	}
	return ips, nil
}

// IntSliceToSet converts a slice to a set: map[int]struct{}.
func IntSliceToSet(in []int) map[int]struct{} {
	out := make(map[int]struct{}, len(in))
	for _, v := range in {
		out[v] = struct{}{}
	}
	return out
}

func ipv4ToUint32(ip net.IP) uint32 {
	ip4 := ip.To4()
	return uint32(ip4[0])<<24 | uint32(ip4[1])<<16 | uint32(ip4[2])<<8 | uint32(ip4[3])
}

func uint32ToIPv4(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4()
}

