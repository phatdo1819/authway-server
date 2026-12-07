package network

import (
	"strings"
	"testing"
)

// The ports of an access rule, as an administrator writes them: whatever is written, ParsePorts refuses it or reads
// ports that String writes back as ParsePorts reads them, the same way, and that fit the set of nftables.
func FuzzParsePorts(f *testing.F) {
	for _, seed := range []string{"tcp/3389 udp/53 icmp", "tcp/80,443,1000-2000", "TCP udp/1-65535", "tcp/80 tcp", "udp/9,8,7-8"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		ports, ok := ParsePorts(strings.Fields(text))
		if !ok {
			return
		}
		written := ports.String()
		again, ok := ParsePorts(strings.Fields(written))
		if !ok || again.String() != written {
			t.Fatalf("%q read as %q, then %q (%v)", text, written, again.String(), ok)
		}
		if len(ports.TCP)+len(ports.UDP) > MaxPortItems {
			t.Fatalf("%q: more than %d items", text, MaxPortItems)
		}
		for _, ranges := range [][]PortRange{ports.TCP, ports.UDP} {
			for index, item := range ranges {
				if item.From == 0 || item.From > item.To || index > 0 && int(item.From) <= int(ranges[index-1].To)+1 {
					t.Fatalf("%q: ranges not sorted apart: %v", text, ranges)
				}
			}
		}
		ports.matches(false)
		ports.matches(true)
	})
}
