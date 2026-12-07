package network

import (
	"slices"
	"strings"
	"testing"
)

// The bridges of a network, as `ip -j link show type bridge` lists them: none in a container's network, docker0 and
// the bridges of Compose in a Docker host's network.
func TestBridgesOf(t *testing.T) {
	for _, empty := range []string{"", "\n", "[]", "[ ]\n"} {
		if names, err := bridgesOf([]byte(empty)); err != nil || len(names) != 0 {
			t.Errorf("%q: %v %v", empty, names, err)
		}
	}
	host := `[{"ifindex":3,"ifname":"docker0","flags":["NO-CARRIER","BROADCAST","MULTICAST","UP"],"mtu":1500,"operstate":"DOWN"},` +
		`{"ifindex":4,"ifname":"br-309ead0925c4","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,"operstate":"UP"}]`
	names, err := bridgesOf([]byte(host))
	if err != nil || !slices.Equal(names, []string{"docker0", "br-309ead0925c4"}) {
		t.Fatalf("host: %v %v", names, err)
	}
	if _, err := bridgesOf([]byte("Object \"link\" is unknown")); err == nil {
		t.Error("an output that isn't JSON taken")
	}
	message := sharedNetworkError(append(names, "br-2", "br-fourth")).Error()
	if !strings.Contains(message, "docker0, br-309ead0925c4, br-2)") || strings.Contains(message, "br-fourth") ||
		!strings.Contains(message, "network_mode: host") {
		t.Errorf("message: %s", message)
	}
}
