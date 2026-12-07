package network

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Authway Server needs a network of its own, as compose.yaml gives the container: its nftables table drops what it
// doesn't forward itself, and it removes the WireGuard interfaces it doesn't know. In the network of a Docker host
// (network_mode: host) that would block what the host forwards for its other containers, and remove the host's own
// WireGuard interfaces. A Docker host's network has bridges, docker0 and one for each network of Compose; a
// container's network has none, on Docker's bridge, on macvlan, or with the helper of compose.host-routes.yaml.

// bridgesOf reads the names of the bridges in the output of `ip -j link show type bridge`.
func bridgesOf(output []byte) ([]string, error) {
	if len(bytes.TrimSpace(output)) == 0 {
		return nil, nil
	}
	var links []struct {
		Name string `json:"ifname"`
	}
	if err := json.Unmarshal(output, &links); err != nil {
		return nil, fmt.Errorf("ip link: %w", err)
	}
	var names []string
	for _, link := range links {
		if link.Name != "" {
			names = append(names, link.Name)
		}
	}
	return names, nil
}

// sharedNetworkError says why Authway Server doesn't start in a network with bridges.
func sharedNetworkError(bridges []string) error {
	shown := bridges
	if len(shown) > 3 {
		shown = shown[:3]
	}
	return fmt.Errorf("this network has bridges (%s), so it's probably the Docker host's network: Authway Server needs "+
		"a network of its own, as compose.yaml gives it (not network_mode: host). In the host's network it would remove "+
		"the host's own WireGuard interfaces and block the traffic the host forwards for its other containers",
		strings.Join(shown, ", "))
}
