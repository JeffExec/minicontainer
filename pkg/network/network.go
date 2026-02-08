// Package network provides container networking using Linux virtual network devices.
//
// CONTAINER NETWORKING CONCEPTS:
//
// 1. NETWORK NAMESPACE ISOLATION:
//    Each container gets its own network namespace with:
//    - Own network interfaces (including loopback)
//    - Own routing table
//    - Own iptables/nftables rules
//    - Own sockets (processes can't see each other's connections)
//
// 2. VETH PAIRS (Virtual Ethernet):
//    A veth pair is like a virtual cable connecting two network namespaces:
//
//    ┌─────────────────┐              ┌─────────────────┐
//    │ Host Namespace  │              │ Container NS    │
//    │                 │              │                 │
//    │    veth-host ◄──┼──────────────┼─► eth0          │
//    │        │        │  veth pair   │      │          │
//    │        ▼        │              │      ▼          │
//    │   [ bridge0 ]   │              │  10.0.0.2/24    │
//    │        │        │              │                 │
//    │        ▼        │              │                 │
//    │   eth0 (NAT)    │              │                 │
//    └─────────────────┘              └─────────────────┘
//
//    - Created as a pair, one end moved to container namespace
//    - Packets sent to one end appear at the other
//    - Like plugging in an ethernet cable
//
// 3. LINUX BRIDGE:
//    A software switch that connects multiple interfaces:
//
//    ┌─────────────────────────────────────────────────────┐
//    │                    bridge0                          │
//    │  ┌─────────┐  ┌─────────┐  ┌─────────┐            │
//    │  │veth-c1  │  │veth-c2  │  │veth-c3  │            │
//    │  └────┬────┘  └────┬────┘  └────┬────┘            │
//    └───────┼────────────┼────────────┼──────────────────┘
//            │            │            │
//    ┌───────┼────┐ ┌─────┼──────┐ ┌───┼────────┐
//    │Container 1 │ │Container 2 │ │Container 3 │
//    │  10.0.0.2  │ │  10.0.0.3  │ │  10.0.0.4  │
//    └────────────┘ └────────────┘ └────────────┘
//
//    - Containers can communicate via bridge
//    - Bridge has IP for host communication
//    - NAT/masquerade for internet access
//
// SYSCALLS AND TOOLS:
// - netlink: Kernel interface for network configuration (used via /sbin/ip)
// - ioctl: Low-level device control
// - We use the `ip` command as it's more readable for learning
//
// SECURITY CONSIDERATIONS:
// - Network namespaces provide isolation
// - iptables rules needed to control traffic
// - Container can still perform network attacks within its namespace
// - Consider network policies (like Kubernetes NetworkPolicy)
//
package network

import (
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
)

// Config holds network configuration for a container
type Config struct {
	// Mode: "bridge", "host", "none"
	Mode string

	// BridgeName is the bridge interface to connect to
	BridgeName string

	// ContainerID for generating interface names
	ContainerID string

	// IPAddress to assign to container (CIDR notation)
	IPAddress string

	// Gateway IP for default route
	Gateway string

	// DNS servers
	DNS []string
}

// Manager manages container networking
type Manager struct {
	config *Config

	// Generated names
	hostVeth      string // veth end in host namespace
	containerVeth string // veth end in container (always "eth0")
}

// NewManager creates a new network manager
func NewManager(config *Config) *Manager {
	// Generate unique veth names using container ID prefix
	// veth names limited to 15 chars (IFNAMSIZ - 1)
	suffix := config.ContainerID
	if len(suffix) > 8 {
		suffix = suffix[:8]
	}

	return &Manager{
		config:        config,
		hostVeth:      fmt.Sprintf("veth%s", suffix),
		containerVeth: "eth0",
	}
}

// DefaultBridgeConfig returns the default bridge network configuration
func DefaultBridgeConfig() *BridgeConfig {
	return &BridgeConfig{
		Name:    "minicontainer0",
		Subnet:  "10.88.0.0/16",
		Gateway: "10.88.0.1",
	}
}

// BridgeConfig holds bridge network configuration
type BridgeConfig struct {
	Name    string
	Subnet  string
	Gateway string
}

// SetupBridge creates the container bridge network
//
// This creates a Linux bridge interface that acts as a virtual switch.
// All containers connect to this bridge and can communicate with each other.
//
// Steps:
// 1. Create bridge interface
// 2. Assign IP address (becomes gateway for containers)
// 3. Bring interface up
// 4. Enable IP forwarding
// 5. Set up NAT for internet access
//
func SetupBridge(config *BridgeConfig) error {
	// Check if bridge already exists
	if _, err := net.InterfaceByName(config.Name); err == nil {
		// Bridge exists, nothing to do
		return nil
	}

	// Create bridge interface
	// `ip link add <name> type bridge`
	//
	// This uses netlink to create a bridge device.
	// A bridge is like a virtual network switch - packets sent to one port
	// are forwarded to the appropriate port based on MAC addresses.
	if err := run("ip", "link", "add", config.Name, "type", "bridge"); err != nil {
		return fmt.Errorf("failed to create bridge: %w", err)
	}

	// Assign IP address to bridge
	// `ip addr add <gateway>/24 dev <bridge>`
	//
	// The bridge IP serves as the gateway for containers.
	// When containers want to reach external networks, they route through this IP.
	mask := strings.Split(config.Subnet, "/")[1]
	addr := fmt.Sprintf("%s/%s", config.Gateway, mask)
	if err := run("ip", "addr", "add", addr, "dev", config.Name); err != nil {
		// Address might already exist
		if !strings.Contains(err.Error(), "RTNETLINK answers: File exists") {
			return fmt.Errorf("failed to add address to bridge: %w", err)
		}
	}

	// Bring bridge interface up
	// `ip link set <bridge> up`
	if err := run("ip", "link", "set", config.Name, "up"); err != nil {
		return fmt.Errorf("failed to bring up bridge: %w", err)
	}

	// Enable IP forwarding
	// This allows the kernel to forward packets between interfaces.
	// Without this, packets from containers can't reach external networks.
	//
	// /proc/sys/net/ipv4/ip_forward = 1
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0644); err != nil {
		return fmt.Errorf("failed to enable IP forwarding: %w", err)
	}

	// Set up NAT (Network Address Translation)
	// This allows containers to access the internet using the host's IP.
	//
	// iptables -t nat -A POSTROUTING -s <subnet> ! -o <bridge> -j MASQUERADE
	//
	// Translation:
	// - Table: nat (for address translation)
	// - Chain: POSTROUTING (after routing decision)
	// - Source: Container subnet
	// - Not output interface bridge (don't NAT container-to-container)
	// - Action: MASQUERADE (replace source IP with outgoing interface's IP)
	if err := run("iptables", "-t", "nat", "-A", "POSTROUTING",
		"-s", config.Subnet, "!", "-o", config.Name, "-j", "MASQUERADE"); err != nil {
		// Rule might already exist
		if !strings.Contains(err.Error(), "already exists") {
			fmt.Printf("Warning: failed to add NAT rule: %v\n", err)
		}
	}

	// Allow forwarding to/from the bridge
	// iptables -A FORWARD -i <bridge> -j ACCEPT
	// iptables -A FORWARD -o <bridge> -j ACCEPT
	run("iptables", "-A", "FORWARD", "-i", config.Name, "-j", "ACCEPT")
	run("iptables", "-A", "FORWARD", "-o", config.Name, "-j", "ACCEPT")

	return nil
}

// Setup configures networking for a container
func (m *Manager) Setup(containerPID int) error {
	switch m.config.Mode {
	case "none":
		// No networking setup needed
		return nil

	case "host":
		// Container shares host network namespace
		// This is handled at namespace creation time
		return nil

	case "bridge":
		return m.setupBridgeNetwork(containerPID)

	default:
		return fmt.Errorf("unknown network mode: %s", m.config.Mode)
	}
}

// setupBridgeNetwork sets up veth pair and connects to bridge
//
// Creates a virtual ethernet pair:
// - One end stays in host namespace, attached to bridge
// - Other end moved to container namespace, becomes eth0
//
func (m *Manager) setupBridgeNetwork(containerPID int) error {
	// Step 1: Create veth pair
	//
	// `ip link add <host-veth> type veth peer name <container-veth>`
	//
	// This creates two connected interfaces. Packets written to one
	// appear on the other, like a virtual ethernet cable.
	if err := run("ip", "link", "add",
		m.hostVeth, "type", "veth", "peer", "name", m.containerVeth); err != nil {
		return fmt.Errorf("failed to create veth pair: %w", err)
	}

	// Step 2: Attach host end to bridge
	//
	// `ip link set <host-veth> master <bridge>`
	//
	// The bridge will forward packets from this interface to other
	// interfaces on the bridge (other containers) or route them externally.
	if err := run("ip", "link", "set", m.hostVeth, "master", m.config.BridgeName); err != nil {
		return fmt.Errorf("failed to attach to bridge: %w", err)
	}

	// Step 3: Bring host end up
	if err := run("ip", "link", "set", m.hostVeth, "up"); err != nil {
		return fmt.Errorf("failed to bring up host veth: %w", err)
	}

	// Step 4: Move container end to container's network namespace
	//
	// `ip link set <container-veth> netns <pid>`
	//
	// This moves the interface to the container's network namespace.
	// The interface will no longer be visible in the host namespace.
	// We reference the namespace by the PID of a process in that namespace.
	if err := run("ip", "link", "set", m.containerVeth,
		"netns", fmt.Sprintf("%d", containerPID)); err != nil {
		return fmt.Errorf("failed to move veth to container: %w", err)
	}

	// Step 5: Configure the container end (run inside container's netns)
	//
	// We use `nsenter` to run commands in the container's network namespace.
	// This is equivalent to `ip netns exec` but works with PID-based namespaces.
	nsenter := []string{"nsenter", "-t", fmt.Sprintf("%d", containerPID), "-n", "--"}

	// Bring up loopback
	// Every network namespace starts with a down loopback interface.
	// We need to bring it up for localhost communication.
	if err := run(append(nsenter, "ip", "link", "set", "lo", "up")...); err != nil {
		return fmt.Errorf("failed to bring up loopback: %w", err)
	}

	// Set IP address on container interface
	// `ip addr add <ip>/24 dev eth0`
	if err := run(append(nsenter, "ip", "addr", "add",
		m.config.IPAddress, "dev", m.containerVeth)...); err != nil {
		return fmt.Errorf("failed to set container IP: %w", err)
	}

	// Bring container interface up
	if err := run(append(nsenter, "ip", "link", "set", m.containerVeth, "up")...); err != nil {
		return fmt.Errorf("failed to bring up container veth: %w", err)
	}

	// Add default route through gateway
	// `ip route add default via <gateway>`
	//
	// This tells the container to send all external traffic to the bridge IP.
	if err := run(append(nsenter, "ip", "route", "add", "default", "via", m.config.Gateway)...); err != nil {
		return fmt.Errorf("failed to add default route: %w", err)
	}

	return nil
}

// Cleanup removes network resources for a container
func (m *Manager) Cleanup() error {
	// Delete host veth (this also removes the container end)
	// When one end of a veth pair is deleted, the other is automatically removed.
	if m.config.Mode == "bridge" {
		run("ip", "link", "delete", m.hostVeth)
	}
	return nil
}

// AllocateIP allocates an IP address from the subnet
// This is a simple sequential allocator for demonstration
func AllocateIP(subnet string, used []string) (string, error) {
	_, ipnet, err := net.ParseCIDR(subnet)
	if err != nil {
		return "", fmt.Errorf("invalid subnet: %w", err)
	}

	// Convert used IPs to map for quick lookup
	usedMap := make(map[string]bool)
	for _, ip := range used {
		usedMap[ip] = true
	}

	// Iterate through subnet, skipping network address and gateway (.0 and .1)
	ip := ipnet.IP.To4()
	for ip[3] = 2; ip[3] < 255; ip[3]++ {
		candidate := ip.String()
		if !usedMap[candidate] {
			// Return with the same mask as subnet
			mask, _ := ipnet.Mask.Size()
			return fmt.Sprintf("%s/%d", candidate, mask), nil
		}
	}

	return "", fmt.Errorf("no available IPs in subnet %s", subnet)
}

// GenerateMAC generates a random MAC address
func GenerateMAC() string {
	buf := make([]byte, 6)
	rand.Read(buf)

	// Set local bit, clear multicast bit
	// This makes it a valid unicast, locally administered MAC
	buf[0] = (buf[0] | 0x02) & 0xfe

	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		buf[0], buf[1], buf[2], buf[3], buf[4], buf[5])
}

// SetupPortForward sets up port forwarding from host to container
//
// This uses iptables DNAT (Destination NAT) to forward connections.
//
// iptables -t nat -A PREROUTING -p tcp --dport <host-port> -j DNAT --to <container-ip>:<container-port>
// iptables -t nat -A OUTPUT -p tcp --dport <host-port> -j DNAT --to <container-ip>:<container-port>
//
func SetupPortForward(hostPort, containerIP string, containerPort int, protocol string) error {
	containerAddr := fmt.Sprintf("%s:%d", containerIP, containerPort)

	// PREROUTING: For packets from external sources
	if err := run("iptables", "-t", "nat", "-A", "PREROUTING",
		"-p", protocol, "--dport", hostPort,
		"-j", "DNAT", "--to-destination", containerAddr); err != nil {
		return fmt.Errorf("failed to add PREROUTING rule: %w", err)
	}

	// OUTPUT: For packets from localhost
	if err := run("iptables", "-t", "nat", "-A", "OUTPUT",
		"-p", protocol, "--dport", hostPort,
		"-j", "DNAT", "--to-destination", containerAddr); err != nil {
		return fmt.Errorf("failed to add OUTPUT rule: %w", err)
	}

	return nil
}

// RemovePortForward removes port forwarding rules
func RemovePortForward(hostPort, containerIP string, containerPort int, protocol string) error {
	containerAddr := fmt.Sprintf("%s:%d", containerIP, containerPort)

	run("iptables", "-t", "nat", "-D", "PREROUTING",
		"-p", protocol, "--dport", hostPort,
		"-j", "DNAT", "--to-destination", containerAddr)

	run("iptables", "-t", "nat", "-D", "OUTPUT",
		"-p", protocol, "--dport", hostPort,
		"-j", "DNAT", "--to-destination", containerAddr)

	return nil
}

// run executes a command and returns any error
func run(args ...string) error {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// DocumentNetworking provides educational documentation
func DocumentNetworking() string {
	return `
CONTAINER NETWORKING - Connecting Isolated Processes

┌─────────────────────────────────────────────────────────────────────┐
│                         HOST SYSTEM                                 │
│                                                                     │
│  Internet ◄──► eth0 (192.168.1.100)                                │
│                  │                                                  │
│                  │ IP forwarding + NAT                              │
│                  ▼                                                  │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                    minicontainer0 (bridge)                   │   │
│  │                      10.88.0.1/16                            │   │
│  │                                                               │   │
│  │   veth-abc123        veth-def456        veth-ghi789          │   │
│  │      │                  │                  │                 │   │
│  └──────┼──────────────────┼──────────────────┼─────────────────┘   │
│         │ veth pair        │ veth pair        │ veth pair          │
│         │                  │                  │                     │
│  ┌──────┼────────┐  ┌──────┼────────┐  ┌──────┼────────┐           │
│  │ Container A   │  │ Container B   │  │ Container C   │           │
│  │               │  │               │  │               │           │
│  │   eth0        │  │   eth0        │  │   eth0        │           │
│  │ 10.88.0.2/16  │  │ 10.88.0.3/16  │  │ 10.88.0.4/16  │           │
│  │               │  │               │  │               │           │
│  │  (nginx)      │  │  (postgres)   │  │   (redis)     │           │
│  └───────────────┘  └───────────────┘  └───────────────┘           │
└─────────────────────────────────────────────────────────────────────┘

VETH PAIR CREATION:

  1. Create pair:  ip link add veth-host type veth peer name veth-container
  
     Before: veth-host ◄──────► veth-container (both in host netns)
     
  2. Move one end: ip link set veth-container netns <pid>
  
     After:  veth-host ◄──────► eth0 (in container netns)
             (host netns)        (container netns)

PACKET FLOW (Container → Internet):

  1. Container sends packet: src=10.88.0.2, dst=8.8.8.8
  2. Packet exits via eth0 (container's default route → 10.88.0.1)
  3. Through veth pair to host's veth-abc123
  4. Bridge forwards to host's routing
  5. NAT (MASQUERADE): src=192.168.1.100, dst=8.8.8.8
  6. Packet goes to internet
  
  Response reverses the path, NAT translates back.

PACKET FLOW (Container → Container):

  1. Container A sends: src=10.88.0.2, dst=10.88.0.3
  2. Through veth to bridge
  3. Bridge sees dst MAC → forwards to veth-def456
  4. Through veth to Container B's eth0
  
  No NAT needed for container-to-container!

IPTABLES RULES:

  NAT Table:
  ┌────────────────────────────────────────────────────────────────┐
  │ POSTROUTING: -s 10.88.0.0/16 ! -o minicontainer0 -j MASQUERADE │
  │              (NAT container traffic going to external networks)│
  └────────────────────────────────────────────────────────────────┘
  
  Port Forward Example (host:8080 → container:80):
  ┌────────────────────────────────────────────────────────────────┐
  │ PREROUTING: -p tcp --dport 8080 -j DNAT --to 10.88.0.2:80     │
  │ OUTPUT:     -p tcp --dport 8080 -j DNAT --to 10.88.0.2:80     │
  └────────────────────────────────────────────────────────────────┘

NETWORK MODES:

  bridge (default):
    - Container gets own network namespace
    - Connected to bridge via veth pair
    - NAT for external access
    - Containers can talk to each other
  
  host:
    - Container shares host's network namespace
    - No isolation, but maximum performance
    - Container binds directly to host ports
  
  none:
    - Container has network namespace but no interfaces
    - Only loopback available
    - Maximum isolation

SECURITY CONSIDERATIONS:

  1. Network Namespace Isolation:
     + Containers can't see each other's sockets
     + Each has own iptables rules
     - Can still perform network attacks

  2. Bridge Security:
     + ARP/MAC isolation within bridge
     - Containers can ARP spoof each other without ebtables
     Consider: ebtables rules for L2 filtering

  3. Firewall Rules:
     + Control container network access
     + Rate limiting possible
     Consider: NetworkPolicy-style rules

  4. DNS:
     - Container DNS typically points to host or external
     - DNS traffic could leak information
     Consider: Container-specific DNS resolution
`
}
