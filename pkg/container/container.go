// Package container provides core container lifecycle management.
//
// A container is fundamentally a process with isolated resources:
// - Namespaces: Isolate what the process can see (PIDs, network, filesystem, etc.)
// - Cgroups: Limit what the process can use (CPU, memory, I/O)
// - Rootfs: Isolated filesystem tree using overlay + pivot_root
//
// This implementation demonstrates the Linux primitives that Docker/containerd use.
package container

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// State represents the current state of a container
type State string

const (
	StateCreated State = "created" // Container exists but process not started
	StateRunning State = "running" // Container process is running
	StateStopped State = "stopped" // Container process has exited
)

// Config holds container configuration
type Config struct {
	// ID is the unique container identifier
	ID string `json:"id"`

	// Image is the OCI image reference (e.g., "alpine:latest")
	Image string `json:"image"`

	// Command is the process to run inside the container
	Command []string `json:"command"`

	// Env holds environment variables for the container
	Env []string `json:"env"`

	// WorkingDir is the working directory inside the container
	WorkingDir string `json:"working_dir"`

	// Hostname for the UTS namespace
	Hostname string `json:"hostname"`

	// Resource limits
	Resources ResourceConfig `json:"resources"`

	// Network configuration
	Network NetworkConfig `json:"network"`

	// User namespace mapping
	UserMapping *UserMapping `json:"user_mapping,omitempty"`
}

// ResourceConfig specifies cgroup resource limits
type ResourceConfig struct {
	// MemoryLimit in bytes (0 = unlimited)
	MemoryLimit int64 `json:"memory_limit"`

	// CPUShares relative weight (default 1024)
	CPUShares int64 `json:"cpu_shares"`

	// CPUQuota in microseconds per CPUPeriod (0 = unlimited)
	CPUQuota int64 `json:"cpu_quota"`

	// CPUPeriod in microseconds (default 100000 = 100ms)
	CPUPeriod int64 `json:"cpu_period"`

	// PidsLimit maximum number of processes (0 = unlimited)
	PidsLimit int64 `json:"pids_limit"`
}

// NetworkConfig specifies container networking
type NetworkConfig struct {
	// Mode: "bridge", "host", "none"
	Mode string `json:"mode"`

	// Bridge name to connect to (for bridge mode)
	Bridge string `json:"bridge"`

	// IPAddress assigned to container (CIDR notation)
	IPAddress string `json:"ip_address,omitempty"`

	// Gateway IP address
	Gateway string `json:"gateway,omitempty"`

	// PortMappings from host to container
	PortMappings []PortMapping `json:"port_mappings,omitempty"`

	// DNS servers
	DNS []string `json:"dns,omitempty"`
}

// PortMapping defines a port forward from host to container
type PortMapping struct {
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Protocol      string `json:"protocol"` // "tcp" or "udp"
}

// UserMapping defines UID/GID mapping for user namespaces
type UserMapping struct {
	// UIDMappings maps container UIDs to host UIDs
	UIDMappings []IDMapping `json:"uid_mappings"`
	// GIDMappings maps container GIDs to host GIDs
	GIDMappings []IDMapping `json:"gid_mappings"`
}

// IDMapping represents a single UID/GID mapping
type IDMapping struct {
	ContainerID int `json:"container_id"` // ID inside container
	HostID      int `json:"host_id"`      // ID on host
	Size        int `json:"size"`         // Range size
}

// Container represents a running or stopped container
type Container struct {
	Config *Config `json:"config"`
	State  State   `json:"state"`
	PID    int     `json:"pid"`     // PID of the init process (in host namespace)
	Rootfs string  `json:"rootfs"`  // Path to container root filesystem

	// Runtime state
	CreatedAt time.Time  `json:"created_at"`
	StartedAt *time.Time `json:"started_at,omitempty"`
	ExitedAt  *time.Time `json:"exited_at,omitempty"`
	ExitCode  int        `json:"exit_code"`

	// Internal paths
	bundlePath string // Path to OCI bundle
	cgroupPath string // Path to container's cgroup

	mu sync.Mutex
}

// Runtime manages container lifecycle
type Runtime struct {
	// Root directory for container state
	Root string

	// Images directory for extracted images
	ImagesDir string

	// Containers directory for container state
	ContainersDir string

	mu sync.RWMutex
}

// NewRuntime creates a new container runtime
func NewRuntime(root string) (*Runtime, error) {
	r := &Runtime{
		Root:          root,
		ImagesDir:     filepath.Join(root, "images"),
		ContainersDir: filepath.Join(root, "containers"),
	}

	// Create directory structure
	dirs := []string{
		r.Root,
		r.ImagesDir,
		r.ContainersDir,
		filepath.Join(root, "overlay"), // For overlay filesystem layers
		filepath.Join(root, "network"), // Network state
	}

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, fmt.Errorf("failed to create %s: %w", dir, err)
		}
	}

	return r, nil
}

// containerDir returns the state directory for a container
func (r *Runtime) containerDir(id string) string {
	return filepath.Join(r.ContainersDir, id)
}

// SaveContainer persists container state to disk
func (r *Runtime) SaveContainer(c *Container) error {
	dir := r.containerDir(c.Config.ID)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create container dir: %w", err)
	}

	statePath := filepath.Join(dir, "state.json")
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal state: %w", err)
	}

	if err := os.WriteFile(statePath, data, 0644); err != nil {
		return fmt.Errorf("failed to write state: %w", err)
	}

	return nil
}

// LoadContainer loads container state from disk
func (r *Runtime) LoadContainer(id string) (*Container, error) {
	statePath := filepath.Join(r.containerDir(id), "state.json")
	data, err := os.ReadFile(statePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read state: %w", err)
	}

	var c Container
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("failed to unmarshal state: %w", err)
	}

	return &c, nil
}

// ListContainers returns all containers
func (r *Runtime) ListContainers() ([]*Container, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	entries, err := os.ReadDir(r.ContainersDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read containers dir: %w", err)
	}

	var containers []*Container
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		c, err := r.LoadContainer(entry.Name())
		if err != nil {
			continue // Skip broken containers
		}

		// Update state based on process status
		if c.State == StateRunning && c.PID > 0 {
			if err := syscall.Kill(c.PID, 0); err != nil {
				c.State = StateStopped
			}
		}

		containers = append(containers, c)
	}

	return containers, nil
}

// DeleteContainer removes a container
func (r *Runtime) DeleteContainer(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	c, err := r.LoadContainer(id)
	if err != nil {
		return fmt.Errorf("container not found: %w", err)
	}

	if c.State == StateRunning {
		return fmt.Errorf("cannot delete running container %s", id)
	}

	// Remove container directory
	dir := r.containerDir(id)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("failed to remove container dir: %w", err)
	}

	return nil
}
