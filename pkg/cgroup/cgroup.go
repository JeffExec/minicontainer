// Package cgroup provides Linux cgroup (control group) management for resource limits.
//
// CGROUPS EXPLAINED:
// Control groups (cgroups) are a Linux kernel feature that limits, accounts for,
// and isolates resource usage (CPU, memory, I/O, etc.) of process groups.
//
// There are two versions of the cgroup API:
//
// CGROUP v1 (legacy, still common):
// - Multiple hierarchies, each with one controller
// - /sys/fs/cgroup/<controller>/<group>/
// - Example: /sys/fs/cgroup/memory/mycontainer/memory.limit_in_bytes
//
// CGROUP v2 (unified, modern):
// - Single hierarchy with all controllers
// - /sys/fs/cgroup/<group>/
// - Example: /sys/fs/cgroup/mycontainer/memory.max
//
// This implementation supports both v1 and v2, auto-detecting which is available.
//
// KEY CONTROLLERS:
//
// 1. CPU Controller:
//    - cpu.shares: Relative CPU time weight (v1)
//    - cpu.cfs_quota_us: Maximum CPU time in microseconds per period (v1)
//    - cpu.cfs_period_us: Period for quota enforcement (v1)
//    - cpu.max: "quota period" format (v2)
//
// 2. Memory Controller:
//    - memory.limit_in_bytes: Hard memory limit (v1)
//    - memory.soft_limit_in_bytes: Soft limit for reclaim (v1)
//    - memory.max: Hard limit (v2)
//    - memory.high: Throttle point (v2)
//    - memory.oom.group: Kill entire cgroup on OOM (v2)
//
// 3. PIDs Controller:
//    - pids.max: Maximum number of processes
//    - Prevents fork bombs
//
// SECURITY CONSIDERATIONS:
// - Cgroups don't provide isolation, only limits
// - Container can still see it's being limited
// - Resource exhaustion still possible within limits
// - Some resources (kernel memory) can escape limits
//
package cgroup

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Version represents the cgroup version
type Version int

const (
	V1 Version = 1
	V2 Version = 2
)

// Manager manages cgroups for a container
type Manager struct {
	// Path is the cgroup path (relative to cgroup root)
	Path string

	// Version is the detected cgroup version
	Version Version

	// Root is the cgroup filesystem root
	Root string
}

// Config specifies resource limits
type Config struct {
	// Memory limit in bytes (0 = unlimited)
	MemoryLimit int64

	// Memory soft limit (for reclaim pressure)
	MemorySoftLimit int64

	// CPU shares (relative weight, default 1024)
	CPUShares int64

	// CPU quota in microseconds (0 = unlimited)
	CPUQuota int64

	// CPU period in microseconds (default 100000 = 100ms)
	CPUPeriod int64

	// Maximum number of processes (0 = unlimited)
	PidsLimit int64

	// Kill all processes in cgroup on OOM (v2 only)
	OOMKillAll bool
}

// DetectVersion determines which cgroup version is in use
func DetectVersion() Version {
	// Check for cgroup2 unified hierarchy
	// In v2, /sys/fs/cgroup is a single hierarchy with cgroup.controllers file
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		return V2
	}

	// Check for v1 hierarchies
	if _, err := os.Stat("/sys/fs/cgroup/memory"); err == nil {
		return V1
	}

	// Default to v2 (modern systems)
	return V2
}

// NewManager creates a new cgroup manager
func NewManager(containerID string) (*Manager, error) {
	version := DetectVersion()

	m := &Manager{
		Path:    filepath.Join("minicontainer", containerID),
		Version: version,
	}

	switch version {
	case V1:
		m.Root = "/sys/fs/cgroup"
	case V2:
		m.Root = "/sys/fs/cgroup"
	}

	return m, nil
}

// Create creates the cgroup directories
func (m *Manager) Create() error {
	switch m.Version {
	case V1:
		return m.createV1()
	case V2:
		return m.createV2()
	}
	return fmt.Errorf("unknown cgroup version")
}

// createV1 creates cgroup directories for v1
func (m *Manager) createV1() error {
	// Create cgroups in each controller hierarchy
	controllers := []string{"cpu", "cpuacct", "memory", "pids", "blkio"}

	for _, controller := range controllers {
		path := filepath.Join(m.Root, controller, m.Path)
		if err := os.MkdirAll(path, 0755); err != nil {
			// Some controllers might not exist, that's ok
			continue
		}
	}

	return nil
}

// createV2 creates cgroup directory for v2
func (m *Manager) createV2() error {
	path := filepath.Join(m.Root, m.Path)
	if err := os.MkdirAll(path, 0755); err != nil {
		return fmt.Errorf("failed to create cgroup: %w", err)
	}

	// Enable controllers in parent
	// We need to write to the parent's cgroup.subtree_control
	parentPath := filepath.Dir(path)
	subtreeControl := filepath.Join(parentPath, "cgroup.subtree_control")

	// Try to enable controllers
	controllers := []string{"cpu", "memory", "pids"}
	for _, c := range controllers {
		data := fmt.Sprintf("+%s", c)
		os.WriteFile(subtreeControl, []byte(data), 0644) // Ignore errors
	}

	return nil
}

// Apply applies resource limits to the cgroup
func (m *Manager) Apply(config *Config) error {
	switch m.Version {
	case V1:
		return m.applyV1(config)
	case V2:
		return m.applyV2(config)
	}
	return fmt.Errorf("unknown cgroup version")
}

// applyV1 applies limits for cgroup v1
func (m *Manager) applyV1(config *Config) error {
	// Memory limits
	if config.MemoryLimit > 0 {
		memPath := filepath.Join(m.Root, "memory", m.Path)

		// memory.limit_in_bytes: Hard limit
		// When exceeded, OOM killer is triggered
		if err := writeFile(filepath.Join(memPath, "memory.limit_in_bytes"),
			strconv.FormatInt(config.MemoryLimit, 10)); err != nil {
			return fmt.Errorf("failed to set memory limit: %w", err)
		}

		// memory.memsw.limit_in_bytes: Memory + swap limit
		// Prevents container from using swap beyond memory limit
		// Set to same as memory limit to prevent swap usage
		writeFile(filepath.Join(memPath, "memory.memsw.limit_in_bytes"),
			strconv.FormatInt(config.MemoryLimit, 10)) // Ignore error if swap accounting disabled
	}

	if config.MemorySoftLimit > 0 {
		memPath := filepath.Join(m.Root, "memory", m.Path)

		// memory.soft_limit_in_bytes: Soft limit
		// Kernel prefers to reclaim memory from groups exceeding soft limit
		if err := writeFile(filepath.Join(memPath, "memory.soft_limit_in_bytes"),
			strconv.FormatInt(config.MemorySoftLimit, 10)); err != nil {
			return fmt.Errorf("failed to set memory soft limit: %w", err)
		}
	}

	// CPU limits
	cpuPath := filepath.Join(m.Root, "cpu", m.Path)

	if config.CPUShares > 0 {
		// cpu.shares: Relative CPU time weight
		// Default is 1024. A group with 512 gets half the CPU time
		// of a group with 1024 when both are competing.
		if err := writeFile(filepath.Join(cpuPath, "cpu.shares"),
			strconv.FormatInt(config.CPUShares, 10)); err != nil {
			return fmt.Errorf("failed to set CPU shares: %w", err)
		}
	}

	if config.CPUQuota > 0 {
		period := config.CPUPeriod
		if period == 0 {
			period = 100000 // 100ms default
		}

		// cpu.cfs_period_us: Scheduling period in microseconds
		// Default is 100000 (100ms)
		if err := writeFile(filepath.Join(cpuPath, "cpu.cfs_period_us"),
			strconv.FormatInt(period, 10)); err != nil {
			return fmt.Errorf("failed to set CPU period: %w", err)
		}

		// cpu.cfs_quota_us: Maximum CPU time per period
		// -1 = unlimited
		// 50000 with 100000 period = 50% of one CPU
		// 200000 with 100000 period = 2 CPUs worth
		if err := writeFile(filepath.Join(cpuPath, "cpu.cfs_quota_us"),
			strconv.FormatInt(config.CPUQuota, 10)); err != nil {
			return fmt.Errorf("failed to set CPU quota: %w", err)
		}
	}

	// PIDs limit
	if config.PidsLimit > 0 {
		pidsPath := filepath.Join(m.Root, "pids", m.Path)

		// pids.max: Maximum number of processes
		// Prevents fork bombs within the cgroup
		if err := writeFile(filepath.Join(pidsPath, "pids.max"),
			strconv.FormatInt(config.PidsLimit, 10)); err != nil {
			return fmt.Errorf("failed to set pids limit: %w", err)
		}
	}

	return nil
}

// applyV2 applies limits for cgroup v2
func (m *Manager) applyV2(config *Config) error {
	cgroupPath := filepath.Join(m.Root, m.Path)

	// Memory limits
	if config.MemoryLimit > 0 {
		// memory.max: Hard limit (replaces memory.limit_in_bytes)
		// "max" for unlimited, otherwise bytes
		if err := writeFile(filepath.Join(cgroupPath, "memory.max"),
			strconv.FormatInt(config.MemoryLimit, 10)); err != nil {
			// Memory controller might not be available
			fmt.Printf("Warning: failed to set memory.max: %v\n", err)
		}

		// memory.swap.max: Swap limit
		// Set to 0 to disable swap
		writeFile(filepath.Join(cgroupPath, "memory.swap.max"), "0")
	}

	if config.MemorySoftLimit > 0 {
		// memory.high: Throttle point (replaces soft_limit)
		// When usage exceeds this, the cgroup is throttled
		writeFile(filepath.Join(cgroupPath, "memory.high"),
			strconv.FormatInt(config.MemorySoftLimit, 10))
	}

	// CPU limits
	if config.CPUQuota > 0 || config.CPUPeriod > 0 {
		period := config.CPUPeriod
		if period == 0 {
			period = 100000
		}

		quota := config.CPUQuota
		quotaStr := "max"
		if quota > 0 {
			quotaStr = strconv.FormatInt(quota, 10)
		}

		// cpu.max: "quota period" format
		// "max 100000" = unlimited
		// "50000 100000" = 50% of one CPU
		value := fmt.Sprintf("%s %d", quotaStr, period)
		if err := writeFile(filepath.Join(cgroupPath, "cpu.max"), value); err != nil {
			fmt.Printf("Warning: failed to set cpu.max: %v\n", err)
		}
	}

	if config.CPUShares > 0 {
		// cpu.weight: Replaces cpu.shares
		// Range: 1-10000 (default 100)
		// Convert from shares (default 1024) to weight
		// weight = (shares / 1024) * 100, clamped to 1-10000
		weight := (config.CPUShares * 100) / 1024
		if weight < 1 {
			weight = 1
		}
		if weight > 10000 {
			weight = 10000
		}
		writeFile(filepath.Join(cgroupPath, "cpu.weight"),
			strconv.FormatInt(weight, 10))
	}

	// PIDs limit
	if config.PidsLimit > 0 {
		// pids.max: Same as v1
		if err := writeFile(filepath.Join(cgroupPath, "pids.max"),
			strconv.FormatInt(config.PidsLimit, 10)); err != nil {
			fmt.Printf("Warning: failed to set pids.max: %v\n", err)
		}
	}

	// OOM handling
	if config.OOMKillAll {
		// memory.oom.group: When 1, OOM killer kills entire cgroup
		// This ensures clean container termination on OOM
		writeFile(filepath.Join(cgroupPath, "memory.oom.group"), "1")
	}

	return nil
}

// AddProcess adds a process to the cgroup
func (m *Manager) AddProcess(pid int) error {
	switch m.Version {
	case V1:
		return m.addProcessV1(pid)
	case V2:
		return m.addProcessV2(pid)
	}
	return fmt.Errorf("unknown cgroup version")
}

// addProcessV1 adds process to v1 cgroups
func (m *Manager) addProcessV1(pid int) error {
	controllers := []string{"cpu", "cpuacct", "memory", "pids", "blkio"}

	for _, controller := range controllers {
		// cgroup.procs: Write PID to add process and all its threads
		// tasks: Would add only a single thread
		procsPath := filepath.Join(m.Root, controller, m.Path, "cgroup.procs")
		if err := writeFile(procsPath, strconv.Itoa(pid)); err != nil {
			// Controller might not exist
			continue
		}
	}

	return nil
}

// addProcessV2 adds process to v2 cgroup
func (m *Manager) addProcessV2(pid int) error {
	// cgroup.procs: Write PID to add process
	procsPath := filepath.Join(m.Root, m.Path, "cgroup.procs")
	return writeFile(procsPath, strconv.Itoa(pid))
}

// GetPath returns the cgroup path
func (m *Manager) GetPath() string {
	switch m.Version {
	case V1:
		return filepath.Join(m.Root, "memory", m.Path)
	case V2:
		return filepath.Join(m.Root, m.Path)
	}
	return ""
}

// Stats returns current cgroup statistics
type Stats struct {
	// Memory stats
	MemoryUsage     int64
	MemoryLimit     int64
	MemoryCache     int64
	MemoryRSS       int64
	MemorySwap      int64
	MemoryFailCount int64

	// CPU stats
	CPUUsageTotal  uint64 // nanoseconds
	CPUUsageUser   uint64
	CPUUsageSystem uint64

	// PIDs stats
	PidsCurrent int64
	PidsLimit   int64
}

// GetStats returns current cgroup statistics
func (m *Manager) GetStats() (*Stats, error) {
	stats := &Stats{}

	switch m.Version {
	case V1:
		m.getStatsV1(stats)
	case V2:
		m.getStatsV2(stats)
	}

	return stats, nil
}

func (m *Manager) getStatsV1(stats *Stats) {
	memPath := filepath.Join(m.Root, "memory", m.Path)

	// Memory usage
	if data, err := os.ReadFile(filepath.Join(memPath, "memory.usage_in_bytes")); err == nil {
		stats.MemoryUsage, _ = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	}

	// Memory limit
	if data, err := os.ReadFile(filepath.Join(memPath, "memory.limit_in_bytes")); err == nil {
		stats.MemoryLimit, _ = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	}

	// Parse memory.stat for detailed info
	if data, err := os.ReadFile(filepath.Join(memPath, "memory.stat")); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) != 2 {
				continue
			}
			value, _ := strconv.ParseInt(fields[1], 10, 64)
			switch fields[0] {
			case "cache":
				stats.MemoryCache = value
			case "rss":
				stats.MemoryRSS = value
			case "swap":
				stats.MemorySwap = value
			}
		}
	}

	// CPU usage from cpuacct
	cpuPath := filepath.Join(m.Root, "cpuacct", m.Path)
	if data, err := os.ReadFile(filepath.Join(cpuPath, "cpuacct.usage")); err == nil {
		stats.CPUUsageTotal, _ = strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	}

	// PIDs
	pidsPath := filepath.Join(m.Root, "pids", m.Path)
	if data, err := os.ReadFile(filepath.Join(pidsPath, "pids.current")); err == nil {
		stats.PidsCurrent, _ = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	}
	if data, err := os.ReadFile(filepath.Join(pidsPath, "pids.max")); err == nil {
		text := strings.TrimSpace(string(data))
		if text != "max" {
			stats.PidsLimit, _ = strconv.ParseInt(text, 10, 64)
		}
	}
}

func (m *Manager) getStatsV2(stats *Stats) {
	cgroupPath := filepath.Join(m.Root, m.Path)

	// memory.current
	if data, err := os.ReadFile(filepath.Join(cgroupPath, "memory.current")); err == nil {
		stats.MemoryUsage, _ = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	}

	// memory.max
	if data, err := os.ReadFile(filepath.Join(cgroupPath, "memory.max")); err == nil {
		text := strings.TrimSpace(string(data))
		if text != "max" {
			stats.MemoryLimit, _ = strconv.ParseInt(text, 10, 64)
		}
	}

	// memory.stat
	if data, err := os.ReadFile(filepath.Join(cgroupPath, "memory.stat")); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) != 2 {
				continue
			}
			value, _ := strconv.ParseInt(fields[1], 10, 64)
			switch fields[0] {
			case "file":
				stats.MemoryCache = value
			case "anon":
				stats.MemoryRSS = value
			case "swap":
				stats.MemorySwap = value
			}
		}
	}

	// cpu.stat
	if data, err := os.ReadFile(filepath.Join(cgroupPath, "cpu.stat")); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) != 2 {
				continue
			}
			value, _ := strconv.ParseUint(fields[1], 10, 64)
			switch fields[0] {
			case "usage_usec":
				stats.CPUUsageTotal = value * 1000 // Convert to nanoseconds
			case "user_usec":
				stats.CPUUsageUser = value * 1000
			case "system_usec":
				stats.CPUUsageSystem = value * 1000
			}
		}
	}

	// pids.current / pids.max
	if data, err := os.ReadFile(filepath.Join(cgroupPath, "pids.current")); err == nil {
		stats.PidsCurrent, _ = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	}
	if data, err := os.ReadFile(filepath.Join(cgroupPath, "pids.max")); err == nil {
		text := strings.TrimSpace(string(data))
		if text != "max" {
			stats.PidsLimit, _ = strconv.ParseInt(text, 10, 64)
		}
	}
}

// Destroy removes the cgroup
func (m *Manager) Destroy() error {
	switch m.Version {
	case V1:
		return m.destroyV1()
	case V2:
		return m.destroyV2()
	}
	return nil
}

func (m *Manager) destroyV1() error {
	controllers := []string{"cpu", "cpuacct", "memory", "pids", "blkio"}

	for _, controller := range controllers {
		path := filepath.Join(m.Root, controller, m.Path)
		os.RemoveAll(path) // Ignore errors
	}

	// Also try to remove parent "minicontainer" dir if empty
	for _, controller := range controllers {
		parent := filepath.Join(m.Root, controller, "minicontainer")
		os.Remove(parent) // Will fail if not empty
	}

	return nil
}

func (m *Manager) destroyV2() error {
	path := filepath.Join(m.Root, m.Path)
	if err := os.RemoveAll(path); err != nil {
		return fmt.Errorf("failed to remove cgroup: %w", err)
	}

	// Try to remove parent
	parent := filepath.Join(m.Root, "minicontainer")
	os.Remove(parent)

	return nil
}

// writeFile writes a string to a file
func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0644)
}

// DocumentCgroups provides educational documentation
func DocumentCgroups() string {
	return `
LINUX CGROUPS - Resource Limiting for Containers

┌────────────────────────────────────────────────────────────────────┐
│                        CGROUP HIERARCHY                            │
│                                                                    │
│  /sys/fs/cgroup/                         (cgroup v2 root)          │
│  ├── cgroup.controllers                  (available controllers)   │
│  ├── cgroup.procs                        (PIDs in this cgroup)     │
│  │                                                                 │
│  └── minicontainer/                      (our container group)     │
│      ├── container-abc123/               (specific container)      │
│      │   ├── cgroup.procs               (container processes)      │
│      │   ├── memory.max                 (memory hard limit)        │
│      │   ├── memory.current             (current usage)            │
│      │   ├── cpu.max                    (CPU quota)                │
│      │   └── pids.max                   (process limit)            │
│      │                                                             │
│      └── container-def456/               (another container)       │
│          └── ...                                                   │
└────────────────────────────────────────────────────────────────────┘

MEMORY LIMITS:

  Container tries to allocate 2GB but limit is 1GB:

  ┌──────────────────────────────────────────┐
  │ Container Memory                         │
  │                                          │
  │ [████████████████████] 1GB limit         │
  │                      ↑                   │
  │              OOM Killer triggers         │
  │              or allocation fails         │
  └──────────────────────────────────────────┘

  memory.max = 1073741824  (1GB in bytes)
  memory.high = 800000000  (throttle before hitting max)

CPU LIMITS:

  cpu.max = "50000 100000"
  
  ┌──────────────────────────────────────────┐
  │ 100ms period                             │
  │                                          │
  │ [██████████..........] 50ms quota        │
  │ Can use     Must wait                    │
  │ 50% of a    for next                     │
  │ CPU         period                       │
  └──────────────────────────────────────────┘

  For 2 CPUs worth: cpu.max = "200000 100000"

PIDS LIMIT (Fork Bomb Protection):

  pids.max = 100
  
  Process 1 forks → Process 2 forks → ... → Process 100
  
  Process 100 tries to fork → EAGAIN (resource unavailable)
  
  This prevents:
  :(){ :|:& };:  (classic fork bomb)

CGROUP v1 vs v2:

  v1 (Legacy):
  /sys/fs/cgroup/
  ├── memory/container/memory.limit_in_bytes
  ├── cpu/container/cpu.cfs_quota_us
  └── pids/container/pids.max
  
  Multiple hierarchies, harder to manage
  
  v2 (Unified):
  /sys/fs/cgroup/
  └── container/
      ├── memory.max
      ├── cpu.max
      └── pids.max
  
  Single hierarchy, cleaner interface

SECURITY NOTES:

1. Cgroups limit resources, not capabilities
   - A container can still try dangerous syscalls
   - Use namespaces + seccomp for isolation

2. Some limits are "soft":
   - Kernel memory can exceed limits temporarily
   - OOM killer may kill other processes first

3. cgroup escape is a real concern:
   - CVE-2022-0492: cgroup escape via release_agent
   - Always use in combination with namespaces
`
}
