// Package namespace provides Linux namespace management for container isolation.
//
// LINUX NAMESPACES EXPLAINED:
// Namespaces are a Linux kernel feature that isolates system resources.
// Each namespace type provides isolation for a specific resource:
//
// 1. PID Namespace (CLONE_NEWPID):
//    - Isolates process IDs
//    - Container's init process becomes PID 1
//    - Cannot see or signal processes outside the namespace
//    - Security: Prevents process enumeration and signaling attacks
//
// 2. Network Namespace (CLONE_NEWNET):
//    - Isolates network stack (interfaces, routing, firewall rules)
//    - Container gets its own loopback, can have virtual ethernet
//    - Security: Network isolation, prevents sniffing host traffic
//
// 3. Mount Namespace (CLONE_NEWNS):
//    - Isolates filesystem mount points
//    - Container has its own mount tree
//    - Combined with pivot_root for complete filesystem isolation
//    - Security: Cannot access host filesystem mounts
//
// 4. UTS Namespace (CLONE_NEWUTS):
//    - Isolates hostname and domain name
//    - Container can have its own hostname
//    - Named after "UNIX Time-sharing System" struct
//
// 5. IPC Namespace (CLONE_NEWIPC):
//    - Isolates System V IPC objects (semaphores, message queues, shared memory)
//    - Isolates POSIX message queues
//    - Security: Prevents IPC-based information leaks
//
// 6. User Namespace (CLONE_NEWUSER):
//    - Isolates user and group IDs
//    - Root inside container can map to unprivileged user outside
//    - Security: Enables rootless containers, limits privilege escalation
//
// 7. Cgroup Namespace (CLONE_NEWCGROUP) - not implemented here:
//    - Isolates cgroup root directory view
//
// SYSCALLS USED:
// - clone(2): Create new process with new namespaces
// - unshare(2): Move calling process to new namespaces
// - setns(2): Join existing namespace
// - pivot_root(2): Change root filesystem
//
package namespace

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
)

// Namespace flags for clone/unshare syscalls
const (
	// CLONE_NEWPID creates new PID namespace
	// Process becomes PID 1 in the new namespace
	// Children will have PIDs starting from 2
	CLONE_NEWPID = syscall.CLONE_NEWPID

	// CLONE_NEWNET creates new network namespace
	// Starts with only loopback interface (down by default)
	CLONE_NEWNET = syscall.CLONE_NEWNET

	// CLONE_NEWNS creates new mount namespace
	// Copy-on-write mount tree from parent
	CLONE_NEWNS = syscall.CLONE_NEWNS

	// CLONE_NEWUTS creates new UTS namespace
	// Isolates hostname and domain name
	CLONE_NEWUTS = syscall.CLONE_NEWUTS

	// CLONE_NEWIPC creates new IPC namespace
	// Isolates System V IPC and POSIX message queues
	CLONE_NEWIPC = syscall.CLONE_NEWIPC

	// CLONE_NEWUSER creates new user namespace
	// Enables UID/GID mapping (rootless containers)
	CLONE_NEWUSER = syscall.CLONE_NEWUSER
)

// Config specifies which namespaces to create
type Config struct {
	// Create new PID namespace
	PID bool

	// Create new network namespace
	Network bool

	// Create new mount namespace
	Mount bool

	// Create new UTS namespace
	UTS bool

	// Create new IPC namespace
	IPC bool

	// Create new user namespace (enables rootless)
	User bool

	// Hostname to set in UTS namespace
	Hostname string
}

// DefaultConfig returns a config with all namespaces enabled
func DefaultConfig() *Config {
	return &Config{
		PID:     true,
		Network: true,
		Mount:   true,
		UTS:     true,
		IPC:     true,
		User:    false, // User namespace requires additional setup
	}
}

// CloneFlags returns the syscall flags for the configured namespaces
func (c *Config) CloneFlags() uintptr {
	var flags uintptr

	if c.PID {
		flags |= CLONE_NEWPID
	}
	if c.Network {
		flags |= CLONE_NEWNET
	}
	if c.Mount {
		flags |= CLONE_NEWNS
	}
	if c.UTS {
		flags |= CLONE_NEWUTS
	}
	if c.IPC {
		flags |= CLONE_NEWIPC
	}
	if c.User {
		flags |= CLONE_NEWUSER
	}

	return flags
}

// SetHostname sets the hostname in the current UTS namespace
//
// Syscall: sethostname(2)
// - Changes the hostname visible to the current UTS namespace
// - Requires CAP_SYS_ADMIN in the user namespace
func SetHostname(hostname string) error {
	if hostname == "" {
		return nil
	}

	// syscall.Sethostname modifies the kernel hostname
	// This only affects the current UTS namespace
	if err := syscall.Sethostname([]byte(hostname)); err != nil {
		return fmt.Errorf("sethostname failed: %w", err)
	}

	return nil
}

// GetNamespacePath returns the path to a namespace file for a PID
// These are symlinks in /proc/<pid>/ns/
func GetNamespacePath(pid int, nsType string) string {
	return fmt.Sprintf("/proc/%d/ns/%s", pid, nsType)
}

// JoinNamespace joins an existing namespace
//
// Syscall: setns(2)
// - fd: File descriptor to namespace file (/proc/<pid>/ns/<type>)
// - nstype: Type of namespace (or 0 to infer from fd)
//
// Security: Requires CAP_SYS_ADMIN for most namespaces
// User namespaces have additional rules based on ownership
func JoinNamespace(pid int, nsType string) error {
	path := GetNamespacePath(pid, nsType)

	fd, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("failed to open namespace %s: %w", path, err)
	}
	defer fd.Close()

	// setns joins the namespace referenced by fd
	// The nstype argument specifies which type of namespace
	// Using 0 means infer from the fd
	if err := setns(int(fd.Fd()), 0); err != nil {
		return fmt.Errorf("setns failed for %s: %w", nsType, err)
	}

	return nil
}

// setns wraps the setns syscall
func setns(fd int, nstype int) error {
	_, _, errno := syscall.RawSyscall(syscall.SYS_SETNS, uintptr(fd), uintptr(nstype), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// Unshare creates new namespaces for the current process
//
// Syscall: unshare(2)
// - flags: OR'd namespace flags (CLONE_NEW*)
//
// Unlike clone(), unshare() moves the current process to new namespaces
// This is useful when you can't fork (e.g., in Go where forking is unsafe)
//
// Important: After unshare(CLONE_NEWPID), the NEXT forked child
// will be PID 1 in the new namespace, not the current process!
func Unshare(flags uintptr) error {
	// Lock OS thread because namespace operations are thread-local
	// Go's goroutine scheduler can move goroutines between threads
	runtime.LockOSThread()

	_, _, errno := syscall.RawSyscall(syscall.SYS_UNSHARE, flags, 0, 0)
	if errno != 0 {
		runtime.UnlockOSThread()
		return fmt.Errorf("unshare failed: %w", errno)
	}

	return nil
}

// ExecInNamespace prepares SysProcAttr for creating a process in new namespaces
// This is used with os/exec.Cmd to fork into new namespaces
func ExecInNamespace(config *Config) *syscall.SysProcAttr {
	attr := &syscall.SysProcAttr{
		// Cloneflags specifies which namespaces to create
		// The child process will be in the new namespaces
		Cloneflags: config.CloneFlags(),

		// Pdeathsig sends this signal to child when parent dies
		// This ensures containers don't become orphans
		Pdeathsig: syscall.SIGKILL,
	}

	// For user namespaces, we need to set up UID/GID mappings
	if config.User {
		// Map root in container to current user on host
		// This enables rootless containers
		attr.UidMappings = []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		}
		attr.GidMappings = []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		}
		// Needed for setting up gid mappings
		attr.GidMappingsEnableSetgroups = false
	}

	return attr
}

// NamespaceInfo provides information about a namespace
type NamespaceInfo struct {
	Type  string // Namespace type (pid, net, mnt, uts, ipc, user)
	Path  string // Path to namespace file
	Inode uint64 // Inode number (unique identifier)
}

// GetNamespaceInfo returns information about a process's namespaces
func GetNamespaceInfo(pid int) ([]NamespaceInfo, error) {
	nsTypes := []string{"pid", "net", "mnt", "uts", "ipc", "user"}
	var infos []NamespaceInfo

	for _, nsType := range nsTypes {
		path := GetNamespacePath(pid, nsType)
		info, err := os.Stat(path)
		if err != nil {
			continue
		}

		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}

		infos = append(infos, NamespaceInfo{
			Type:  nsType,
			Path:  path,
			Inode: stat.Ino,
		})
	}

	return infos, nil
}

// DocumentNamespaces provides educational documentation
func DocumentNamespaces() string {
	return `
LINUX NAMESPACES - Container Isolation Foundation

┌─────────────────────────────────────────────────────────────────┐
│                         HOST SYSTEM                             │
│                                                                 │
│  ┌─────────────────────────┐  ┌─────────────────────────┐      │
│  │      Container A        │  │      Container B        │      │
│  │  ┌─────────────────┐    │  │  ┌─────────────────┐    │      │
│  │  │ PID Namespace   │    │  │  │ PID Namespace   │    │      │
│  │  │ PID 1: /bin/sh  │    │  │  │ PID 1: nginx    │    │      │
│  │  │ PID 2: worker   │    │  │  │ PID 2: worker   │    │      │
│  │  └─────────────────┘    │  │  └─────────────────┘    │      │
│  │                         │  │                         │      │
│  │  ┌─────────────────┐    │  │  ┌─────────────────┐    │      │
│  │  │ NET Namespace   │    │  │  │ NET Namespace   │    │      │
│  │  │ eth0: 10.0.0.2  │    │  │  │ eth0: 10.0.0.3  │    │      │
│  │  │ lo: 127.0.0.1   │    │  │  │ lo: 127.0.0.1   │    │      │
│  │  └─────────────────┘    │  │  └─────────────────┘    │      │
│  │                         │  │                         │      │
│  │  ┌─────────────────┐    │  │  ┌─────────────────┐    │      │
│  │  │ MNT Namespace   │    │  │  │ MNT Namespace   │    │      │
│  │  │ /: overlay      │    │  │  │ /: overlay      │    │      │
│  │  │ /proc: proc     │    │  │  │ /proc: proc     │    │      │
│  │  └─────────────────┘    │  │  └─────────────────┘    │      │
│  └─────────────────────────┘  └─────────────────────────┘      │
│                                                                 │
│  Host sees: Container A as PID 1234, Container B as PID 1235   │
└─────────────────────────────────────────────────────────────────┘

SYSCALL FLOW:

1. clone() with CLONE_NEW* flags:
   - Creates child process in new namespaces
   - Child sees itself as PID 1 (CLONE_NEWPID)
   - Child has empty network stack (CLONE_NEWNET)

2. pivot_root():
   - Changes root filesystem
   - Old root becomes inaccessible
   - Combined with mount namespace for isolation

3. exec():
   - Replaces process image with container command
   - Inherits all namespace memberships

SECURITY CONSIDERATIONS:

1. PID Namespace:
   + Prevents seeing host processes
   + PID 1 has special signal handling
   - Container can still see /proc from mount if not isolated

2. Network Namespace:
   + Complete network isolation
   + Can configure firewall per container
   - Requires explicit networking setup (veth pairs)

3. Mount Namespace:
   + Filesystem isolation
   + Must remount /proc, /sys for full isolation
   - Privileged mounts still possible without user namespace

4. User Namespace:
   + Root in container != root on host
   + Enables rootless containers
   - Complex interaction with other namespaces
   - Some syscalls still restricted

5. Capabilities:
   Even with namespaces, Linux capabilities control what
   privileged operations are allowed. Containers typically
   drop dangerous capabilities like CAP_SYS_ADMIN.
`
}
