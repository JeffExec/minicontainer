// Package filesystem provides container filesystem setup including overlay and pivot_root.
//
// CONTAINER FILESYSTEM CONCEPTS:
//
// 1. OVERLAY FILESYSTEM:
//    Overlay (formerly AUFS) is a union filesystem that combines multiple layers:
//
//    ┌─────────────────────────────────────────┐
//    │  Container View (merged)                │
//    │  /bin, /etc, /var, /app                 │
//    ├─────────────────────────────────────────┤
//    │  Upper Layer (read-write)               │
//    │  Container's changes go here            │
//    │  New files, modifications, deletions    │
//    ├─────────────────────────────────────────┤
//    │  Lower Layer(s) (read-only)             │
//    │  Base image layers                      │
//    │  Shared between containers              │
//    └─────────────────────────────────────────┘
//
//    - Copy-on-write: Files from lower layers are copied up when modified
//    - Whiteouts: Special files that "delete" files from lower layers
//    - Efficient: Multiple containers can share the same base layers
//
// 2. PIVOT_ROOT:
//    Changes the root filesystem of the calling process:
//
//    Before: Process root = /
//            Container rootfs at /var/lib/minicontainer/containers/xxx/rootfs
//
//    After:  Process root = /var/lib/minicontainer/containers/xxx/rootfs
//            Old root at /.pivot_root (then unmounted)
//
//    Unlike chroot, pivot_root:
//    - Actually changes the root mount, not just the reference
//    - Old root can be unmounted (no escape via /proc/1/root)
//    - Requires the new root to be a mount point
//
// 3. MOUNT NAMESPACE + PIVOT_ROOT:
//    Combined, these provide complete filesystem isolation:
//    - Container can't access host filesystem
//    - Host can't see container's modifications (unless bind mounted)
//    - /proc, /sys, /dev are separate instances
//
// SECURITY CONSIDERATIONS:
// - pivot_root is more secure than chroot (which can be escaped)
// - Must unmount old root to prevent access
// - /proc must be remounted (otherwise /proc/1/root escapes isolation)
// - Be careful with bind mounts from host
//
package filesystem

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// OverlayFS manages overlay filesystem for a container
type OverlayFS struct {
	// Lower layers (read-only, image layers)
	LowerDirs []string

	// Upper directory (read-write, container changes)
	UpperDir string

	// Work directory (used internally by overlay)
	WorkDir string

	// Merged directory (the unified view)
	MergedDir string
}

// NewOverlayFS creates a new overlay filesystem configuration
func NewOverlayFS(containerDir, imageDir string) *OverlayFS {
	return &OverlayFS{
		LowerDirs: []string{imageDir},
		UpperDir:  filepath.Join(containerDir, "upper"),
		WorkDir:   filepath.Join(containerDir, "work"),
		MergedDir: filepath.Join(containerDir, "merged"),
	}
}

// Setup creates and mounts the overlay filesystem
//
// Syscall: mount(2) with type "overlay"
//
// The overlay mount takes options:
// - lowerdir: Colon-separated list of lower (read-only) directories
// - upperdir: The writable layer
// - workdir: Scratch space for atomic operations (must be on same filesystem as upper)
//
// Example:
//   mount -t overlay overlay -o lowerdir=/lower,upperdir=/upper,workdir=/work /merged
//
func (o *OverlayFS) Setup() error {
	// Create directories
	for _, dir := range []string{o.UpperDir, o.WorkDir, o.MergedDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create %s: %w", dir, err)
		}
	}

	// Build mount options
	// lowerdir can have multiple directories separated by colons
	// They're stacked with the first one on top
	lowerOpt := ""
	for i, dir := range o.LowerDirs {
		if i > 0 {
			lowerOpt += ":"
		}
		lowerOpt += dir
	}

	// Mount options for overlay
	// Format: lowerdir=X,upperdir=Y,workdir=Z
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s",
		lowerOpt, o.UpperDir, o.WorkDir)

	// mount(source, target, fstype, flags, data)
	// - source: "overlay" (doesn't matter for overlay)
	// - target: Where to mount the unified view
	// - fstype: "overlay"
	// - flags: 0 (could add MS_NOATIME for performance)
	// - data: Mount options string
	if err := syscall.Mount("overlay", o.MergedDir, "overlay", 0, opts); err != nil {
		return fmt.Errorf("failed to mount overlay: %w", err)
	}

	return nil
}

// Cleanup unmounts and removes the overlay filesystem
func (o *OverlayFS) Cleanup() error {
	// Unmount the overlay
	if err := syscall.Unmount(o.MergedDir, syscall.MNT_DETACH); err != nil {
		// Try force unmount
		syscall.Unmount(o.MergedDir, syscall.MNT_FORCE)
	}

	// Remove directories
	os.RemoveAll(o.WorkDir)
	os.RemoveAll(o.UpperDir)
	os.RemoveAll(o.MergedDir)

	return nil
}

// SetupContainerFS sets up the complete container filesystem
// This should be called from within the container's mount namespace
func SetupContainerFS(rootfs string) error {
	// Step 1: Make everything in new mount namespace private
	// This prevents mount propagation to/from parent namespace
	//
	// MS_REC: Recursive (apply to all submounts)
	// MS_PRIVATE: Make mount private (no propagation)
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("failed to make root private: %w", err)
	}

	// Step 2: Bind mount the rootfs to itself
	// pivot_root requires the new root to be a mount point
	// Bind mounting makes it a mount point
	//
	// MS_BIND: Create a bind mount (same content visible at both locations)
	// MS_REC: Include submounts
	if err := syscall.Mount(rootfs, rootfs, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("failed to bind mount rootfs: %w", err)
	}

	// Step 3: Create mount points inside the container rootfs
	// These will be mounted fresh for the container
	specialMounts := []string{
		filepath.Join(rootfs, "proc"),
		filepath.Join(rootfs, "sys"),
		filepath.Join(rootfs, "dev"),
		filepath.Join(rootfs, "dev/pts"),
		filepath.Join(rootfs, "dev/shm"),
	}

	for _, mount := range specialMounts {
		if err := os.MkdirAll(mount, 0755); err != nil {
			return fmt.Errorf("failed to create %s: %w", mount, err)
		}
	}

	// Step 4: Mount special filesystems
	// These provide the kernel interfaces containers need

	// /proc: Process information pseudo-filesystem
	// MS_NOSUID: Ignore set-user-ID bits
	// MS_NOEXEC: Disallow program execution
	// MS_NODEV: Disallow device special files
	if err := syscall.Mount("proc", filepath.Join(rootfs, "proc"), "proc",
		syscall.MS_NOSUID|syscall.MS_NOEXEC|syscall.MS_NODEV, ""); err != nil {
		return fmt.Errorf("failed to mount proc: %w", err)
	}

	// /sys: Kernel/device information (read-only is safer)
	// MS_RDONLY: Read-only mount
	if err := syscall.Mount("sysfs", filepath.Join(rootfs, "sys"), "sysfs",
		syscall.MS_NOSUID|syscall.MS_NOEXEC|syscall.MS_NODEV|syscall.MS_RDONLY, ""); err != nil {
		// Non-fatal: some containers can work without /sys
		fmt.Printf("Warning: failed to mount sysfs: %v\n", err)
	}

	// /dev: Device files
	// tmpfs is used so container can't see host devices
	if err := syscall.Mount("tmpfs", filepath.Join(rootfs, "dev"), "tmpfs",
		syscall.MS_NOSUID|syscall.MS_STRICTATIME, "mode=755,size=65536k"); err != nil {
		return fmt.Errorf("failed to mount dev: %w", err)
	}

	// Create essential device nodes
	if err := createDevices(filepath.Join(rootfs, "dev")); err != nil {
		return fmt.Errorf("failed to create devices: %w", err)
	}

	// /dev/pts: Pseudo-terminal devices
	if err := syscall.Mount("devpts", filepath.Join(rootfs, "dev/pts"), "devpts",
		syscall.MS_NOSUID|syscall.MS_NOEXEC,
		"newinstance,ptmxmode=0666,mode=0620"); err != nil {
		fmt.Printf("Warning: failed to mount devpts: %v\n", err)
	}

	// /dev/shm: Shared memory
	if err := syscall.Mount("shm", filepath.Join(rootfs, "dev/shm"), "tmpfs",
		syscall.MS_NOSUID|syscall.MS_NOEXEC|syscall.MS_NODEV,
		"mode=1777,size=65536k"); err != nil {
		fmt.Printf("Warning: failed to mount shm: %v\n", err)
	}

	// Step 5: Create resolv.conf for DNS (if not exists)
	resolvPath := filepath.Join(rootfs, "etc", "resolv.conf")
	if _, err := os.Stat(resolvPath); os.IsNotExist(err) {
		os.MkdirAll(filepath.Dir(resolvPath), 0755)
		defaultDNS := "nameserver 8.8.8.8\nnameserver 8.8.4.4\n"
		os.WriteFile(resolvPath, []byte(defaultDNS), 0644)
	}

	return nil
}

// PivotRoot performs the pivot_root syscall to change the root filesystem
//
// Syscall: pivot_root(2)
//
// pivot_root(new_root, put_old) moves the root filesystem:
// - new_root becomes the new root mount
// - The old root is moved to put_old (must be under new_root)
// - After pivot, we can unmount put_old to remove access to host filesystem
//
// Why pivot_root over chroot:
// 1. chroot only changes the root directory reference, not the mount
// 2. chroot can be escaped via file descriptors, /proc, etc.
// 3. pivot_root actually changes mounts, enabling complete isolation
//
func PivotRoot(rootfs string) error {
	// Create directory for old root
	oldRoot := filepath.Join(rootfs, ".pivot_root")
	if err := os.MkdirAll(oldRoot, 0700); err != nil {
		return fmt.Errorf("failed to create pivot dir: %w", err)
	}

	// pivot_root(new_root, put_old)
	// - Moves root mount to put_old
	// - Makes new_root the new root mount
	// - Current working directory must be under new_root
	if err := syscall.PivotRoot(rootfs, oldRoot); err != nil {
		return fmt.Errorf("pivot_root failed: %w", err)
	}

	// Change directory to new root
	// After pivot_root, we're still cd'd to old location
	if err := syscall.Chdir("/"); err != nil {
		return fmt.Errorf("chdir to / failed: %w", err)
	}

	// Unmount old root
	// MNT_DETACH: Lazy unmount - detaches immediately but waits for all references
	// This ensures the old root is inaccessible
	oldRootInNew := "/.pivot_root"
	if err := syscall.Unmount(oldRootInNew, syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("failed to unmount old root: %w", err)
	}

	// Remove the pivot directory
	os.Remove(oldRootInNew)

	return nil
}

// Device represents a device node to create
type Device struct {
	Path  string      // Path relative to /dev
	Mode  os.FileMode // File mode (including type)
	Major uint32      // Major device number
	Minor uint32      // Minor device number
}

// Essential devices for a container
var essentialDevices = []Device{
	// Null device - discards all writes, reads return EOF
	{Path: "null", Mode: syscall.S_IFCHR | 0666, Major: 1, Minor: 3},

	// Zero device - reads return zeros, writes discarded
	{Path: "zero", Mode: syscall.S_IFCHR | 0666, Major: 1, Minor: 5},

	// Full device - writes fail with ENOSPC
	{Path: "full", Mode: syscall.S_IFCHR | 0666, Major: 1, Minor: 7},

	// Random device - blocking random number generator
	{Path: "random", Mode: syscall.S_IFCHR | 0666, Major: 1, Minor: 8},

	// Urandom device - non-blocking random number generator
	{Path: "urandom", Mode: syscall.S_IFCHR | 0666, Major: 1, Minor: 9},

	// TTY device - controlling terminal
	{Path: "tty", Mode: syscall.S_IFCHR | 0666, Major: 5, Minor: 0},
}

// createDevices creates essential device nodes in /dev
//
// Device nodes are special files that provide access to device drivers.
// They're created with mknod(2) syscall:
// - mode: File type (S_IFCHR for character, S_IFBLK for block) + permissions
// - dev: Encoded major/minor number identifying the driver
//
// Major number: Identifies the driver
// Minor number: Identifies specific device handled by that driver
//
// Example: /dev/null has major=1, minor=3
//          The kernel routes operations to the "mem" driver (major 1)
//          which handles minor 3 as the null device
//
func createDevices(devPath string) error {
	for _, dev := range essentialDevices {
		path := filepath.Join(devPath, dev.Path)

		// makedev combines major and minor into the dev_t format
		// that the kernel expects
		device := makedev(dev.Major, dev.Minor)

		// mknod creates a special file (device node)
		if err := syscall.Mknod(path, uint32(dev.Mode), int(device)); err != nil {
			return fmt.Errorf("mknod %s failed: %w", path, err)
		}
	}

	// Create symlinks
	// /dev/fd -> /proc/self/fd (file descriptors)
	os.Symlink("/proc/self/fd", filepath.Join(devPath, "fd"))

	// /dev/stdin -> /proc/self/fd/0
	os.Symlink("/proc/self/fd/0", filepath.Join(devPath, "stdin"))

	// /dev/stdout -> /proc/self/fd/1
	os.Symlink("/proc/self/fd/1", filepath.Join(devPath, "stdout"))

	// /dev/stderr -> /proc/self/fd/2
	os.Symlink("/proc/self/fd/2", filepath.Join(devPath, "stderr"))

	// /dev/ptmx symlink for pseudo-terminal master
	os.Symlink("pts/ptmx", filepath.Join(devPath, "ptmx"))

	return nil
}

// makedev creates a device number from major and minor numbers
// This matches the Linux kernel's MKDEV macro
func makedev(major, minor uint32) uint64 {
	return uint64(minor&0xff) | uint64(major&0xfff)<<8 |
		uint64(minor&^uint32(0xff))<<12 | uint64(major&^uint32(0xfff))<<32
}

// MountBind creates a bind mount from src to dst
func MountBind(src, dst string) error {
	if err := os.MkdirAll(dst, 0755); err != nil {
		return fmt.Errorf("failed to create mount point: %w", err)
	}

	return syscall.Mount(src, dst, "", syscall.MS_BIND|syscall.MS_REC, "")
}

// MountReadOnly remounts a path as read-only
func MountReadOnly(path string) error {
	return syscall.Mount("", path, "",
		syscall.MS_REMOUNT|syscall.MS_BIND|syscall.MS_RDONLY, "")
}

// DocumentFilesystem provides educational documentation
func DocumentFilesystem() string {
	return `
CONTAINER FILESYSTEM - Isolation and Efficiency

┌─────────────────────────────────────────────────────────────────┐
│                    OVERLAY FILESYSTEM                           │
│                                                                 │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │                    MERGED VIEW                           │   │
│  │  /bin/sh    (from lower)                                │   │
│  │  /etc/passwd (modified in upper, overlay hides lower)   │   │
│  │  /app/data   (new in upper)                             │   │
│  │  /tmp/cache  (deleted via whiteout)                     │   │
│  └─────────────────────────────────────────────────────────┘   │
│                              ▲                                  │
│                              │ mount -t overlay                 │
│  ┌──────────────────┐  ┌─────┴────┐  ┌────────────────────┐    │
│  │ UPPER (rw)       │  │ WORK     │  │ LOWER (ro)         │    │
│  │                  │  │ (scratch)│  │                    │    │
│  │ etc/passwd       │  │          │  │ bin/sh             │    │
│  │ app/data         │  │          │  │ etc/passwd (old)   │    │
│  │ tmp/.wh.cache    │  │          │  │ tmp/cache          │    │
│  └──────────────────┘  └──────────┘  └────────────────────┘    │
│   Container changes     Internal      Image layers (shared)     │
└─────────────────────────────────────────────────────────────────┘

COPY-ON-WRITE (COW):

1. Read /bin/sh: Found in lower, read directly
2. Read /etc/passwd: Found in upper (modified), use upper version
3. Write to /etc/passwd: Already in upper, modify in place
4. Write to /bin/sh: Copy from lower to upper, then modify
5. Delete /tmp/cache: Create whiteout file in upper

┌─────────────────────────────────────────────────────────────────┐
│                     PIVOT_ROOT                                  │
│                                                                 │
│  BEFORE:                         AFTER:                         │
│                                                                 │
│     /  (host root)                  /  (container rootfs)       │
│     ├── bin                         ├── bin                     │
│     ├── etc                         ├── etc                     │
│     ├── var                         ├── proc (new mount)        │
│     │   └── lib                     ├── sys (new mount)         │
│     │       └── minicontainer       └── dev (new mount)         │
│     │           └── rootfs ←────────────                        │
│     └── proc                                                    │
│         └── 1                   Old root: UNMOUNTED             │
│             └── root ──→ ???    /proc/1/root ──→ / (container)  │
│                                                                 │
│  chroot: /proc/1/root still points to host                      │
│  pivot_root: /proc/1/root points to container (secure!)         │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘

MOUNT PROPAGATION:

  Shared:   Changes propagate both directions
  Private:  No propagation
  Slave:    Receives propagation from master only

  Containers use PRIVATE to prevent mount leaks:
  - Container mounts don't appear on host
  - Host mounts don't appear in container

DEVICE NODES:

  /dev/null   (1, 3)  - Bit bucket, discards writes
  /dev/zero   (1, 5)  - Infinite zeros for reading
  /dev/random (1, 8)  - Cryptographically secure random
  /dev/tty    (5, 0)  - Controlling terminal

  Created with mknod(path, mode | S_IFCHR, makedev(major, minor))

SECURITY:

1. pivot_root vs chroot:
   - chroot: Can escape via /proc, file descriptors, mount
   - pivot_root: Old root unmounted, no escape path

2. Remount /proc:
   - Must mount new /proc inside container
   - Otherwise /proc/1/root escapes to host

3. Read-only mounts:
   - /sys usually read-only
   - Consider / read-only with writable /tmp, /var

4. Bind mount risks:
   - Bind mounts from host can leak data
   - Use with caution
`
}
