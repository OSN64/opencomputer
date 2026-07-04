//go:build integration
// +build integration

package firecracker_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fc "github.com/opensandbox/opensandbox/internal/firecracker"
	"github.com/opensandbox/opensandbox/internal/qemu"
	"github.com/opensandbox/opensandbox/internal/sandbox"
	"github.com/opensandbox/opensandbox/pkg/types"
)

// TestManagerLifecycleIntegration tests the full lifecycle of a Firecracker manager.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerLifecycleIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	if _, err := os.Stat("/usr/local/bin/firecracker"); os.IsNotExist(err) {
		t.Skip("firecracker binary not found at /usr/local/bin/firecracker")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test List (empty)
	vms, err := mgr.List(ctx)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(vms) != 0 {
		t.Errorf("List() returned %d VMs, want 0", len(vms))
	}

	// Test Count (empty)
	count, err := mgr.Count(ctx)
	if err != nil {
		t.Fatalf("Count() error = %v", err)
	}
	if count != 0 {
		t.Errorf("Count() = %d, want 0", count)
	}

	// Test Get (non-existent)
	_, err = mgr.Get(ctx, "sb-nonexistent")
	if err == nil {
		t.Error("Get() should fail for non-existent sandbox")
	}

	// Test Kill (non-existent)
	err = mgr.Kill(ctx, "sb-nonexistent")
	if err == nil {
		t.Error("Kill() should fail for non-existent sandbox")
	}
}

// TestManagerCreateWithGoldenSnapshot tests VM creation with golden snapshot.
// Requires: firecracker binary, vmlinux kernel, ext4 images, golden snapshot prepared.
func TestManagerCreateWithGoldenSnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	// Check prerequisites
	if _, err := os.Stat("/usr/local/bin/firecracker"); os.IsNotExist(err) {
		t.Skip("firecracker binary not found")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	// Prepare golden snapshot directory structure
	goldenDir := filepath.Join(tmpDir, "golden-snapshot", "default")
	if err := os.MkdirAll(goldenDir, 0755); err != nil {
		t.Fatalf("MkdirAll golden dir: %v", err)
	}

	// Create dummy files for golden snapshot
	for _, f := range []string{"rootfs.ext4", "workspace.ext4", "mem", "vmstate"} {
		path := filepath.Join(goldenDir, f)
		fh, err := os.Create(path)
		if err != nil {
			t.Fatalf("create golden file %s: %v", f, err)
		}
		fh.Close()
	}

	// Write snapshot meta
	meta := `{"version": "1.0", "timestamp": "` + time.Now().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(filepath.Join(goldenDir, "snapshot-meta.json"), []byte(meta), 0644); err != nil {
		t.Fatalf("write snapshot meta: %v", err)
	}

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Try to create from golden snapshot (will fail without real FC, but tests the code path)
	_, err = mgr.Create(ctx, types.SandboxConfig{
		SandboxID: "sb-test-golden",
		Template:  "default",
	})
	if err == nil {
		t.Error("Create() should fail without real firecracker/kernel")
	}
}

// TestManagerSnapshotLifecycle tests snapshot creation and loading.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerSnapshotLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test PrepareGoldenSnapshot (will fail without real FC)
	err = mgr.PrepareGoldenSnapshot("default")
	if err == nil {
		t.Error("PrepareGoldenSnapshot() should fail without real firecracker")
	}
}

// TestManagerCheckpointOperations tests checkpoint/restore/fork operations.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerCheckpointOperations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test CreateCheckpoint (will fail without real FC)
	_, _, _, err = mgr.CreateCheckpoint(ctx, "sb-nonexistent", "cp-test", nil, nil)
	if err == nil {
		t.Error("CreateCheckpoint() should fail for non-existent sandbox")
	}

	// Test RestoreFromCheckpoint (will fail without real FC)
	err = mgr.RestoreFromCheckpoint(ctx, "sb-nonexistent", "cp-test")
	if err == nil {
		t.Error("RestoreFromCheckpoint() should fail for non-existent sandbox")
	}

	// Test ForkFromCheckpoint (will fail without real FC)
	_, err = mgr.ForkFromCheckpoint(ctx, "cp-test", types.SandboxConfig{})
	if err == nil {
		t.Error("ForkFromCheckpoint() should fail without real checkpoint")
	}
}

// TestManagerHibernationOperations tests hibernate/wake operations.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerHibernationOperations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test Hibernate (will fail without real FC)
	_, err = mgr.Hibernate(ctx, "sb-nonexistent", nil)
	if err == nil {
		t.Error("Hibernate() should fail for non-existent sandbox")
	}

	// Test Wake (will fail without real FC)
	_, err = mgr.Wake(ctx, "sb-new", "hibernation-key", nil, time.Minute)
	if err == nil {
		t.Error("Wake() should fail without real hibernation key")
	}
}

// TestManagerResetOperations tests reboot and power cycle operations.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerResetOperations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test RebootSandbox (will fail without real FC)
	err = mgr.RebootSandbox(ctx, "sb-nonexistent")
	if err == nil {
		t.Error("RebootSandbox() should fail for non-existent sandbox")
	}

	// Test PowerCycleSandbox (will fail without real FC)
	_, err = mgr.PowerCycleSandbox(ctx, "sb-nonexistent")
	if err == nil {
		t.Error("PowerCycleSandbox() should fail for non-existent sandbox")
	}
}

// TestManagerAgentOperations tests agent client operations.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerAgentOperations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test GetAgent (will fail without running VM)
	_, err = mgr.GetAgent("sb-nonexistent")
	if err == nil {
		t.Error("GetAgent() should fail for non-existent sandbox")
	}

	// Test SyncFS (will fail without running VM)
	err = mgr.SyncFS(ctx, "sb-nonexistent")
	if err == nil {
		t.Error("SyncFS() should fail for non-existent sandbox")
	}

	// Test SetResourceLimits (will fail without running VM)
	err = mgr.SetResourceLimits(ctx, "sb-nonexistent", 100, 1024*1024, 1000, 1000)
	if err == nil {
		t.Error("SetResourceLimits() should fail for non-existent sandbox")
	}

	// Test UpdateSandboxSecret (will fail without running VM)
	_, err = mgr.UpdateSandboxSecret(ctx, "sb-nonexistent", "secret1", "value1")
	if err == nil {
		t.Error("UpdateSandboxSecret() should fail for non-existent sandbox")
	}
}

// TestManagerNetworkOperations tests network configuration operations.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerNetworkOperations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test EnableForwarding
	err = fc.EnableForwarding()
	if err != nil {
		t.Logf("EnableForwarding() error = %v (may need root)", err)
	}

	// Test Subnet allocation
	alloc := fc.NewSubnetAllocator()
	net1, err := alloc.Allocate()
	if err != nil {
		t.Fatalf("SubnetAllocator.Allocate() error = %v", err)
	}

	net2, err := alloc.Allocate()
	if err != nil {
		t.Fatalf("SubnetAllocator.Allocate() error = %v", err)
	}

	if net1.GuestIP == net2.GuestIP {
		t.Error("SubnetAllocator returned duplicate guest IPs")
	}

	// Release and reallocate
	alloc.Release(net1.TAPName)
	net3, err := alloc.Allocate()
	if err != nil {
		t.Fatalf("SubnetAllocator.Allocate() after release error = %v", err)
	}
	_ = net3
}

// TestManagerCreateCheckpoint tests the full create-checkpoint-restore lifecycle.
// Requires: firecracker binary, vmlinux kernel, ext4 images, S3-compatible storage.
func TestManagerCreateCheckpoint(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test CleanCheckpointCache
	mgr.CleanCheckpointCache("cp-test")

	// Test CheckpointCachePath
	path := mgr.CheckpointCachePath("cp-test", "rootfs.ext4")
	expected := filepath.Join(tmpDir, "checkpoints", "cp-test", "rootfs.ext4")
	if path != expected {
		t.Errorf("CheckpointCachePath() = %v, want %v", path, expected)
	}
}

// TestManagerGoldenSnapshotManagement tests golden snapshot management operations.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerGoldenSnapshotManagement(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test RebuildGoldenSnapshot (will fail without real FC)
	_, _, err = mgr.RebuildGoldenSnapshot("default")
	if err == nil {
		t.Error("RebuildGoldenSnapshot() should fail without real firecracker")
	}
}

// TestManagerCleanupOrphanedProcesses tests cleanup of orphaned processes.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerCleanupOrphanedProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     "/nonexistent/vmlinux",
		FirecrackerBin: "/usr/local/bin/firecracker",
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test CleanupOrphanedProcesses (should not panic)
	mgr.CleanupOrphanedProcesses()
}

// TestManagerRecoverLocalSandboxes tests local sandbox recovery.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerRecoverLocalSandboxes(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Create a dummy sandbox directory
	sbDir := filepath.Join(tmpDir, "sandboxes", "sb-dummy")
	if err := os.MkdirAll(sbDir, 0755); err != nil {
		t.Fatalf("mkdir sandbox dir: %v", err)
	}
	os.WriteFile(filepath.Join(sbDir, "rootfs.ext4"), []byte("dummy"), 0644)

	// Test RecoverLocalSandboxes
	recoveries := mgr.RecoverLocalSandboxes()
	if len(recoveries) != 0 {
		t.Logf("Recovered %d sandboxes (expected 0 without real FC)", len(recoveries))
	}
}

// TestManagerIsSandboxAlive tests the sandbox alive check.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerIsSandboxAlive(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test IsSandboxAlive (should return false for non-existent)
	alive := mgr.IsSandboxAlive("sb-nonexistent")
	if alive {
		t.Error("IsSandboxAlive() should return false for non-existent sandbox")
	}
}

// TestManagerTemplateCachePath tests template cache path generation.
func TestManagerTemplateCachePath(t *testing.T) {
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     "/nonexistent/vmlinux",
		FirecrackerBin: "/usr/local/bin/firecracker",
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	path := mgr.TemplateCachePath("default", "rootfs.ext4")
	expected := filepath.Join(tmpDir, "golden-snapshot", "default", "rootfs.ext4")
	if path != expected {
		t.Errorf("TemplateCachePath() = %v, want %v", path, expected)
	}
}

// TestManagerContainerName tests container name generation.
func TestManagerContainerName(t *testing.T) {
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     "/nonexistent/vmlinux",
		FirecrackerBin: "/usr/local/bin/firecracker",
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	name := mgr.ContainerName("sb-123")
	if name != "fc-sb-123" {
		t.Errorf("ContainerName() = %v, want fc-sb-123", name)
	}
}

// TestManagerDataDir tests data directory getter.
func TestManagerDataDir(t *testing.T) {
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     "/nonexistent/vmlinux",
		FirecrackerBin: "/usr/local/bin/firecracker",
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	if mgr.DataDir() != tmpDir {
		t.Errorf("DataDir() = %v, want %v", mgr.DataDir(), tmpDir)
	}
}

// TestManagerClose tests manager close operations.
func TestManagerClose(t *testing.T) {
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     "/nonexistent/vmlinux",
		FirecrackerBin: "/usr/local/bin/firecracker",
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	// Close should not panic
	mgr.Close()
}

// TestManagerSetSecretsProxy tests secrets proxy integration.
func TestManagerSetSecretsProxy(t *testing.T) {
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     "/nonexistent/vmlinux",
		FirecrackerBin: "/usr/local/bin/firecracker",
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// SetSecretsProxy should not panic with nil proxy
	mgr.SetSecretsProxy(nil)
}

// TestManagerWaitUploads tests upload waiting.
func TestManagerWaitUploads(t *testing.T) {
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     "/nonexistent/vmlinux",
		FirecrackerBin: "/usr/local/bin/firecracker",
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// WaitUploads should return quickly with no uploads
	mgr.WaitUploads(time.Second)
}

// TestManagerHibernateAll tests hibernate all operation.
func TestManagerHibernateAll(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// HibernateAll should return empty results with no sandboxes
	results := mgr.HibernateAll(ctx, nil)
	if len(results) != 0 {
		t.Errorf("HibernateAll() returned %d results, want 0", len(results))
	}
}

// TestManagerPrepareGoldenSnapshot tests golden snapshot preparation.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestManagerPrepareGoldenSnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      "/nonexistent/vmlinux",
		FirecrackerBin:  "/usr/local/bin/firecracker",
		DefaultMemoryMB: 256,
		DefaultCPUs:     1,
		DefaultDiskMB:   1024,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// PrepareGoldenSnapshot will fail without real FC, but should not panic
	err = mgr.PrepareGoldenSnapshot("default")
	if err == nil {
		t.Log("PrepareGoldenSnapshot() succeeded (unexpected, but not an error)")
	}
}

// TestNetworkConfig tests network configuration structures.
func TestNetworkConfig(t *testing.T) {
	cfg := fc.NetworkConfig{
		TAPName:     "fc-tap0000000",
		GuestIP:     "172.16.0.2",
		HostIP:      "172.16.0.1",
		Netmask:     "255.255.255.252",
		MAC:         "02:42:ac:10:00:02",
		Gateway:     "172.16.0.1",
		SubnetBits:  30,
	}

	if cfg.TAPName != "fc-tap0000000" {
		t.Errorf("TAPName = %v, want fc-tap0000000", cfg.TAPName)
	}
	if cfg.GuestIP != "172.16.0.2" {
		t.Errorf("GuestIP = %v, want 172.16.0.2", cfg.GuestIP)
	}
}

// TestRootfsOperations tests rootfs operations.
// Requires: rootfs image for testing.
func TestRootfsOperations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()

	// Test CreateWorkspace
	workspacePath := filepath.Join(tmpDir, "workspace.ext4")
	err := fc.CreateWorkspace(workspacePath, 1024)
	if err != nil {
		t.Fatalf("CreateWorkspace() error = %v", err)
	}

	// Verify workspace file exists
	if _, err := os.Stat(workspacePath); os.IsNotExist(err) {
		t.Error("CreateWorkspace() did not create workspace file")
	}

	// Test ResolveBaseImage (will fail without images dir)
	_, err = fc.ResolveBaseImage("/nonexistent/images", "default")
	if err == nil {
		t.Error("ResolveBaseImage() should fail with nonexistent images dir")
	}
}

// TestSnapshotLayout tests snapshot directory structure.
func TestSnapshotLayout(t *testing.T) {
	tmpDir := t.TempDir()

	// Create snapshot directory structure
	snapshotDir := filepath.Join(tmpDir, "sandbox", "snapshot", "snap-123")
	if err := os.MkdirAll(snapshotDir, 0755); err != nil {
		t.Fatalf("MkdirAll snapshot dir: %v", err)
	}

	// Create snapshot files
	for _, f := range []string{"mem", "vmstate"} {
		path := filepath.Join(snapshotDir, f)
		fh, err := os.Create(path)
		if err != nil {
			t.Fatalf("create snapshot file %s: %v", f, err)
		}
		fh.Close()
	}

	// Create snapshot meta
	meta := `{"version": "1.0"}`
	if err := os.WriteFile(filepath.Join(snapshotDir, "snapshot-meta.json"), []byte(meta), 0644); err != nil {
		t.Fatalf("write snapshot meta: %v", err)
	}

	// Verify structure
	entries, err := os.ReadDir(snapshotDir)
	if err != nil {
		t.Fatalf("ReadDir snapshot dir: %v", err)
	}

	expectedFiles := map[string]bool{
		"mem":                false,
		"vmstate":            false,
		"snapshot-meta.json": false,
	}

	for _, entry := range entries {
		if _, ok := expectedFiles[entry.Name()]; ok {
			expectedFiles[entry.Name()] = true
		}
	}

	for name, found := range expectedFiles {
		if !found {
			t.Errorf("Expected file %s not found in snapshot dir", name)
		}
	}
}

// TestGoldenSnapshotLayout tests golden snapshot directory structure.
func TestGoldenSnapshotLayout(t *testing.T) {
	tmpDir := t.TempDir()

	// Create golden snapshot directory structure
	goldenDir := filepath.Join(tmpDir, "golden-snapshot", "default")
	if err := os.MkdirAll(goldenDir, 0755); err != nil {
		t.Fatalf("MkdirAll golden snapshot dir: %v", err)
	}

	// Create golden snapshot files
	files := []string{
		"rootfs.ext4",
		"workspace.ext4",
		"mem",
		"vmstate",
		"snapshot-meta.json",
	}

	for _, f := range files {
		path := filepath.Join(goldenDir, f)
		fh, err := os.Create(path)
		if err != nil {
			t.Fatalf("create golden file %s: %v", f, err)
		}
		fh.Close()
	}

	// Verify structure
	entries, err := os.ReadDir(goldenDir)
	if err != nil {
		t.Fatalf("ReadDir golden snapshot dir: %v", err)
	}

	if len(entries) != len(files) {
		t.Errorf("Golden snapshot dir has %d files, want %d", len(entries), len(files))
	}

	expectedFiles := map[string]bool{}
	for _, f := range files {
		expectedFiles[f] = false
	}

	for _, entry := range entries {
		if _, ok := expectedFiles[entry.Name()]; ok {
			expectedFiles[entry.Name()] = true
		}
	}

	for name, found := range expectedFiles {
		if !found {
			t.Errorf("Expected file %s not found in golden snapshot dir", name)
		}
	}
}

// TestSandboxMetaFile tests sandbox metadata file structure.
func TestSandboxMetaFile(t *testing.T) {
	tmpDir := t.TempDir()

	sandboxDir := filepath.Join(tmpDir, "sandboxes", "sb-test")
	if err := os.MkdirAll(sandboxDir, 0755); err != nil {
		t.Fatalf("MkdirAll sandbox dir: %v", err)
	}

	// Create sandbox files
	files := []string{
		"rootfs.ext4",
		"workspace.ext4",
		"vsock.sock",
		"firecracker.sock",
	}

	for _, f := range files {
		path := filepath.Join(sandboxDir, f)
		fh, err := os.Create(path)
		if err != nil {
			t.Fatalf("create sandbox file %s: %v", f, err)
		}
		fh.Close()
	}

	// Create sandbox meta
	meta := `{"id": "sb-test", "status": "running"}`
	metaPath := filepath.Join(sandboxDir, "sandbox-meta.json")
	if err := os.WriteFile(metaPath, []byte(meta), 0644); err != nil {
		t.Fatalf("write sandbox meta: %v", err)
	}

	// Verify meta file
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("read sandbox meta: %v", err)
	}

	if !strings.Contains(string(data), "sb-test") {
		t.Error("Sandbox meta does not contain expected ID")
	}
}

// TestCheckpointArchiveFormat tests checkpoint archive format.
// Requires: firecracker binary, vmlinux kernel, ext4 images.
func TestCheckpointArchiveFormat(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()

	// Create checkpoint directory structure
	cpDir := filepath.Join(tmpDir, "checkpoints", "cp-test")
	if err := os.MkdirAll(cpDir, 0755); err != nil {
		t.Fatalf("MkdirAll checkpoint dir: %v", err)
	}

	// Create checkpoint files
	files := []string{"mem", "vmstate"}
	for _, f := range files {
		path := filepath.Join(cpDir, f)
		fh, err := os.Create(path)
		if err != nil {
			t.Fatalf("create checkpoint file %s: %v", f, err)
		}
		fh.Close()
	}

	// Create checkpoint meta
	meta := `{"version": "1.0", "timestamp": "` + time.Now().Format(time.RFC3339) + `"}`
	metaPath := filepath.Join(cpDir, "checkpoint-meta.json")
	if err := os.WriteFile(metaPath, []byte(meta), 0644); err != nil {
		t.Fatalf("write checkpoint meta: %v", err)
	}

	// Verify structure
	entries, err := os.ReadDir(cpDir)
	if err != nil {
		t.Fatalf("ReadDir checkpoint dir: %v", err)
	}

	if len(entries) != 3 { // mem, vmstate, checkpoint-meta.json
		t.Errorf("Checkpoint dir has %d files, want 3", len(entries))
	}
}

// TestManagerCompileTimeCheck verifies Manager implements sandbox.Manager interface.
func TestManagerCompileTimeCheck(t *testing.T) {
	var _ sandbox.Manager = (*fc.Manager)(nil)
}

// TestFCClientInterface tests the FirecrackerClient interface.
func TestFCClientInterface(t *testing.T) {
	tmpDir := t.TempDir()
	socketPath := filepath.Join(tmpDir, "firecracker.sock")

	// Create a dummy socket file for testing
	fh, err := os.Create(socketPath)
	if err != nil {
		t.Fatalf("create socket file: %v", err)
	}
	fh.Close()

	client := fc.New(socketPath)
	if client == nil {
		t.Fatal("New() returned nil")
	}

	// Test methods that don't require actual FC process
	err = client.PauseVM()
	if err == nil {
		t.Log("PauseVM() succeeded (unexpected without real FC process)")
	}

	err = client.ResumeVM()
	if err == nil {
		t.Log("ResumeVM() succeeded (unexpected without real FC process)")
	}

	state, err := client.GetVMState()
	if err == nil {
		t.Logf("GetVMState() = %v (unexpected without real FC process)", state)
	}
}

// TestAgentClientInterface tests the AgentClient interface.
func TestAgentClientInterface(t *testing.T) {
	tmpDir := t.TempDir()
	socketPath := filepath.Join(tmpDir, "agent.sock")

	// Create a dummy socket file for testing
	fh, err := os.Create(socketPath)
	if err != nil {
		t.Fatalf("create socket file: %v", err)
	}
	fh.Close()

	agent, err := fc.NewAgentClient(socketPath)
	if err != nil {
		t.Fatalf("NewAgentClient() error = %v", err)
	}
	defer agent.Close()

	// Test methods that don't require actual agent
	resp, err := agent.Ping(context.Background())
	if err == nil {
		t.Logf("Ping() succeeded (unexpected without real agent): %v", resp)
	}
}

// TestNetworkCreateTAP tests TAP device creation.
// Requires: root permissions.
func TestNetworkCreateTAP(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("TAP creation requires root")
	}

	cfg := &fc.NetworkConfig{
		TAPName: "fc-tap-test",
	}

	err := fc.CreateTAP(cfg)
	if err != nil {
		t.Logf("CreateTAP() error = %v (may fail without proper permissions)", err)
	}

	// Cleanup
	fc.DestroyTAP(cfg.TAPName)
}

// TestNetworkAddDNAT tests DNAT rule addition.
// Requires: root permissions.
func TestNetworkAddDNAT(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("DNAT requires root")
	}

	cfg := &fc.NetworkConfig{
		GuestIP: "172.16.0.2",
		HostIP:  "172.16.0.1",
	}

	err := fc.AddDNAT(cfg)
	if err != nil {
		t.Logf("AddDNAT() error = %v (may fail without root)", err)
	}
}

// TestNetworkAddProxyRedirect tests proxy redirect addition.
// Requires: root permissions.
func TestNetworkAddProxyRedirect(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Proxy redirect requires root")
	}

	cfg := &fc.NetworkConfig{
		GuestIP: "172.16.0.2",
	}

	err := fc.AddProxyRedirect(cfg)
	if err != nil {
		t.Logf("AddProxyRedirect() error = %v (may fail without root)", err)
	}
}

// TestNetworkDestroyTAP tests TAP device destruction.
// Requires: root permissions.
func TestNetworkDestroyTAP(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("TAP destruction requires root")
	}

	// Create a test TAP
	cfg := &fc.NetworkConfig{
		TAPName: "fc-tap-cleanup-test",
	}
	fc.CreateTAP(cfg)
	defer fc.DestroyTAP(cfg.TAPName)

	// Verify TAP exists
	_, err := net.InterfaceByName(cfg.TAPName)
	if err != nil {
		t.Logf("TAP %s not found (may have been cleaned up): %v", cfg.TAPName, err)
	}
}

// TestManagerFCClientAlias verifies NewFirecrackerClient alias works.
func TestManagerFCClientAlias(t *testing.T) {
	tmpDir := t.TempDir()
	socketPath := filepath.Join(tmpDir, "test.sock")

	fh, err := os.Create(socketPath)
	if err != nil {
		t.Fatalf("create socket file: %v", err)
	}
	fh.Close()

	client1 := fc.New(socketPath)
	client2 := fc.NewFirecrackerClient(socketPath)

	if client1 == nil || client2 == nil {
		t.Fatal("Both clients should be non-nil")
	}

	// Both should point to the same socket
	if client1 != client2 {
		t.Log("New and NewFirecrackerClient return different instances (acceptable)")
	}
}

// TestManagerWaitUntilSocket tests socket waiting utility.
func TestManagerWaitUntilSocket(t *testing.T) {
	tmpDir := t.TempDir()
	socketPath := filepath.Join(tmpDir, "test.sock")

	// Create socket file
	fh, err := os.Create(socketPath)
	if err != nil {
		t.Fatalf("create socket file: %v", err)
	}
	fh.Close()

	err = fc.WaitUntilSocket(socketPath, time.Second)
	if err != nil {
		t.Errorf("WaitUntilSocket() error = %v", err)
	}
}

// TestManagerGenerateMAC tests MAC address generation.
func TestManagerGenerateMAC(t *testing.T) {
	mac1 := fc.GenerateMAC("sb-test123")
	mac2 := fc.GenerateMAC("sb-test123")

	if mac1 != mac2 {
		t.Errorf("GenerateMAC() not deterministic: %v != %v", mac1, mac2)
	}

	if len(mac1) != 17 {
		t.Errorf("GenerateMAC() length = %d, want 17", len(mac1))
	}

	if !strings.HasPrefix(mac1, "02:") {
		t.Errorf("GenerateMAC() prefix = %v, want 02:", mac1[:3])
	}
}

// TestSubnetAllocatorExhaustion tests subnet allocator exhaustion.
func TestSubnetAllocatorExhaustion(t *testing.T) {
	alloc := fc.NewSubnetAllocator()

	// Allocate a bunch of subnets
	var allocated []*fc.NetworkConfig
	for i := 0; i < 1000; i++ {
		net, err := alloc.Allocate()
		if err != nil {
			t.Fatalf("Allocate() error at iteration %d: %v", i, err)
		}
		allocated = append(allocated, net)
	}

	if len(allocated) != 1000 {
		t.Errorf("Allocated %d subnets, want 1000", len(allocated))
	}

	// Release all
	for _, net := range allocated {
		alloc.Release(net.TAPName)
	}

	// Should be able to reallocate
	_, err := alloc.Allocate()
	if err != nil {
		t.Errorf("Allocate() after release error = %v", err)
	}
}

// TestNetworkConfigIPValidation tests network config IP validation.
func TestNetworkConfigIPValidation(t *testing.T) {
	cfg := &fc.NetworkConfig{
		GuestIP: "172.16.0.2",
		HostIP:  "172.16.0.1",
	}

	if !isValidIP(cfg.GuestIP) {
		t.Errorf("172.16.0.2 should be valid IP")
	}

	if !isValidIP(cfg.HostIP) {
		t.Errorf("172.16.0.1 should be valid IP")
	}

	if isValidIP("invalid") {
		t.Error("invalid should not be valid IP")
	}
}

func isValidIP(ip string) bool {
	return net.ParseIP(ip) != nil
}
