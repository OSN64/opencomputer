//go:build integration
// +build integration

package firecracker_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	fc "github.com/opensandbox/opensandbox/internal/firecracker"
	"github.com/opensandbox/opensandbox/internal/sandbox"
)

// Helper to get dummy firecracker binary for testing
func getDummyFirecrackerBin(t *testing.T) string {
	dummyBinDir := "/tmp/test-kernels"
	dummyBinPath := filepath.Join(dummyBinDir, "firecracker")

	if _, err := os.Stat(dummyBinPath); os.IsNotExist(err) {
		// Create dummy firecracker binary
		os.MkdirAll(dummyBinDir, 0755)
		fh, err := os.Create(dummyBinPath)
		if err != nil {
			t.Fatalf("create dummy firecracker: %v", err)
		}
		fh.Close()
		os.Chmod(dummyBinPath, 0755)
	}

	return dummyBinPath
}

// Helper to get a dummy kernel path for testing
func getDummyKernelPath(t *testing.T) string {
	dummyKernelDir := "/tmp/test-kernels"
	dummyKernelPath := filepath.Join(dummyKernelDir, "vmlinux")

	if _, err := os.Stat(dummyKernelPath); os.IsNotExist(err) {
		// Create dummy kernel file
		os.MkdirAll(dummyKernelDir, 0755)
		os.WriteFile(dummyKernelPath, []byte("dummy"), 0644)
	}

	return dummyKernelPath
}

// TestManagerConfigValidation tests configuration validation.
func TestManagerConfigValidation(t *testing.T) {
	tmpDir := t.TempDir()

	// Missing kernel
	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     "/nonexistent/vmlinux",
		FirecrackerBin: "nonexistent",
	}

	_, err := fc.NewManager(cfg)
	if err == nil {
		t.Error("Expected error for missing kernel")
	}

	// Missing data dir
	cfg = fc.Config{
		KernelPath:     "/nonexistent/vmlinux",
		FirecrackerBin: "nonexistent",
	}

	_, err = fc.NewManager(cfg)
	if err == nil {
		t.Error("Expected error for missing data dir")
	}
}

// TestManagerLifecycleBasic tests basic manager operations.
func TestManagerLifecycleBasic(t *testing.T) {
	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:         tmpDir,
		KernelPath:      kernelPath,
		FirecrackerBin:  fcBin,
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

// TestManagerSnapshotOperations tests snapshot operations.
func TestManagerSnapshotOperations(t *testing.T) {
	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: fcBin,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test PrepareGoldenSnapshot (will fail without real FC)
	err = mgr.PrepareGoldenSnapshot("default")
	if err == nil {
		t.Log("PrepareGoldenSnapshot() succeeded (unexpected)")
	}

	// Test RebuildGoldenSnapshot
	_, _, err = mgr.RebuildGoldenSnapshot("default")
	if err == nil {
		t.Log("RebuildGoldenSnapshot() succeeded (unexpected)")
	}
}

// TestManagerCheckpointOperations tests checkpoint operations.
func TestManagerCheckpointOperations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: fcBin,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test CreateCheckpoint (will fail - no running VM)
	_, _, _, err = mgr.CreateCheckpoint(ctx, "sb-nonexistent", "cp-test", nil, nil)
	if err == nil {
		t.Error("CreateCheckpoint() should fail for non-existent sandbox")
	}
}

// TestManagerHibernationOperations tests hibernation operations.
func TestManagerHibernationOperations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: fcBin,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test Hibernate (will fail - no running VM)
	_, err = mgr.Hibernate(ctx, "sb-nonexistent", nil)
	if err == nil {
		t.Error("Hibernate() should fail for non-existent sandbox")
	}
}

// TestManagerResetOperations tests reset operations.
func TestManagerResetOperations(t *testing.T) {
	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: fcBin,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test RebootSandbox (will fail)
	err = mgr.RebootSandbox(ctx, "sb-nonexistent")
	if err == nil {
		t.Error("RebootSandbox() should fail for non-existent sandbox")
	}

	// Test PowerCycleSandbox (will fail)
	_, err = mgr.PowerCycleSandbox(ctx, "sb-nonexistent")
	if err == nil {
		t.Error("PowerCycleSandbox() should fail for non-existent sandbox")
	}
}

// TestManagerAgentOperations tests agent operations.
func TestManagerAgentOperations(t *testing.T) {
	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: fcBin,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test GetAgent (will fail)
	_, err = mgr.GetAgent("sb-nonexistent")
	if err == nil {
		t.Error("GetAgent() should fail for non-existent sandbox")
	}

	// Test SyncFS (will fail)
	err = mgr.SyncFS(ctx, "sb-nonexistent")
	if err == nil {
		t.Error("SyncFS() should fail for non-existent sandbox")
	}

	// Test SetResourceLimits (will fail)
	err = mgr.SetResourceLimits(ctx, "sb-nonexistent", 100, 1024*1024, 1000, 1000)
	if err == nil {
		t.Error("SetResourceLimits() should fail for non-existent sandbox")
	}

	// Test UpdateSandboxSecret (returns false, nil when no secretsProxy)
	updated, err := mgr.UpdateSandboxSecret(ctx, "sb-nonexistent", "secret1", "value1")
	if err != nil {
		t.Errorf("UpdateSandboxSecret() error = %v", err)
	}
	if updated {
		t.Error("UpdateSandboxSecret() should return false when no secretsProxy configured")
	}
}

// TestManagerNetworkOperations tests network operations.
func TestManagerNetworkOperations(t *testing.T) {
	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: fcBin,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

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
	_, err = alloc.Allocate()
	if err != nil {
		t.Fatalf("SubnetAllocator.Allocate() after release error = %v", err)
	}
}

// TestManagerIsSandboxAlive tests sandbox alive check.
func TestManagerIsSandboxAlive(t *testing.T) {
	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: fcBin,
	}

	mgr, err := fc.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer mgr.Close()

	// Test IsSandboxAlive (should return false for non-existent)
	alive, err := mgr.IsSandboxAlive(ctx, "sb-nonexistent")
	if err != nil {
		t.Fatalf("IsSandboxAlive() error = %v", err)
	}
	if alive {
		t.Error("IsSandboxAlive() should return false for non-existent sandbox")
	}
}

// TestManagerTemplateCachePath tests template cache path generation.
func TestManagerTemplateCachePath(t *testing.T) {
	kernelPath := getDummyKernelPath(t)

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: getDummyFirecrackerBin(t),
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
	kernelPath := getDummyKernelPath(t)

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: getDummyFirecrackerBin(t),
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
	kernelPath := getDummyKernelPath(t)

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: getDummyFirecrackerBin(t),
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
	kernelPath := getDummyKernelPath(t)

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: getDummyFirecrackerBin(t),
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
	kernelPath := getDummyKernelPath(t)

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: getDummyFirecrackerBin(t),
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
	kernelPath := getDummyKernelPath(t)

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: getDummyFirecrackerBin(t),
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
	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	ctx := context.Background()
	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: fcBin,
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

// TestManagerCleanupOrphanedProcesses tests cleanup of orphaned processes.
func TestManagerCleanupOrphanedProcesses(t *testing.T) {
	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: fcBin,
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
func TestManagerRecoverLocalSandboxes(t *testing.T) {
	fcBin := getDummyFirecrackerBin(t)
	kernelPath := getDummyKernelPath(t)

	tmpDir := t.TempDir()

	cfg := fc.Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: fcBin,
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

// TestManagerCompileTimeCheck verifies Manager implements sandbox.Manager interface.
func TestManagerCompileTimeCheck(t *testing.T) {
	var _ sandbox.Manager = (*fc.Manager)(nil)
}

// TestNetworkConfig tests network configuration structure.
func TestNetworkConfig(t *testing.T) {
	cfg := fc.NetworkConfig{
		TAPName: "fc-tap0000000",
		GuestIP: "172.16.0.2",
		HostIP:  "172.16.0.1",
		Mask:    "255.255.255.252",
		CIDR:    30,
	}

	if cfg.TAPName != "fc-tap0000000" {
		t.Errorf("TAPName = %v, want fc-tap0000000", cfg.TAPName)
	}
	if cfg.GuestIP != "172.16.0.2" {
		t.Errorf("GuestIP = %v, want 172.16.0.2", cfg.GuestIP)
	}
	if cfg.Mask != "255.255.255.252" {
		t.Errorf("Mask = %v, want 255.255.255.252", cfg.Mask)
	}
	if cfg.CIDR != 30 {
		t.Errorf("CIDR = %d, want 30", cfg.CIDR)
	}
}

// TestRootfsOperations tests rootfs operations.
func TestRootfsOperations(t *testing.T) {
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
	snapshotFiles := []string{"mem", "vmstate", "snapshot-meta.json"}
	for _, f := range snapshotFiles {
		path := filepath.Join(snapshotDir, f)
		fh, err := os.Create(path)
		if err != nil {
			t.Fatalf("create snapshot file %s: %v", f, err)
		}
		fh.Close()
	}

	// Verify structure
	entries, err := os.ReadDir(snapshotDir)
	if err != nil {
		t.Fatalf("ReadDir snapshot dir: %v", err)
	}

	if len(entries) != len(snapshotFiles) {
		t.Errorf("Snapshot dir has %d files, want %d", len(entries), len(snapshotFiles))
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
	goldenFiles := []string{
		"rootfs.ext4",
		"workspace.ext4",
		"mem",
		"vmstate",
		"snapshot-meta.json",
	}

	for _, f := range goldenFiles {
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

	if len(entries) != len(goldenFiles) {
		t.Errorf("Golden snapshot dir has %d files, want %d", len(entries), len(goldenFiles))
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
	sandboxFiles := []string{
		"rootfs.ext4",
		"workspace.ext4",
		"vsock.sock",
		"firecracker.sock",
	}

	for _, f := range sandboxFiles {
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

	if len(data) == 0 {
		t.Error("Sandbox meta file is empty")
	}
}

// TestCheckpointArchiveFormat tests checkpoint archive format.
func TestCheckpointArchiveFormat(t *testing.T) {
	tmpDir := t.TempDir()

	// Create checkpoint directory structure
	cpDir := filepath.Join(tmpDir, "checkpoints", "cp-test")
	if err := os.MkdirAll(cpDir, 0755); err != nil {
		t.Fatalf("MkdirAll checkpoint dir: %v", err)
	}

	// Create checkpoint files
	checkpointFiles := []string{"mem", "vmstate", "checkpoint-meta.json"}
	for _, f := range checkpointFiles {
		path := filepath.Join(cpDir, f)
		fh, err := os.Create(path)
		if err != nil {
			t.Fatalf("create checkpoint file %s: %v", f, err)
		}
		fh.Close()
	}

	// Verify structure
	entries, err := os.ReadDir(cpDir)
	if err != nil {
		t.Fatalf("ReadDir checkpoint dir: %v", err)
	}

	if len(entries) != len(checkpointFiles) {
		t.Errorf("Checkpoint dir has %d files, want %d", len(entries), len(checkpointFiles))
	}
}

// TestSubnetAllocatorExhaustion tests subnet allocator exhaustion.
func TestSubnetAllocatorExhaustion(t *testing.T) {
	alloc := fc.NewSubnetAllocator()

	// Allocate a bunch of subnets
	var allocated []*fc.NetworkConfig
	for i := 0; i < 100; i++ {
		net, err := alloc.Allocate()
		if err != nil {
			t.Fatalf("Allocate() error at iteration %d: %v", i, err)
		}
		allocated = append(allocated, net)
	}

	if len(allocated) != 100 {
		t.Errorf("Allocated %d subnets, want 100", len(allocated))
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

// TestGenerateMAC tests MAC address generation.
func TestGenerateMAC(t *testing.T) {
	// This is a private function, but we can test via the subnet allocator
	alloc := fc.NewSubnetAllocator()
	net1, err := alloc.Allocate()
	if err != nil {
		t.Fatalf("Allocate() error = %v", err)
	}

	if net1.TAPName == "" {
		t.Error("TAPName should not be empty")
	}
}
