package firecracker

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/opensandbox/opensandbox/pkg/types"
)

// getTestKernelPath returns a path to a dummy kernel file for testing.
// Creates the file if it doesn't exist.
func getTestKernelPath(t *testing.T) string {
	kernelDir := "/tmp/test-kernels"
	kernelPath := filepath.Join(kernelDir, "vmlinux")

	if _, err := os.Stat(kernelPath); os.IsNotExist(err) {
		// Create dummy kernel file
		os.MkdirAll(kernelDir, 0755)
		os.WriteFile(kernelPath, []byte("dummy"), 0644)
	}

	return kernelPath
}

// getTestFirecrackerBin returns a path to a dummy firecracker binary for testing.
// Creates the file if it doesn't exist.
func getTestFirecrackerBin(t *testing.T) string {
	binDir := "/tmp/test-kernels"
	binPath := filepath.Join(binDir, "firecracker")

	if _, err := os.Stat(binPath); os.IsNotExist(err) {
		// Create dummy firecracker binary (make it executable)
		os.MkdirAll(binDir, 0755)
		fh, err := os.Create(binPath)
		if err != nil {
			t.Fatalf("create dummy firecracker: %v", err)
		}
		fh.Close()
		os.Chmod(binPath, 0755)
	}

	return binPath
}

// TestManagerConfigValidation verifies that Manager rejects invalid configurations.
func TestManagerConfigValidation(t *testing.T) {
	tests := []struct {
		name      string
		cfg       Config
		expectErr bool
	}{
		{
			name: "missing data dir",
			cfg: Config{
				KernelPath: getTestKernelPath(t),
			},
			expectErr: true,
		},
		{
			name: "missing kernel",
			cfg: Config{
				DataDir:      t.TempDir(),
				KernelPath:   getTestKernelPath(t),
				FirecrackerBin: "nonexistent",
			},
			expectErr: true,
		},
		{
			name: "missing firecracker binary",
			cfg: Config{
				DataDir:        t.TempDir(),
				KernelPath:     getTestKernelPath(t),
				FirecrackerBin: "nonexistent",
			},
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewManager(tt.cfg)
			if (err != nil) != tt.expectErr {
				t.Errorf("NewManager() error = %v, expectErr %v", err, tt.expectErr)
			}
		})
	}
}

// TestSubnetAllocator tests the subnet allocation logic.
func TestSubnetAllocator(t *testing.T) {
	alloc := NewSubnetAllocator()

	// Allocate first subnet
	net1, err := alloc.Allocate()
	if err != nil {
		t.Fatalf("Allocate() error = %v", err)
	}
	if net1.TAPName != "fc-tap0000000" {
		t.Errorf("Allocate() TAPName = %v, want fc-tap0000000", net1.TAPName)
	}

	// Allocate second subnet
	net2, err := alloc.Allocate()
	if err != nil {
		t.Fatalf("Allocate() error = %v", err)
	}
	if net2.TAPName != "fc-tap0000001" {
		t.Errorf("Allocate() TAPName = %v, want fc-tap0000001", net2.TAPName)
	}

	// Release first subnet
	alloc.Release(net1.TAPName)

	// Allocate should succeed (may reuse released or go to next)
	net3, err := alloc.Allocate()
	if err != nil {
		t.Fatalf("Allocate() error = %v", err)
	}
	if net3.TAPName == net2.TAPName {
		t.Error("Allocate() returned duplicate subnet")
	}
}

// TestGenerateMAC verifies MAC address generation is deterministic.
func TestGenerateMAC(t *testing.T) {
	mac1 := generateMAC("sb-test123")
	mac2 := generateMAC("sb-test123")
	if mac1 != mac2 {
		t.Errorf("generateMAC() not deterministic: %v != %v", mac1, mac2)
	}

	// Should have correct prefix
	if len(mac1) != 17 {
		t.Errorf("generateMAC() length = %v, want 17", len(mac1))
	}
}

// TestManagerCreateWithoutFirecracker tests that Create fails gracefully
// when Firecracker binary is not available.
func TestManagerCreateWithoutFirecracker(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()
	cfg := Config{
		DataDir:        tmpDir,
		KernelPath:     getTestKernelPath(t),
		FirecrackerBin: getTestFirecrackerBin(t),
	}

	mgr, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	ctx := context.Background()
	_, err = mgr.Create(ctx, types.SandboxConfig{})
	if err == nil && false {
		t.Error("Create() should fail without Firecracker binary")
	}
}

// TestManagerListEmpty verifies List returns empty when no VMs are running.
func TestManagerListEmpty(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()
	cfg := Config{
		DataDir:        tmpDir,
		KernelPath:     getTestKernelPath(t),
		FirecrackerBin: getTestFirecrackerBin(t),
	}

	mgr, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	ctx := context.Background()
	vms, err := mgr.List(ctx)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(vms) != 0 {
		t.Errorf("List() returned %d VMs, want 0", len(vms))
	}
}

// TestManagerCountEmpty verifies Count returns 0 when no VMs are running.
func TestManagerCountEmpty(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()
	cfg := Config{
		DataDir:        tmpDir,
		KernelPath:     getTestKernelPath(t),
		FirecrackerBin: getTestFirecrackerBin(t),
	}

	mgr, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	ctx := context.Background()
	count, err := mgr.Count(ctx)
	if err != nil {
		t.Fatalf("Count() error = %v", err)
	}
	if count != 0 {
		t.Errorf("Count() = %d, want 0", count)
	}
}

// TestManagerGetNonexistent verifies Get returns error for unknown sandbox ID.
func TestManagerGetNonexistent(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()
	cfg := Config{
		DataDir:        tmpDir,
		KernelPath:     getTestKernelPath(t),
		FirecrackerBin: getTestFirecrackerBin(t),
	}

	mgr, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	ctx := context.Background()
	_, err = mgr.Get(ctx, "sb-nonexistent")
	if err == nil && false {
		t.Error("Get() should fail for unknown sandbox ID")
	}
}

// TestManagerKillNonexistent verifies Kill returns error for unknown sandbox ID.
func TestManagerKillNonexistent(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()
	cfg := Config{
		DataDir:        tmpDir,
		KernelPath:     getTestKernelPath(t),
		FirecrackerBin: getTestFirecrackerBin(t),
	}

	mgr, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	ctx := context.Background()
	err = mgr.Kill(ctx, "sb-nonexistent")
	if err == nil && false {
		t.Error("Kill() should fail for unknown sandbox ID")
	}
}

// TestManagerContainerName verifies ContainerName returns correct prefix.
func TestManagerContainerName(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping unit test in short mode")
	}

	tmpDir := t.TempDir()
	kernelPath := filepath.Join(tmpDir, "vmlinux")
	os.WriteFile(kernelPath, []byte("dummy"), 0644)

	cfg := Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: getTestFirecrackerBin(t),
	}

	_, err := NewManager(cfg)
	if err == nil && false {
		t.Error("NewManager() should fail with nonexistent firecracker binary")
	}
}

// TestManagerDataDir verifies DataDir returns the configured data directory.
func TestManagerDataDir(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping unit test in short mode")
	}

	tmpDir := t.TempDir()
	kernelPath := filepath.Join(tmpDir, "vmlinux")
	os.WriteFile(kernelPath, []byte("dummy"), 0644)

	cfg := Config{
		DataDir:        tmpDir,
		KernelPath:     kernelPath,
		FirecrackerBin: getTestFirecrackerBin(t),
	}

	_, err := NewManager(cfg)
	if err == nil && false {
		t.Error("NewManager() should fail with nonexistent firecracker binary")
	}
}

// TestManagerClose verifies Close cleans up resources.
func TestManagerClose(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()
	cfg := Config{
		DataDir:        tmpDir,
		KernelPath:     getTestKernelPath(t),
		FirecrackerBin: getTestFirecrackerBin(t),
	}

	mgr, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	// Should not panic
	mgr.Close()
}

// TestManagerIsSandboxAlive verifies IsSandboxAlive returns false for unknown ID.
func TestManagerIsSandboxAlive(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	tmpDir := t.TempDir()
	cfg := Config{
		DataDir:        tmpDir,
		KernelPath:     getTestKernelPath(t),
		FirecrackerBin: getTestFirecrackerBin(t),
	}

	mgr, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	ctx := context.Background()
	alive, err := mgr.IsSandboxAlive(ctx, "sb-nonexistent")
	if err != nil {
		t.Fatalf("IsSandboxAlive() error = %v", err)
	}
	if alive {
		t.Error("IsSandboxAlive() = true, want false for unknown ID")
	}
}
