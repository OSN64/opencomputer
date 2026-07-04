package firecracker

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/opensandbox/opensandbox/pkg/types"
)

// errNoGoldenSnapshot is returned when a golden snapshot is not available.
// The Create path uses it as a sentinel to fall back to cold boot instead of
// treating a missing golden as a hard failure.
var errNoGoldenSnapshot = fmt.Errorf("no golden snapshot available")

// setGoldenVersion updates the in-memory golden snapshot reference with the
// given meta. Called after PrepareGoldenSnapshot / RebuildGoldenSnapshot
// install a new golden so subsequent creates pick up the fresh snapshot.
//
// The golden directory on disk is already populated by the caller; this
// method only flips the in-memory pointer. The GoldenVersion() accessor
// reads from this field.
func (m *Manager) setGoldenVersion(meta SnapshotMeta) {
	m.goldenMu.Lock()
	m.golden = &GoldenSnapshot{
		Dir:   goldenDir(m.cfg.DataDir, meta.Template),
		Meta:  meta,
		Ready: true,
	}
	m.goldenMu.Unlock()
}

// createFromGoldenSnapshot creates a new sandbox by loading a pre-booted
// golden snapshot instead of cold-booting from a base image. The golden
// snapshot already has the agent running and the OS fully initialized, so
// creation takes ~300ms instead of ~2s for a cold boot.
//
// Flow:
//  1. Read golden snapshot meta from {DataDir}/golden-snapshot/default/
//  2. Create sandbox directory
//  3. Copy rootfs.ext4 and workspace.ext4 from golden (reflink for CoW)
//  4. Allocate network, create TAP, add DNAT
//  5. Start Firecracker VM with golden rootfs/workspace
//  6. Configure VM (machine config, boot source, drives, network, vsock)
//  7. Load golden snapshot (mem + vmstate) to restore pre-booted state
//  8. Wait for agent to come up over vsock
//  9. Re-inject env vars (sealed + plaintext)
// 10. Register VM in tracking map
//
// On any error after step 4, network resources (TAP, DNAT, subnet) are
// cleaned up so they don't leak. The Firecracker process and API socket
// are cleaned up on any error after step 5.
func (m *Manager) createFromGoldenSnapshot(ctx context.Context, id string, cfg types.SandboxConfig) (*types.Sandbox, error) {
	// Step 1: Read golden snapshot meta.
	m.goldenMu.RLock()
	golden := m.golden
	m.goldenMu.RUnlock()

	if golden == nil || !golden.Ready {
		return nil, errNoGoldenSnapshot
	}

	goldenDirPath := golden.Dir

	// Verify all required golden files exist on disk.
	// mem and vmstate are the snapshot; rootfs.ext4 and workspace.ext4
	// are the block device backing files.
	rootfsSrc := filepath.Join(goldenDirPath, "rootfs.ext4")
	workspaceSrc := filepath.Join(goldenDirPath, "workspace.ext4")
	memSrc := filepath.Join(goldenDirPath, "mem")
	vmstateSrc := filepath.Join(goldenDirPath, "vmstate")

	for _, f := range []string{rootfsSrc, workspaceSrc, memSrc, vmstateSrc} {
		if !fileExists(f) {
			return nil, fmt.Errorf("golden snapshot missing %s", f)
		}
	}

	template := cfg.Template
	if template == "" || template == "base" {
		template = "default"
	}

	// Step 2: Create sandbox directory.
	sandboxDir := filepath.Join(m.cfg.DataDir, "sandboxes", id)
	if err := os.MkdirAll(sandboxDir, 0755); err != nil {
		return nil, fmt.Errorf("mkdir sandbox dir: %w", err)
	}

	rootfsPath := filepath.Join(sandboxDir, "rootfs.ext4")
	workspacePath := filepath.Join(sandboxDir, "workspace.ext4")

	// Step 3: Copy rootfs and workspace from golden using reflink (CoW).
	// This is O(1) — the kernel shares blocks with the golden until either
	// side writes, so a 20GB copy is near-instant.
	if err := copyFileReflink(rootfsSrc, rootfsPath); err != nil {
		os.RemoveAll(sandboxDir)
		return nil, fmt.Errorf("copy rootfs from golden: %w", err)
	}
	if err := copyFileReflink(workspaceSrc, workspacePath); err != nil {
		os.RemoveAll(sandboxDir)
		return nil, fmt.Errorf("copy workspace from golden: %w", err)
	}

	// Step 4: Allocate network, create TAP, add DNAT.
	netCfg, err := m.subnets.Allocate()
	if err != nil {
		os.RemoveAll(sandboxDir)
		return nil, fmt.Errorf("allocate subnet: %w", err)
	}
	if err := CreateTAP(netCfg); err != nil {
		m.subnets.Release(netCfg.TAPName)
		os.RemoveAll(sandboxDir)
		return nil, fmt.Errorf("create TAP: %w", err)
	}

	hostPort, err := FindFreePort()
	if err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		os.RemoveAll(sandboxDir)
		return nil, fmt.Errorf("find free port: %w", err)
	}
	netCfg.HostPort = hostPort

	guestPort := cfg.Port
	if guestPort == 0 {
		guestPort = m.cfg.DefaultPort
	}
	netCfg.GuestPort = guestPort

	if err := AddDNAT(netCfg); err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		os.RemoveAll(sandboxDir)
		return nil, fmt.Errorf("add DNAT: %w", err)
	}

	// Read golden meta for VM configuration.
	goldenMeta := golden.Meta

	// Step 5-6: Start Firecracker with golden rootfs/workspace, configure VM.
	cpus := cfg.CpuCount
	if cpus <= 0 {
		cpus = goldenMeta.CpuCount
	}
	if cpus <= 0 {
		cpus = m.cfg.DefaultCPUs
	}
	memMB := cfg.MemoryMB
	if memMB <= 0 {
		memMB = goldenMeta.MemoryMB
	}
	if memMB <= 0 {
		memMB = m.cfg.DefaultMemoryMB
	}

	guestCID := m.allocateCID()
	guestMAC := generateMAC(id)

	// Use the boot args from the golden meta if available, otherwise
	// reconstruct them from the new network config. The golden's boot args
	// have the original gateway IP baked in — if the new subnet has a
	// different gateway, the VM's osb.gateway env will be wrong. Use fresh
	// args to ensure the gateway matches.
	bootArgs := fmt.Sprintf(
		"keep_bootcon console=ttyS0 reboot=k panic=1 pci=off "+
			"ip=%s::%s:%s::eth0:off "+
			"init=/sbin/init "+
			"osb.gateway=%s",
		netCfg.GuestIP, netCfg.HostIP, netCfg.Mask, netCfg.HostIP,
	)

	apiSockPath := filepath.Join(sandboxDir, "firecracker.sock")
	os.Remove(apiSockPath)
	vsockPath := filepath.Join(sandboxDir, "vsock.sock")
	os.Remove(vsockPath)

	logPath := filepath.Join(sandboxDir, "firecracker.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("create log file: %w", err)
	}

	cmd := exec.Command(m.cfg.FirecrackerBin, "--api-sock", apiSockPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("start firecracker: %w", err)
	}
	logFile.Close()

	fcClient := New(apiSockPath)
	if err := WaitUntilSocket(fcClient.SocketPath(), 5*time.Second); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("wait for API socket: %w", err)
	}

	if err := fcClient.PutMachineConfig(cpus, memMB); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("put machine config: %w", err)
	}
	if err := fcClient.PutBootSource(m.cfg.KernelPath, bootArgs); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("put boot source: %w", err)
	}
	if err := fcClient.PutDrive("rootfs", rootfsPath, true, false); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("put rootfs drive: %w", err)
	}
	if err := fcClient.PutDrive("workspace", workspacePath, false, false); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("put workspace drive: %w", err)
	}
	if err := fcClient.PutNetworkInterface("eth0", guestMAC, netCfg.TAPName); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("put network interface: %w", err)
	}
	if err := fcClient.PutVsock(guestCID, vsockPath); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("put vsock: %w", err)
	}

	// Start the VM first — it needs to reach "Running" before we can load
	// a snapshot. The golden snapshot was captured with the VM in a
	// running state, so we need a fresh running instance to accept it.
	if err := fcClient.StartInstance(); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("start instance: %w", err)
	}

	// Wait for VM to reach Running state before loading snapshot.
	if err := fcClient.WaitForVMState("Running", 30*time.Second); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("wait for Running state: %w", err)
	}

	// Step 7: Load golden snapshot (mem + vmstate) to restore pre-booted
	// state. This restores the agent, running processes, and all in-memory
	// state from the golden snapshot. The guest boots to ~300ms total
	// because the kernel and agent were already booted into.
	if err := fcClient.LoadSnapshot(true, vmstateSrc, memSrc); err != nil {
		log.Printf("firecracker: golden snapshot load failed for %s (%v), falling back to cold boot", id, err)
		fcClient.Close()
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, err // caller checks errNoGoldenSnapshot; we fall through to cold boot via the caller's error check
	}

	// Wait for Resumed state after loading snapshot.
	if err := fcClient.WaitForVMState("Resumed", 10*time.Second); err != nil {
		log.Printf("firecracker: golden snapshot %s: did not reach Resumed state (%v), continuing", id, err)
	}
	log.Printf("firecracker: golden snapshot %s: restored", id)

	fcClient.Close()

	// Step 8: Wait for agent to come up. After loading the snapshot, the
	// agent process is restored from the golden state. The vsock connection
	// should be available immediately since the guest was already booted
	// in the golden snapshot.
	agentClient, err := m.waitForAgent(context.Background(), vsockPath, 30*time.Second)
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("golden snapshot agent not ready for %s: %w", id, err)
	}
	log.Printf("firecracker: golden snapshot %s: agent ready", id)

	// Step 9: Re-inject env vars. The golden snapshot preserves in-VM env
	// vars from when it was captured, but we need to inject the sandbox-
	// specific envs that were passed in the create request. The sealed
	// token → real value mapping must also be re-established for any
	// secrets the sandbox needs.
	envsToInject := cfg.Envs
	if m.secretsProxy != nil && (len(cfg.Envs) > 0 || len(cfg.SecretEnvs) > 0) {
		sealedEnvs := m.secretsProxy.CreateSealedEnvs(id, netCfg.GuestIP, netCfg.HostIP, cfg.Envs, cfg.SecretEnvs, cfg.EgressAllowlist, cfg.SecretAllowedHosts)
		if sealedEnvs != nil {
			envsToInject = sealedEnvs
			if err := AddProxyRedirect(netCfg); err != nil {
				log.Printf("firecracker: warning: proxy redirect failed for golden %s: %v", id, err)
			}
			m.injectCACert(context.Background(), agentClient, id)
		}
	}

	if len(envsToInject) > 0 {
		envCtx, envCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := agentClient.SetEnvs(envCtx, envsToInject); err != nil {
			envCancel()
			log.Printf("firecracker: warning: SetEnvs failed for golden %s: %v", id, err)
		} else {
			envCancel()
		}
	}

	// Step 10: Build VM instance and register.
	now := time.Now()
	timeout := time.Duration(cfg.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 300 * time.Second
	}

	vm := &VMInstance{
		ID:           id,
		Template:     template,
		Status:       types.SandboxStatusRunning,
		StartedAt:    now,
		EndAt:        now.Add(timeout),
		CpuCount:     cpus,
		MemoryMB:     memMB,
		HostPort:     hostPort,
		GuestPort:    guestPort,
		pid:          cmd.Process.Pid,
		cmd:          cmd,
		network:      netCfg,
		vsockPath:    vsockPath,
		sandboxDir:   sandboxDir,
		apiSockPath:  apiSockPath,
		fcClient:     fcClient,
		guestMAC:     guestMAC,
		guestCID:     guestCID,
		bootArgs:     bootArgs,
	}
	vm.agent = agentClient

	m.mu.Lock()
	m.vms[id] = vm
	m.mu.Unlock()

	// Write sandbox-meta.json for local NVMe recovery after hard kill.
	sbMeta := SandboxMeta{
		SandboxID: id,
		Template:  template,
		CpuCount:  cpus,
		MemoryMB:  memMB,
		GuestPort: guestPort,
	}
	if metaJSON, err := json.Marshal(sbMeta); err == nil {
		_ = os.WriteFile(filepath.Join(sandboxDir, "sandbox-meta.json"), metaJSON, 0644)
	}

	log.Printf("firecracker: created VM %s from golden snapshot (template=%s, cpu=%d, mem=%dMB, port=%d, tap=%s, ~300ms)",
		id, template, cpus, memMB, hostPort, netCfg.TAPName)

	return &types.Sandbox{
		ID:        id,
		Template:  template,
		Status:    types.SandboxStatusRunning,
		StartedAt: now,
		EndAt:     now.Add(timeout),
		CpuCount:  cpus,
		MemoryMB:  memMB,
		HostPort:  hostPort,
	}, nil
}
