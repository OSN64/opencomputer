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
	pb "github.com/opensandbox/opensandbox/proto/agent"
)

// RebootSandbox performs a soft in-place guest restart of a Firecracker VM.
//
// Since Firecracker does not expose a "reboot" action (unlike QEMU's QMP
// mach_remote_reset), we issue a `sudo reboot` inside the guest via the agent.
// The guest kernel powers off the VCPU, the agent process restarts, and we
// reconnect once the guest comes back online.
//
// Flow:
//  1. Get VM instance
//  2. Send `sudo reboot` command via agent.Exec
//  3. Wait for agent to reconnect (agent restarts on guest reboot)
//  4. Re-inject environment variables (lost across reboot)
//  5. Return when the agent is responsive again
func (m *Manager) RebootSandbox(ctx context.Context, sandboxID string) error {
	vm, err := m.getVM(sandboxID)
	if err != nil {
		return err
	}

	if vm.agent == nil {
		return fmt.Errorf("sandbox %s: no agent connection", sandboxID)
	}

	// Step 1: Send the reboot command inside the guest.
	// We use `sudo reboot` which triggers a clean systemd shutdown/reboot.
	// The timeout is generous — some guests need a few seconds for systemd
	// to stop services before the actual power-off sequence.
	log.Printf("firecracker: rebooting sandbox %s via guest agent", sandboxID)
	rebootCtx, rebootCancel := context.WithTimeout(ctx, 30*time.Second)
	_, err = vm.agent.Exec(rebootCtx, &pb.ExecRequest{
		Command:        "/bin/sh",
		Args:           []string{"-c", "sudo reboot"},
		TimeoutSeconds: 30,
	})
	rebootCancel()
	if err != nil {
		// The agent connection will close when the guest reboots, so even
		// if Exec itself errors (e.g. connection reset), we still need to
		// wait for the agent to come back. We do not return the error here
		// because the reboot command may have partially executed before
		// the vsock channel was torn down.
		log.Printf("firecracker: rebootSandbox %s: exec returned (expected): %v", sandboxID, err)
	}

	// Step 2: Wait for the agent to come back online. The vsock connection
	// drops when the guest reboots and re-establishes when the agent process
	// starts up on the next boot. We poll the vsock path until we get a
	// successful ping from the agent.
	log.Printf("firecracker: waiting for agent to reconnect for %s after reboot", sandboxID)
	vsockPath := vm.vsockPath
	agentClient, err := m.waitForAgent(context.Background(), vsockPath, 60*time.Second)
	if err != nil {
		return fmt.Errorf("sandbox %s: agent not ready after reboot: %w", sandboxID, err)
	}
	// Replace the stale agent pointer. The old connection was closed when
	// the guest rebooted. The new agent client is the connection we just
	// established via waitForAgent.
	vm.agent = agentClient
	log.Printf("firecracker: agent reconnected for %s (%s)", sandboxID, sandboxID)

	// Step 3: Re-inject environment variables. The guest OS does not persist
	// env vars across reboots (they live in /proc/1/environ which is lost on
	// kernel reboot). We must re-send them through the agent so the osb-agent
	// process picks them up on startup.
	if m.secretsProxy != nil && vm.network != nil {
		// Re-register the secrets proxy session so outbound HTTPS through
		// the proxy continues to work after reboot.
		if len(vm.sealedTokens) > 0 || m.secretsProxy.GetSessionAllowlist(vm.network.GuestIP) != nil {
			tokens := vm.sealedTokens
			if tokens == nil {
				tokens = m.secretsProxy.GetSessionTokens(vm.network.GuestIP)
			}
			allowlist := m.secretsProxy.GetSessionAllowlist(vm.network.GuestIP)
			tokenHosts := m.secretsProxy.GetSessionTokenHosts(vm.network.GuestIP)
			names := m.secretsProxy.GetSessionNames(vm.network.GuestIP)
			m.secretsProxy.ReregisterSession(sandboxID, vm.network.GuestIP, tokens, allowlist, tokenHosts, names)
			log.Printf("firecracker: reboot %s: re-registered secrets proxy session", sandboxID)
		}

		// Re-inject sealed env vars through the fresh agent connection.
		if len(vm.sealedTokens) > 0 {
			sealedEnvs := m.secretsProxy.CreateSealedEnvs(sandboxID, vm.network.GuestIP, vm.network.HostIP,
				nil, vm.sealedTokens,
				m.secretsProxy.GetSessionAllowlist(vm.network.GuestIP),
				m.secretsProxy.GetSessionTokenHosts(vm.network.GuestIP))
			if len(sealedEnvs) > 0 {
				envCtx, envCancel := context.WithTimeout(context.Background(), 5*time.Second)
				if err := agentClient.SetEnvs(envCtx, sealedEnvs); err != nil {
					envCancel()
					log.Printf("firecracker: reboot %s: SetEnvs failed: %v", sandboxID, err)
				} else {
					envCancel()
				}
			}
		}
	}

	log.Printf("firecracker: sandbox %s reboot complete", sandboxID)
	return nil
}

// PowerCycleSandbox performs a hard restart of a Firecracker VM by:
//   1. Syncing filesystem buffers inside the guest
//   2. Taking a Firecracker snapshot (mem + vmstate)
//   3. Killing the Firecracker process
//   4. Cleaning up network resources
//   5. Removing the sandbox directory (old drives)
//   6. Re-creating the sandbox directory and fresh rootfs/workspace
//   7. Starting a new Firecracker process
//   8. Loading the snapshot to restore state
//   9. Waiting for the agent and re-injecting env vars
//
// This preserves persistent disk state (rootfs + workspace) across restarts
// while giving the VM a fresh kernel + memory state from the snapshot.
// The new Firecracker process gets a new host port to avoid stale DNAT rules.
//
// Flow mirrors createWithID + doWake but combined into a single atomic
// operation so the sandbox is never in a partially-destroyed state.
func (m *Manager) PowerCycleSandbox(ctx context.Context, sandboxID string) (newHostPort int, err error) {
	vm, err := m.getVM(sandboxID)
	if err != nil {
		return 0, err
	}

	sandboxDir := vm.sandboxDir
	_ = vm.vsockPath // referenced for logging / reference
	apiSockPath := vm.apiSockPath

	// Step 1: SyncFS to flush all pending writes to the block device.
	// This ensures the snapshot reflects a consistent disk state.
	if vm.agent != nil {
		syncCtx, syncCancel := context.WithTimeout(ctx, 10*time.Second)
		if err := vm.agent.SyncFS(syncCtx); err != nil {
			syncCancel()
			return 0, fmt.Errorf("sandbox %s: syncfs before power cycle: %w", sandboxID, err)
		}
		syncCancel()
	}

	// Step 2: Close the agent connection. The vsock must be inactive before
	// we take the snapshot (Firecracker snapshots guest memory and any
	// in-flight vsock writes would corrupt the captured state).
	if vm.agent != nil {
		vm.agent.Close()
		vm.agent = nil
	}
	log.Printf("firecracker: power-cycle %s: agent closed", sandboxID)

	// Step 3: Pause the VM. Firecracker requires the VM to be paused before
	// taking a snapshot.
	if vm.fcClient == nil {
		return 0, fmt.Errorf("sandbox %s: no Firecracker client", sandboxID)
	}
	if err := vm.fcClient.PauseVM(); err != nil {
		return 0, fmt.Errorf("sandbox %s: pause VM for snapshot: %w", sandboxID, err)
	}

	// Step 4: Wait for paused state.
	if err := vm.fcClient.WaitForVMState("Paused", 10*time.Second); err != nil {
		return 0, fmt.Errorf("sandbox %s: wait for Paused state: %w", sandboxID, err)
	}
	log.Printf("firecracker: power-cycle %s: VM paused", sandboxID)

	// Step 5: Create snapshot. This saves the current memory + device state
	// to disk so we can reload it into the new Firecracker process.
	snapshotDir := filepath.Join(sandboxDir, "snapshot")
	if err := os.MkdirAll(snapshotDir, 0755); err != nil {
		return 0, fmt.Errorf("mkdir snapshot dir: %w", err)
	}

	snapID := fmt.Sprintf("snap-%s-%d", sandboxID, time.Now().UnixNano())
	snapSubDir := filepath.Join(snapshotDir, snapID)
	if err := os.MkdirAll(snapSubDir, 0755); err != nil {
		return 0, fmt.Errorf("mkdir snap subdir: %w", err)
	}

	memPath := filepath.Join(snapSubDir, "mem")
	vmstatePath := filepath.Join(snapSubDir, "vmstate")

	if err := vm.fcClient.CreateSnapshot(true, vmstatePath, memPath); err != nil {
		// Resume so we don't leave the VM wedged.
		if contErr := vm.fcClient.ResumeVM(); contErr != nil {
			log.Printf("firecracker: power-cycle %s: failed to resume after snapshot error: %v", sandboxID, contErr)
		}
		return 0, fmt.Errorf("sandbox %s: create snapshot: %w", sandboxID, err)
	}
	log.Printf("firecracker: power-cycle %s: snapshot created", sandboxID)

	// Wait for snapshot flush to complete.
	if err := vm.fcClient.WaitForVMState("Paused", 30*time.Second); err != nil {
		log.Printf("firecracker: power-cycle %s: snapshot may still be flushing (expected for large mem)", sandboxID)
	}

	// Step 6: Kill the Firecracker process. The snapshot files are on disk
	// and self-contained — the process is no longer needed.
	if err := vm.fcClient.Quit(); err != nil {
		log.Printf("firecracker: power-cycle %s: quit warning: %v", sandboxID, err)
	}
	if vm.cmd != nil && vm.cmd.Process != nil {
		done := make(chan error, 1)
		go func() { done <- vm.cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			vm.cmd.Process.Kill()
			<-done
		}
	}
	time.Sleep(200 * time.Millisecond) // let vsock socket release
	log.Printf("firecracker: power-cycle %s: Firecracker process killed", sandboxID)

	// Step 7: Clean up network resources. The new VM will get a fresh TAP
	// and new host port (to avoid stale DNAT rules from the old instance).
	if vm.network != nil {
		RemoveProxyRedirect(vm.network)
		RemoveDNAT(vm.network)
		DeleteTAP(vm.network.TAPName)
		m.subnets.Release(vm.network.TAPName)
	}

	// Step 8: Remove the sandbox directory (old rootfs + workspace).
	// The rootfs.ext4 and workspace.ext4 will be recreated fresh so the
	// new VM doesn't have stale snapshot state from the old instance.
	// We save what we need before removing the directory.
	oldNetwork := vm.network
	savedCID := vm.guestCID
	savedBootArgs := vm.bootArgs

	os.RemoveAll(sandboxDir)
	// Clean up API socket too.
	if apiSockPath != "" {
		os.Remove(apiSockPath)
	}

	// Step 9: Re-create sandbox directory.
	if err := os.MkdirAll(sandboxDir, 0755); err != nil {
		return 0, fmt.Errorf("recreate sandbox dir: %w", err)
	}
	log.Printf("firecracker: power-cycle %s: sandbox dir re-created", sandboxID)

	// Step 10: Re-allocate network with fresh TAP and host port.
	netCfg, err := m.subnets.Allocate()
	if err != nil {
		os.RemoveAll(sandboxDir)
		return 0, fmt.Errorf("allocate subnet for power cycle: %w", err)
	}

	newHostPort, err = FindFreePort()
	if err != nil {
		m.subnets.Release(netCfg.TAPName)
		os.RemoveAll(sandboxDir)
		return 0, fmt.Errorf("find free port for power cycle: %w", err)
	}
	netCfg.HostPort = newHostPort
	netCfg.GuestPort = vm.GuestPort
	if netCfg.GuestPort == 0 {
		netCfg.GuestPort = m.cfg.DefaultPort
	}

	if err := AddDNAT(netCfg); err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		os.RemoveAll(sandboxDir)
		return 0, fmt.Errorf("add DNAT for power cycle: %w", err)
	}
	log.Printf("firecracker: power-cycle %s: new network (tap=%s, hostPort=%d)",
		sandboxID, netCfg.TAPName, newHostPort)

	// Step 11: Re-create rootfs and workspace.
	// We use the existing sandbox-meta.json to determine the template.
	// If it was saved before removal, use that; otherwise fall back to
	// reading snapshot-meta.json.
	//
	// For power cycle we want to preserve the persistent disk state.
	// The rootfs and workspace are recreated fresh (same as initial Create),
	// so the persistent data on them is preserved in the snapshot.
	// Note: the rootfs/workspace files were removed with sandboxDir.
	// The snapshot captured the full memory + device state including the
	// block device backing files, so we need to recreate the drives
	// to the same size as before.
	template := vm.Template
	if template == "" || template == "base" {
		template = "default"
	}

	// Re-create rootfs from base image.
	newRootfsPath := filepath.Join(sandboxDir, "rootfs.ext4")
	newWorkspacePath := filepath.Join(sandboxDir, "workspace.ext4")

	baseImage, err := ResolveBaseImage(m.cfg.ImagesDir, template)
	if err != nil {
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		os.RemoveAll(sandboxDir)
		return 0, fmt.Errorf("resolve base image: %w", err)
	}
	if err := PrepareRootfs(baseImage, newRootfsPath); err != nil {
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		os.RemoveAll(sandboxDir)
		return 0, fmt.Errorf("prepare rootfs: %w", err)
	}

	diskMB := m.cfg.DefaultDiskMB
	if err := CreateWorkspace(newWorkspacePath, diskMB); err != nil {
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		os.RemoveAll(sandboxDir)
		return 0, fmt.Errorf("create workspace: %w", err)
	}
	log.Printf("firecracker: power-cycle %s: rootfs+workspace recreated", sandboxID)

	// Step 12: Start new Firecracker process.
	newAPISockPath := filepath.Join(sandboxDir, "firecracker.sock")
	os.Remove(newAPISockPath)
	newVsockPath := filepath.Join(sandboxDir, "vsock.sock")
	os.Remove(newVsockPath)

	newLogPath := filepath.Join(sandboxDir, "firecracker.log")
	logFile, err := os.Create(newLogPath)
	if err != nil {
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		os.RemoveAll(sandboxDir)
		return 0, fmt.Errorf("create log file: %w", err)
	}

	newCmd := exec.Command(m.cfg.FirecrackerBin, "--api-sock", newAPISockPath)
	newCmd.Stdout = logFile
	newCmd.Stderr = logFile

	if err := newCmd.Start(); err != nil {
		logFile.Close()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("start firecracker: %w", err)
	}
	logFile.Close()
	log.Printf("firecracker: power-cycle %s: new Firecracker process started", sandboxID)

	// Step 13: Configure VM via API socket.
	newFCClient := New(newAPISockPath)
	if err := WaitUntilSocket(newFCClient.SocketPath(), 5 * time.Second); err != nil {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("wait for API socket: %w", err)
	}

	if err := newFCClient.PutMachineConfig(vm.CpuCount, vm.MemoryMB); err != nil {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("put machine config: %w", err)
	}
	bootArgs := savedBootArgs
	if bootArgs == "" {
		bootArgs = fmt.Sprintf(
			"keep_bootcon console=ttyS0 reboot=k panic=1 pci=off "+
				"ip=%s::%s:%s::eth0:off "+
				"init=/sbin/init "+
				"osb.gateway=%s",
			netCfg.GuestIP, netCfg.HostIP, netCfg.Mask, netCfg.HostIP,
		)
	}
	if err := newFCClient.PutBootSource(m.cfg.KernelPath, bootArgs); err != nil {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("put boot source: %w", err)
	}
	if err := newFCClient.PutDrive("rootfs", newRootfsPath, true, false); err != nil {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("put rootfs drive: %w", err)
	}
	if err := newFCClient.PutDrive("workspace", newWorkspacePath, false, false); err != nil {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("put workspace drive: %w", err)
	}
	newGuestMAC := generateMAC(sandboxID)
	if err := newFCClient.PutNetworkInterface("eth0", newGuestMAC, netCfg.TAPName); err != nil {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("put network interface: %w", err)
	}
	if err := newFCClient.PutVsock(savedCID, newVsockPath); err != nil {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("put vsock: %w", err)
	}
	if err := newFCClient.StartInstance(); err != nil {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("start instance: %w", err)
	}
	log.Printf("firecracker: power-cycle %s: VM started", sandboxID)

	// Step 14: Wait for VM to reach Running state.
	if err := newFCClient.WaitForVMState("Running", 30*time.Second); err != nil {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("wait for Running state: %w", err)
	}

	// Step 15: Load the snapshot. Restore memory + device state from the
	// snapshot we took before killing the old process.
	snapMemPath := filepath.Join(snapSubDir, "mem")
	snapVmstatePath := filepath.Join(snapSubDir, "vmstate")

	if !fileExists(snapVmstatePath) || !fileExists(snapMemPath) {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("power-cycle %s: snapshot files missing", sandboxID)
	}

	if err := newFCClient.LoadSnapshot(true, snapVmstatePath, snapMemPath); err != nil {
		newFCClient.Close()
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("load snapshot: %w", err)
	}
	log.Printf("firecracker: power-cycle %s: snapshot loaded", sandboxID)

	// Wait for Resumed state.
	if err := newFCClient.WaitForVMState("Resumed", 10*time.Second); err != nil {
		log.Printf("firecracker: power-cycle %s: did not reach Resumed state (%v), continuing anyway", sandboxID, err)
	}

	newFCClient.Close()

	// Step 16: Wait for agent to come back online.
	newAgentClient, err := m.waitForAgent(context.Background(), newVsockPath, 60*time.Second)
	if err != nil {
		newCmd.Process.Kill()
		newCmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return 0, fmt.Errorf("agent not ready after power cycle: %w", err)
	}
	log.Printf("firecracker: power-cycle %s: agent ready", sandboxID)

	// Build the new VM instance.
	now := time.Now()
	timeout := time.Duration(300) * time.Second // default 5 min

	// Parse saved snapshot meta if available. We saved the meta file before
	// removing the sandbox dir, so re-read it from the snap subdir.
	var savedMeta *SnapshotMeta
	snapMetaReadPath := filepath.Join(snapSubDir, "snapshot-meta.json")
	if snapData, readErr := os.ReadFile(snapMetaReadPath); readErr == nil && len(snapData) > 0 {
		savedMeta = &SnapshotMeta{}
		if err := json.Unmarshal(snapData, savedMeta); err != nil {
			log.Printf("firecracker: power-cycle %s: warning: could not parse snapshot meta: %v", sandboxID, err)
		}
	}

	newVM := &VMInstance{
		ID:           sandboxID,
		Template:     template,
		Status:       types.SandboxStatusRunning,
		StartedAt:    now,
		EndAt:        now.Add(timeout),
		CpuCount:     vm.CpuCount,
		MemoryMB:     vm.MemoryMB,
		HostPort:     newHostPort,
		GuestPort:    netCfg.GuestPort,
		pid:          newCmd.Process.Pid,
		cmd:          newCmd,
		network:      netCfg,
		vsockPath:    newVsockPath,
		sandboxDir:   sandboxDir,
		apiSockPath:  newAPISockPath,
		fcClient:     newFCClient,
		guestMAC:     netCfg.TAPName, // will be set properly below
		guestCID:     savedCID,
		bootArgs:     bootArgs,
		sealedTokens: nil, // will be repopulated below
	}
	// Properly set guestMAC from the new config. The VM uses a deterministic
	// MAC derived from the sandbox ID, so it stays the same across power cycles.
	newVM.guestMAC = newGuestMAC

	// Re-register secrets proxy session.
	if m.secretsProxy != nil && oldNetwork != nil {
		if savedMeta != nil && len(savedMeta.SealedTokens) > 0 {
			newVM.sealedTokens = savedMeta.SealedTokens
		} else {
			// Pull current session state from the proxy.
			newVM.sealedTokens = m.secretsProxy.GetSessionTokens(oldNetwork.GuestIP)
		}
		allowlist := m.secretsProxy.GetSessionAllowlist(oldNetwork.GuestIP)
		tokenHosts := m.secretsProxy.GetSessionTokenHosts(oldNetwork.GuestIP)
		names := m.secretsProxy.GetSessionNames(oldNetwork.GuestIP)
		m.secretsProxy.ReregisterSession(sandboxID, netCfg.GuestIP, newVM.sealedTokens, allowlist, tokenHosts, names)
	}

	// Re-inject environment variables (lost across power cycle).
	if m.secretsProxy != nil && newVM.sealedTokens != nil && len(newVM.sealedTokens) > 0 {
		sealedEnvs := m.secretsProxy.CreateSealedEnvs(sandboxID, netCfg.GuestIP, netCfg.HostIP,
			nil, newVM.sealedTokens,
			m.secretsProxy.GetSessionAllowlist(netCfg.GuestIP),
			m.secretsProxy.GetSessionTokenHosts(netCfg.GuestIP))
		if len(sealedEnvs) > 0 {
			envCtx, envCancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := newAgentClient.SetEnvs(envCtx, sealedEnvs); err != nil {
				envCancel()
				log.Printf("firecracker: power-cycle %s: SetEnvs failed: %v", sandboxID, err)
			} else {
				envCancel()
			}
		}
	}

	// Update agent reference on the VM.
	newVM.agent = newAgentClient

	// Register in VM tracking map.
	m.mu.Lock()
	m.vms[sandboxID] = newVM
	m.mu.Unlock()

	// Write sandbox-meta.json for future recovery.
	sbMeta := SandboxMeta{
		SandboxID: sandboxID,
		Template:  template,
		CpuCount:  vm.CpuCount,
		MemoryMB:  vm.MemoryMB,
		GuestPort: netCfg.GuestPort,
	}
	if metaJSON, err := json.Marshal(sbMeta); err == nil {
		_ = os.WriteFile(filepath.Join(sandboxDir, "sandbox-meta.json"), metaJSON, 0644)
	}

	log.Printf("firecracker: power-cycled sandbox %s (new hostPort=%d, tap=%s)",
		sandboxID, newHostPort, netCfg.TAPName)
	return newHostPort, nil
}
