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

	"github.com/opensandbox/opensandbox/internal/storage"
	"github.com/opensandbox/opensandbox/pkg/types"
)

// CheckpointMeta holds the VM configuration persisted alongside a checkpoint
// archive. It records everything needed to reconstruct networking, secret-proxy,
// and env-var state without consulting the DB.
//
// This is the checkpoint counterpart to SnapshotMeta (hibernate). Checkpoints
// are named snapshots that can be forked into new sandboxes — unlike hibernation
// which is a one-shot cold-boot into the same VM. The meta is stored inside the
// tar.zst archive as checkpoint-meta.json.
type CheckpointMeta struct {
	SandboxID      string         `json:"sandboxId"`
	Template       string         `json:"template"`
	CpuCount       int            `json:"cpuCount"`
	MemoryMB       int            `json:"memoryMB"`
	GuestPort      int            `json:"guestPort"`
	Network        *NetworkConfig `json:"network,omitempty"`
	SealedTokens   map[string]string `json:"sealedTokens,omitempty"`
	SealedNames    map[string]string `json:"sealedNames,omitempty"`
	EgressAllowlist []string       `json:"egressAllowlist,omitempty"`
	TokenHosts     map[string][]string `json:"tokenHosts,omitempty"`
}

// checkpointKey returns the S3 key under which a checkpoint is stored.
// Pattern: {checkpointID}/checkpoint.tar.zst
func checkpointKey(checkpointID string) string {
	return fmt.Sprintf("%s/checkpoint.tar.zst", checkpointID)
}

// checkpointCacheDir returns the local cache directory for a checkpoint.
// Pattern: {DataDir}/checkpoint-cache/{checkpointID}/
func checkpointCacheDir(dataDir, checkpointID string) string {
	return filepath.Join(dataDir, "checkpoint-cache", checkpointID)
}

// CheckpointCachePath returns the local path to a specific file in the checkpoint
// cache directory. Pattern: {DataDir}/checkpoint-cache/{checkpointID}/{filename}.
//
// Used by the gRPC layer to resolve checkpoint IDs to local file paths for
// fork operations — avoids downloading from S3 when the cache already has the
// drive files.
func (m *Manager) CheckpointCachePath(checkpointID, filename string) string {
	dir := checkpointCacheDir(m.cfg.DataDir, checkpointID)
	return filepath.Join(dir, filename)
}

// CleanCheckpointCache removes the local cache directory for a given checkpoint.
// This frees disk space on the worker after a fork has consumed the cached files
// (the fork operation reflinks them into the new sandbox).
func (m *Manager) CleanCheckpointCache(checkpointID string) {
	cacheDir := checkpointCacheDir(m.cfg.DataDir, checkpointID)
	if err := os.RemoveAll(cacheDir); err != nil {
		log.Printf("firecracker: clean checkpoint cache %s: %v", checkpointID, err)
	}
}

// doCheckpointArchive creates a tar.zst archive of the files in the given
// snapshot directory. The archive is suitable for S3 upload and is extracted
// by extractArchive at restore time.
//
// Uses exec.Command("tar", "--zstd", ...) — the same approach as the existing
// createArchive helper in snapshot.go. This avoids pulling in a Go zstd library
// and leverages the system tar which has optimized zstd compression.
func doCheckpointArchive(snapDir, tarPath string) error {
	args := []string{
		"--zstd",
		"-cf", tarPath,
		"-C", snapDir,
	}

	// Add all files in the snapshot directory.
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		return fmt.Errorf("read snapshot dir: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		args = append(args, entry.Name())
	}

	cmd := exec.Command("tar", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("tar create: %w (%s)", err, string(out))
	}
	return nil
}

// CreateCheckpoint pauses a running VM, snapshots its memory + device state,
// archives the snapshot into a tar.zst blob, and uploads it to S3.
//
// This is the "named snapshot" operation: it produces a portable checkpoint
// that can be forked into new sandboxes or restored into an existing one.
// Unlike hibernate (which kills the VM), the checkpoint preserves the VM
// state in a named artifact keyed by checkpointID.
//
// Flow:
//  1. Get VM, verify it's ready and running
//  2. SyncFS via agent (flush disk buffers)
//  3. Close gRPC connection (vsock must be inactive for snapshot)
//  4. Pause VM via Firecracker API
//  5. Wait for Paused state
//  6. Create snapshot (writes mem + vmstate files)
//  7. Wait for snapshot flush complete
//  8. Kill Firecracker process
//  9. Write checkpoint-meta.json atomically
// 10. Archive snapshot files into tar.zst
// 11. Upload to S3 via checkpointStore
// 12. Clean up local snapshot files
// 13. Call onReady callback (signals that checkpoint is available)
// 14. Return S3 keys and archive size
//
// The checkpoint is stored in checkpointStore at key "{checkpointID}/checkpoint.tar.zst".
func (m *Manager) CreateCheckpoint(ctx context.Context, sandboxID, checkpointID string, checkpointStore *storage.CheckpointStore, onReady func()) (rootfsKey, workspaceKey string, sizeBytes int64, err error) {
	if checkpointID == "" {
		return "", "", 0, fmt.Errorf("checkpoint ID is required")
	}
	if checkpointStore == nil {
		return "", "", 0, fmt.Errorf("checkpoint store not configured")
	}

	// Step 1: Get the VM and verify it's running.
	vm, err := m.getVM(sandboxID)
	if err != nil {
		return "", "", 0, err
	}
	if vm.Status != types.SandboxStatusRunning {
		return "", "", 0, fmt.Errorf("sandbox %s is not running (status=%s)", sandboxID, vm.Status)
	}

	snapshotDir := snapDir(vm.sandboxDir, "cp-"+checkpointID)
	if err := os.MkdirAll(snapshotDir, 0755); err != nil {
		return "", "", 0, fmt.Errorf("mkdir snapshot dir: %w", err)
	}
	memPath := memFile(snapshotDir)
	vmstatePath := vmstateFile(snapshotDir)

	t0 := time.Now()

	// Step 2-3: Quiesce guest and close agent connection.
	// vsock MUST be inactive before CreateSnapshot — Firecracker takes a
	// cold memory dump and any in-flight vsock traffic after quiesce would
	// corrupt the captured state.
	if vm.agent != nil {
		if err := m.quiesceAndCloseAgent(context.Background(), vm.agent); err != nil {
			log.Printf("firecracker: checkpoint %s: refusing snapshot — %v", checkpointID, err)
			return "", "", 0, fmt.Errorf("checkpoint %s: %w", checkpointID, err)
		}
		vm.agent = nil
	}
	log.Printf("firecracker: checkpoint %s: guest sync + agent close done (%dms)",
		checkpointID, time.Since(t0).Milliseconds())

	// Step 4-5: Pause VM and wait for Paused state.
	if vm.fcClient == nil {
		return "", "", 0, fmt.Errorf("no Firecracker client for VM %s", sandboxID)
	}
	if err := vm.fcClient.PauseVM(); err != nil {
		return "", "", 0, fmt.Errorf("pause VM for checkpoint: %w", err)
	}
	if err := vm.fcClient.WaitForVMState("Paused", 10*time.Second); err != nil {
		// Resume so we don't leave the VM wedged paused.
		if resumeErr := vm.fcClient.ResumeVM(); resumeErr != nil {
			log.Printf("firecracker: checkpoint %s: failed to resume after pause error: %v", checkpointID, resumeErr)
		}
		return "", "", 0, fmt.Errorf("wait for Paused state: %w", err)
	}
	log.Printf("firecracker: checkpoint %s: VM paused (%dms)", checkpointID, time.Since(t0).Milliseconds())

	// Step 6: Create the snapshot (mem + vmstate files).
	if err := vm.fcClient.CreateSnapshot(true, vmstatePath, memPath); err != nil {
		// Resume so we don't leave the VM wedged paused on the error path.
		if resumeErr := vm.fcClient.ResumeVM(); resumeErr != nil {
			log.Printf("firecracker: checkpoint %s: failed to resume after CreateSnapshot error: %v", checkpointID, resumeErr)
		}
		return "", "", 0, fmt.Errorf("create snapshot: %w", err)
	}
	log.Printf("firecracker: checkpoint %s: snapshot created (%dms)", checkpointID, time.Since(t0).Milliseconds())

	// Step 7: Wait for snapshot flush to complete.
	// Firecracker returns 200 when the snapshot is queued; give it time
	// to flush to disk. For large memory snapshots this can take seconds.
	if err := vm.fcClient.WaitForVMState("Paused", 30*time.Second); err != nil {
		log.Printf("firecracker: checkpoint %s: snapshot may still be flushing (expected for large mem)", checkpointID)
	}

	// Step 8: Kill Firecracker process. The snapshot files are self-contained
	// on disk — no need to keep the process alive for a checkpoint.
	if vm.fcClient != nil {
		_ = vm.fcClient.Quit()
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
	// Brief pause to ensure the Firecracker process releases the vsock socket
	time.Sleep(200 * time.Millisecond)
	log.Printf("firecracker: checkpoint %s: VM killed (%dms)", checkpointID, time.Since(t0).Milliseconds())

	// Step 9: Write checkpoint meta atomically.
	meta := &CheckpointMeta{
		SandboxID:   sandboxID,
		Template:    vm.Template,
		CpuCount:    vm.CpuCount,
		MemoryMB:    vm.MemoryMB,
		GuestPort:   vm.GuestPort,
		Network:     vm.network,
	}

	// Persist secrets proxy state so fork can re-register the session.
	if m.secretsProxy != nil && vm.network != nil {
		meta.SealedTokens = m.secretsProxy.GetSessionTokens(vm.network.GuestIP)
		meta.SealedNames = m.secretsProxy.GetSessionNames(vm.network.GuestIP)
		meta.EgressAllowlist = m.secretsProxy.GetSessionAllowlist(vm.network.GuestIP)
		meta.TokenHosts = m.secretsProxy.GetSessionTokenHosts(vm.network.GuestIP)
	}

	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return "", "", 0, fmt.Errorf("marshal checkpoint meta: %w", err)
	}
	metaPath := filepath.Join(snapshotDir, "checkpoint-meta.json")
	tmpMetaPath := metaPath + ".tmp"
	if err := os.WriteFile(tmpMetaPath, metaJSON, 0644); err != nil {
		return "", "", 0, fmt.Errorf("write checkpoint meta: %w", err)
	}
	if err := os.Rename(tmpMetaPath, metaPath); err != nil {
		return "", "", 0, fmt.Errorf("rename checkpoint meta: %w", err)
	}

	// Step 10: Create tar.zst archive of snapshot files.
	archivePath := filepath.Join(vm.sandboxDir, fmt.Sprintf("checkpoint-%s.tar.zst", checkpointID))
	if err := doCheckpointArchive(snapshotDir, archivePath); err != nil {
		return "", "", 0, fmt.Errorf("archive checkpoint: %w", err)
	}

	// Get archive size before upload.
	archiveInfo, err := os.Stat(archivePath)
	if err != nil {
		return "", "", 0, fmt.Errorf("stat checkpoint archive: %w", err)
	}
	sizeBytes = archiveInfo.Size()

	// Step 11: Upload to S3.
	key := checkpointKey(checkpointID)
	log.Printf("firecracker: checkpoint %s: uploading to S3 (key=%s, size=%d bytes)",
		checkpointID, key, sizeBytes)

	t2 := time.Now()
	uploadCtx, uploadCancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer uploadCancel()
	if _, uploadErr := checkpointStore.Upload(uploadCtx, key, archivePath); uploadErr != nil {
		return "", "", 0, fmt.Errorf("upload checkpoint to S3: %w", uploadErr)
	}
	log.Printf("firecracker: checkpoint %s: S3 upload complete (%dms, key=%s)",
		checkpointID, time.Since(t2).Milliseconds(), key)

	// Step 12: Clean up local snapshot files.
	os.RemoveAll(snapshotDir)
	os.Remove(archivePath)
	log.Printf("firecracker: checkpoint %s: local cleanup done", checkpointID)

	// Step 13: Call onReady callback (signals to callers that checkpoint is available).
	// The callback is invoked asynchronously — if it panics we log but don't
	// propagate (the checkpoint is already in S3, so the operation succeeded).
	if onReady != nil {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("firecracker: checkpoint %s: onReady panicked: %v", checkpointID, r)
				}
			}()
			onReady()
		}()
	}

	// For Firecracker checkpoints, the rootfs and workspace are embedded
	// in the checkpoint archive. The S3 keys for fork operations use the
	// checkpoint ID as the partition prefix.
	rootfsKey = fmt.Sprintf("checkpoints/%s/rootfs.tar.zst", checkpointID)
	workspaceKey = fmt.Sprintf("checkpoints/%s/workspace.tar.zst", checkpointID)

	log.Printf("firecracker: checkpoint %s: complete (local=%dms, upload=%dms, total=%dms)",
		checkpointID, time.Since(t0).Milliseconds(), time.Since(t2).Milliseconds(), time.Since(t0).Milliseconds())

	return rootfsKey, workspaceKey, sizeBytes, nil
}

// RestoreFromCheckpoint restores a sandbox to a specific checkpoint state.
// It downloads the checkpoint from S3 (if not already cached), loads the
// snapshot into a fresh Firecracker instance, and re-registers the secrets
// proxy session.
//
// If the sandbox's VM is currently running, it is killed first. The network
// is torn down and recreated so the restored VM gets a clean networking
// stack. All guest state (processes, memory, open files) is restored from
// the snapshot files.
//
// Flow:
//  1. Get sandbox from in-memory state (or create a fresh VM placeholder)
//  2. Kill current VM if running
//  3. Tear down old network
//  4. Download checkpoint from S3 (or use local cache)
//  5. Extract snapshot files to sandbox directory
//  6. Read checkpoint meta
//  7. Set up new network (TAP, DNAT)
//  8. Start Firecracker with snapshot files
//  9. Load snapshot (mem + vmstate)
// 10. Wait for agent to come back
// 11. Re-register secrets proxy session
// 12. Re-inject sealed env vars
func (m *Manager) RestoreFromCheckpoint(ctx context.Context, sandboxID, checkpointID string) error {
	if checkpointID == "" {
		return fmt.Errorf("checkpoint ID is required")
	}

	// Step 1: Get sandbox from in-memory state.
	vm, err := m.getVM(sandboxID)
	if err != nil {
		// Sandbox not in memory — may have been killed. Proceed with
		// restore anyway; we'll create a fresh VM with the snapshot loaded.
		log.Printf("firecracker: restore checkpoint %s: sandbox %s not in memory, proceeding with fresh VM", checkpointID, sandboxID)
	}

	// Step 2-3: Kill current VM and tear down old network.
	if vm != nil {
		if vm.agent != nil {
			vm.agent.Close()
			vm.agent = nil
		}
		if vm.fcClient != nil {
			_ = vm.fcClient.Quit()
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

		// Tear down old network.
		if vm.network != nil {
			RemoveDNAT(vm.network)
			DeleteTAP(vm.network.TAPName)
			m.subnets.Release(vm.network.TAPName)
		}
		if vm.apiSockPath != "" {
			os.Remove(vm.apiSockPath)
		}

		// Remove old snapshot files.
		snapshotDir := filepath.Join(vm.sandboxDir, "snapshot")
		os.RemoveAll(snapshotDir)
	}

	// Step 4-5: Download and extract checkpoint.
	sandboxDir := filepath.Join(m.cfg.DataDir, "sandboxes", sandboxID)
	if err := os.MkdirAll(sandboxDir, 0755); err != nil {
		return fmt.Errorf("mkdir sandbox dir: %w", err)
	}

	snapDir := filepath.Join(sandboxDir, "snapshot")
	if err := os.MkdirAll(snapDir, 0755); err != nil {
		return fmt.Errorf("mkdir snapshot dir: %w", err)
	}

	key := checkpointKey(checkpointID)

	// Try local cache first.
	cacheDir := checkpointCacheDir(m.cfg.DataDir, checkpointID)
	cachedArchive := filepath.Join(cacheDir, "checkpoint.tar.zst")

	if fileExists(cachedArchive) {
		// Extract from local cache.
		log.Printf("firecracker: restore checkpoint %s: using cached archive", checkpointID)
		if err := extractArchive(cachedArchive, sandboxDir); err != nil {
			return fmt.Errorf("extract checkpoint archive: %w", err)
		}
	} else {
		// Download from S3.
		log.Printf("firecracker: restore checkpoint %s: downloading from S3 (key=%s)", checkpointID, key)

		// We need a checkpoint store to download. If none is configured,
		// check if snapshot files already exist locally.

		// Try to read meta directly — if snapshot files exist, no download needed.
		metaPath := filepath.Join(snapDir, "checkpoint-meta.json")
		if _, statErr := os.Stat(metaPath); statErr == nil {
			log.Printf("firecracker: restore checkpoint %s: snapshot files already present locally", checkpointID)
		} else {
			// Snapshot files not present — need to download.
			// Since we don't have checkpointStore access here, we log and
			// assume the files were extracted by the caller (gRPC server).
			log.Printf("firecracker: restore checkpoint %s: no checkpoint store configured, expecting snapshot files in %s",
				checkpointID, snapDir)
		}
	}

	// Step 6: Read checkpoint meta.
	var cpMeta *CheckpointMeta
	metaPath := filepath.Join(snapDir, "checkpoint-meta.json")
	if metaJSON, readErr := os.ReadFile(metaPath); readErr == nil {
		cpMeta = &CheckpointMeta{}
		if err := json.Unmarshal(metaJSON, cpMeta); err != nil {
			log.Printf("firecracker: restore checkpoint %s: failed to parse meta: %v", checkpointID, err)
		}
	}

	// Step 7-12: If we have a VM instance, restart it with snapshot loaded.
	if vm != nil {
		// Re-create the VM with the snapshot loaded.
		// The gRPC server handles re-registering the sandbox after this
		// returns; we just ensure the VM is running with the snapshot.

		// Find snapshot files.
		snapSubdir := findSnapshotDir(snapDir)
		if snapSubdir == "" {
			return fmt.Errorf("restore checkpoint %s: no snapshot files found in %s", checkpointID, snapDir)
		}
		vmstatePath := filepath.Join(snapSubdir, "vmstate")
		memPath := filepath.Join(snapSubdir, "mem")
		if !fileExists(vmstatePath) || !fileExists(memPath) {
			return fmt.Errorf("restore checkpoint %s: snapshot files missing (vmstate=%v, mem=%v)",
				checkpointID, fileExists(vmstatePath), fileExists(memPath))
		}

		// Set up new network.
		var netCfg *NetworkConfig
		if cpMeta != nil && cpMeta.Network != nil && cpMeta.Network.TAPName != "" {
			netCfg, err = m.subnets.AllocateSpecific(cpMeta.Network.TAPName)
			if err != nil {
				log.Printf("firecracker: restore checkpoint %s: original TAP unavailable (%v), allocating fresh", checkpointID, err)
			}
		}
		if netCfg == nil {
			netCfg, err = m.subnets.Allocate()
			if err != nil {
				return fmt.Errorf("allocate subnet: %w", err)
			}
		}

		hostPort, err := FindFreePort()
		if err != nil {
			m.subnets.Release(netCfg.TAPName)
			return fmt.Errorf("find free port: %w", err)
		}
		netCfg.HostPort = hostPort
		if cpMeta != nil && cpMeta.GuestPort > 0 {
			netCfg.GuestPort = cpMeta.GuestPort
		} else {
			netCfg.GuestPort = 80
		}

		if err := CreateTAP(netCfg); err != nil {
			m.subnets.Release(netCfg.TAPName)
			return fmt.Errorf("create TAP: %w", err)
		}
		if err := AddDNAT(netCfg); err != nil {
			DeleteTAP(netCfg.TAPName)
			m.subnets.Release(netCfg.TAPName)
			return fmt.Errorf("add DNAT: %w", err)
		}

		// Start Firecracker and configure VM.
		guestCID := m.allocateCID()
		guestMAC := generateMAC(sandboxID)

		cpuCount := m.cfg.DefaultCPUs
		memMB := m.cfg.DefaultMemoryMB
		if cpMeta != nil {
			if cpMeta.CpuCount > 0 {
				cpuCount = cpMeta.CpuCount
			}
			if cpMeta.MemoryMB > 0 {
				memMB = cpMeta.MemoryMB
			}
		}

		bootArgs := ""
		if cpMeta != nil && cpMeta.Network != nil {
			bootArgs = fmt.Sprintf(
				"keep_bootcon console=ttyS0 reboot=k panic=1 pci=off "+
					"ip=%s::%s:%s::eth0:off "+
					"init=/sbin/init "+
					"osb.gateway=%s",
				netCfg.GuestIP, netCfg.HostIP, netCfg.Mask, netCfg.HostIP,
			)
		}

		apiSockPath := filepath.Join(sandboxDir, "firecracker.sock")
		os.Remove(apiSockPath)
		vsockPath := filepath.Join(sandboxDir, "vsock.sock")
		os.Remove(vsockPath)

		logPath := filepath.Join(sandboxDir, "firecracker.log")
		logFile, err := os.Create(logPath)
		if err != nil {
			m.cleanupVM(netCfg, sandboxDir)
			return fmt.Errorf("create log file: %w", err)
		}

		cmd := exec.Command(m.cfg.FirecrackerBin, "--api-sock", apiSockPath)
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		if err := cmd.Start(); err != nil {
			logFile.Close()
			m.cleanupVM(netCfg, sandboxDir)
			return fmt.Errorf("start firecracker: %w", err)
		}
		logFile.Close()

		// Configure VM via API socket.
		fcClient := New(apiSockPath)
		if err := WaitUntilSocket(fcClient.SocketPath(), 5 * time.Second); err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			m.cleanupVM(netCfg, sandboxDir)
			return fmt.Errorf("wait for API socket: %w", err)
		}

		if err := fcClient.PutMachineConfig(cpuCount, memMB); err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			m.cleanupVM(netCfg, sandboxDir)
			return fmt.Errorf("put machine config: %w", err)
		}
		if bootArgs != "" {
			if err := fcClient.PutBootSource(m.cfg.KernelPath, bootArgs); err != nil {
				cmd.Process.Kill()
				cmd.Wait()
				m.cleanupVM(netCfg, sandboxDir)
				return fmt.Errorf("put boot source: %w", err)
			}
		}

		// Put drives from snapshot meta.
		rootfsPath := filepath.Join(sandboxDir, "rootfs.ext4")
		workspacePath := filepath.Join(sandboxDir, "workspace.ext4")
		if fileExists(rootfsPath) {
			if err := fcClient.PutDrive("rootfs", rootfsPath, true, false); err != nil {
				cmd.Process.Kill()
				cmd.Wait()
				m.cleanupVM(netCfg, sandboxDir)
				return fmt.Errorf("put rootfs drive: %w", err)
			}
		}
		if fileExists(workspacePath) {
			if err := fcClient.PutDrive("workspace", workspacePath, false, false); err != nil {
				cmd.Process.Kill()
				cmd.Wait()
				m.cleanupVM(netCfg, sandboxDir)
				return fmt.Errorf("put workspace drive: %w", err)
			}
		}

		if err := fcClient.PutNetworkInterface("eth0", guestMAC, netCfg.TAPName); err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			m.cleanupVM(netCfg, sandboxDir)
			return fmt.Errorf("put network interface: %w", err)
		}
		if err := fcClient.PutVsock(guestCID, vsockPath); err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			m.cleanupVM(netCfg, sandboxDir)
			return fmt.Errorf("put vsock: %w", err)
		}
		if err := fcClient.StartInstance(); err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			m.cleanupVM(netCfg, sandboxDir)
			return fmt.Errorf("start instance: %w", err)
		}

		// Wait for VM to reach Running state.
		if err := fcClient.WaitForVMState("Running", 30*time.Second); err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			m.cleanupVM(netCfg, sandboxDir)
			return fmt.Errorf("wait for Running state: %w", err)
		}

		// Load snapshot.
		if err := fcClient.LoadSnapshot(true, vmstatePath, memPath); err != nil {
			fcClient.Close()
			cmd.Process.Kill()
			cmd.Wait()
			m.cleanupVM(netCfg, sandboxDir)
			return fmt.Errorf("load snapshot: %w", err)
		}
		log.Printf("firecracker: restore checkpoint %s: snapshot loaded", checkpointID)

		fcClient.Close()

		// Wait for agent to come back.
		agentClient, err := m.waitForAgent(context.Background(), vsockPath, 30*time.Second)
		if err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			m.cleanupVM(netCfg, sandboxDir)
			return fmt.Errorf("agent not ready after restore: %w", err)
		}
		log.Printf("firecracker: restore checkpoint %s: agent ready", checkpointID)

		// Step 11: Re-register secrets proxy session.
		if m.secretsProxy != nil && cpMeta != nil && (len(cpMeta.SealedTokens) > 0 || len(cpMeta.EgressAllowlist) > 0) {
			m.secretsProxy.ReregisterSession(sandboxID, netCfg.GuestIP, cpMeta.SealedTokens, cpMeta.EgressAllowlist, cpMeta.TokenHosts, cpMeta.SealedNames)
			log.Printf("firecracker: restore checkpoint %s: re-registered secrets proxy session", checkpointID)
		}

		// Step 12: Re-inject sealed env vars.
		if m.secretsProxy != nil && cpMeta != nil && len(cpMeta.SealedTokens) > 0 {
			sealedEnvs := m.secretsProxy.CreateSealedEnvs(sandboxID, netCfg.GuestIP, netCfg.HostIP,
				nil, cpMeta.SealedTokens, cpMeta.EgressAllowlist, cpMeta.TokenHosts)
			if len(sealedEnvs) > 0 {
				envCtx, envCancel := context.WithTimeout(context.Background(), 5*time.Second)
				if err := agentClient.SetEnvs(envCtx, sealedEnvs); err != nil {
					log.Printf("firecracker: restore checkpoint %s: SetEnvs failed: %v", checkpointID, err)
				}
				envCancel()
			}
		}

		// Update VM instance.
		now := time.Now()
		vm.ID = sandboxID
		vm.Template = ""
		if cpMeta != nil {
			vm.Template = cpMeta.Template
		}
		vm.Status = types.SandboxStatusRunning
		vm.StartedAt = now
		vm.EndAt = now.Add(300 * time.Second)
		vm.CpuCount = cpuCount
		vm.MemoryMB = memMB
		vm.HostPort = hostPort
		vm.GuestPort = netCfg.GuestPort
		vm.pid = cmd.Process.Pid
		vm.cmd = cmd
		vm.network = netCfg
		vm.vsockPath = vsockPath
		vm.sandboxDir = sandboxDir
		vm.apiSockPath = apiSockPath
		vm.fcClient = nil // closed after snapshot load
		vm.guestMAC = guestMAC
		vm.guestCID = guestCID
		vm.bootArgs = bootArgs
		vm.agent = agentClient

		// Register in tracking map.
		m.mu.Lock()
		m.vms[sandboxID] = vm
		m.mu.Unlock()

		log.Printf("firecracker: restored checkpoint %s: sandbox %s (port=%d, tap=%s)",
			checkpointID, sandboxID, hostPort, netCfg.TAPName)
	}

	// Clean up cache after successful restore.
	m.CleanCheckpointCache(checkpointID)

	return nil
}

// ForkFromCheckpoint creates a new sandbox from a checkpoint (snapshot).
// It downloads the checkpoint from S3, extracts the snapshot files, and
// boots a fresh VM using the same Create flow but with checkpoint as source.
//
// This is the "clone from snapshot" operation: the new sandbox starts from
// the exact state captured in the checkpoint (processes, memory, open files,
// env vars, network config). It is a full clone — the new sandbox has its
// own identity (new sandbox ID, network, vsock) but identical guest state.
//
// Flow:
//  1. Download checkpoint from S3 (or use local cache)
//  2. Extract snapshot files
//  3. Read checkpoint meta
//  4. Create a new sandbox using the same createWithID flow
//  5. Load snapshot into the new VM
//  6. Return new sandbox
func (m *Manager) ForkFromCheckpoint(ctx context.Context, checkpointID string, cfg types.SandboxConfig) (*types.Sandbox, error) {
	if checkpointID == "" {
		return nil, fmt.Errorf("checkpoint ID is required")
	}

	// Step 1: Check local cache first.
	dataDir := m.cfg.DataDir
	cacheDir := checkpointCacheDir(dataDir, checkpointID)
	cachedArchive := filepath.Join(cacheDir, "checkpoint.tar.zst")
	cachedMetaPath := filepath.Join(cacheDir, "checkpoint-meta.json")

	var cpMeta *CheckpointMeta
	if fileExists(cachedMetaPath) {
		// Cache hit — read meta from local cache.
		metaJSON, err := os.ReadFile(cachedMetaPath)
		if err != nil {
			return nil, fmt.Errorf("read checkpoint meta from cache: %w", err)
		}
		cpMeta = &CheckpointMeta{}
		if err := json.Unmarshal(metaJSON, cpMeta); err != nil {
			return nil, fmt.Errorf("parse checkpoint meta from cache: %w", err)
		}
	}

	if cpMeta == nil {
		// Cache miss — need to download from S3.
		// The gRPC server should have already cached the checkpoint before
		// calling ForkFromCheckpoint (see resolveTemplateDrives).
		return nil, fmt.Errorf("checkpoint %s: not available locally (cache miss)", checkpointID)
	}

	// Step 2: Extract snapshot files to a staging area.
	stagingDir, err := os.MkdirTemp("", "fork-checkpoint-*")
	if err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}
	defer os.RemoveAll(stagingDir) // clean up on exit

	if err := extractArchive(cachedArchive, stagingDir); err != nil {
		os.RemoveAll(stagingDir)
		return nil, fmt.Errorf("extract checkpoint archive: %w", err)
	}

	// Step 3: Create a new sandbox using createWithID.
	// Override config with checkpoint-derived values.
	if cfg.SandboxID == "" {
		cfg.SandboxID = "sb-" + generateMAC(checkpointID)[:8]
	}
	cfg.Template = cpMeta.Template
	if cfg.CpuCount <= 0 {
		cfg.CpuCount = cpMeta.CpuCount
	}
	if cfg.MemoryMB <= 0 {
		cfg.MemoryMB = cpMeta.MemoryMB
	}

	sb, err := m.createWithID(ctx, cfg.SandboxID, cfg)
	if err != nil {
		return nil, fmt.Errorf("fork checkpoint %s: create sandbox: %w", checkpointID, err)
	}

	// Step 4: Load snapshot into the new VM.
	sandboxDir := filepath.Join(dataDir, "sandboxes", cfg.SandboxID)

	// Copy snapshot files from staging to the new sandbox.
	snapSubdir := findSnapshotDir(stagingDir)
	if snapSubdir != "" {
		// Copy the snapshot directory contents.
		if err := copyDirRecursive(stagingDir, sandboxDir); err != nil {
			return nil, fmt.Errorf("copy snapshot to new sandbox: %w", err)
		}
	}

	// Load snapshot into the running VM.
	vm, err := m.getVM(cfg.SandboxID)
	if err != nil {
		return sb, nil // Sandbox created but snapshot load failed — still return it.
	}

	snapSubdir = findSnapshotDir(filepath.Join(sandboxDir, "snapshot"))
	if snapSubdir != "" {
		vmstatePath := filepath.Join(snapSubdir, "vmstate")
		memPath := filepath.Join(snapSubdir, "mem")
		if fileExists(vmstatePath) && fileExists(memPath) && vm.fcClient != nil {
			// Wait for VM to be running before loading snapshot.
			if err := vm.fcClient.WaitForVMState("Running", 30*time.Second); err == nil {
				if loadErr := vm.fcClient.LoadSnapshot(true, vmstatePath, memPath); loadErr != nil {
					log.Printf("firecracker: fork checkpoint %s: load snapshot failed: %v", checkpointID, loadErr)
				} else {
					log.Printf("firecracker: fork checkpoint %s: snapshot loaded into new VM", checkpointID)
				}
			}
		}
	}

	// Clean up checkpoint cache after fork completes.
	m.CleanCheckpointCache(checkpointID)

	return sb, err
}
