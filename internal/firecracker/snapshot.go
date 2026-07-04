package firecracker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/opensandbox/opensandbox/internal/sandbox"
	"github.com/opensandbox/opensandbox/internal/storage"
	"github.com/opensandbox/opensandbox/pkg/types"
)

// SnapshotMeta holds metadata persisted alongside snapshot files.
// It records the VM configuration and secret-proxy state so that wake can
// reconstruct the full networking + proxy setup without the DB.
type SnapshotMeta struct {
	SandboxID     string            `json:"sandboxId"`
	Network       *NetworkConfig    `json:"network"`
	GuestCID      uint32            `json:"guestCID"`
	GuestMAC      string            `json:"guestMAC"`
	BootArgs      string            `json:"bootArgs"`
	RootfsPath    string            `json:"rootfsPath"`
	WorkspacePath string            `json:"workspacePath"`
	CpuCount      int               `json:"cpuCount"`
	MemoryMB      int               `json:"memoryMB"`
	BaseMemoryMB  int               `json:"baseMemoryMB,omitempty"`
	Template      string            `json:"template"`
	GuestPort     int               `json:"guestPort"`
	GoldenVersion string            `json:"goldenVersion,omitempty"`
	SnapshotedAt  time.Time         `json:"snapshotedAt,omitempty"`
	SealedTokens  map[string]string `json:"sealedTokens,omitempty"`
	// SealedNames is the env-var-name -> sealed-token index. Persisted alongside
	// SealedTokens so secret-store refresh-by-name (UpdateSecretValue) keeps
	// working after a wake or migration handoff.
	SealedNames     map[string]string   `json:"sealedNames,omitempty"`
	EgressAllowlist []string            `json:"egressAllowlist,omitempty"`
	TokenHosts      map[string][]string `json:"tokenHosts,omitempty"`
}

// goldenDir returns the path to the pre-booted golden snapshot for the given
// template. Stored at {DataDir}/golden-snapshot/{template}/ with rootfs.ext4,
// workspace.ext4, mem, vmstate, and snapshot-meta.json.
func goldenDir(dataDir, template string) string {
	return filepath.Join(dataDir, "golden-snapshot", template)
}

// snapDir returns the snapshot subdirectory path for a sandbox.
// Pattern: {sandboxDir}/snapshot/{snapID}/
// The unique ID is snap-{sandboxID}-{unixNano} to avoid collisions in
// back-to-back hibernate cycles on the same sandbox.
func snapDir(sandboxDir string, vmID string) string {
	snapID := fmt.Sprintf("snap-%s-%d", vmID, time.Now().UnixNano())
	return filepath.Join(sandboxDir, "snapshot", snapID)
}

// memFile returns the path to the memory snapshot file inside a snapshot dir.
func memFile(snapDir string) string {
	return filepath.Join(snapDir, "mem")
}

// vmstateFile returns the path to the vmstate (device state) file inside a snapshot dir.
func vmstateFile(snapDir string) string {
	return filepath.Join(snapDir, "vmstate")
}

// metaFile returns the path to snapshot-meta.json inside a snapshot dir.
func metaFile(snapDir string) string {
	return filepath.Join(snapDir, "snapshot-meta.json")
}

// dirExists returns true if the given path exists and is a directory.
func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// quiesceAndCloseAgent flushes filesystem buffers inside the VM and closes the
// gRPC connection over vsock. Firecracker requires vsock to be inactive before
// a snapshot — unlike QEMU which uses savevm via QMP where the agent stays
// alive. Closing the gRPC connection ensures no in-flight writes land in the
// guest's page cache after we capture state.
//
// If quiesce fails (agent unresponsive), DO NOT proceed to CreateSnapshot: the
// captured mem/vmstate would carry un-synced page cache + pending EXT4 journal
// entries and become unbootable on the next cold-mount. Bubble the error up so
// the API caller gets a clear refusal instead of a silently-corrupted sandbox.
func (m *Manager) quiesceAndCloseAgent(ctx context.Context, agent *AgentClient) error {
	if agent == nil {
		return fmt.Errorf("no agent connection")
	}

	// Step 1: SyncFS — flush all pending writes to the block device so the
	// snapshot reflects a consistent disk state. This must happen BEFORE we
	// close the connection, otherwise any writes in-flight will be lost.
	syncCtx, syncCancel := context.WithTimeout(ctx, 10*time.Second)
	defer syncCancel()
	if err := agent.SyncFS(syncCtx); err != nil {
		return fmt.Errorf("syncfs: %w", err)
	}

	// Step 2: Close the gRPC connection. The vsock must be inactive before
	// CreateSnapshot — Firecracker snapshots the entire guest memory, and any
	// in-flight vsock writes after this point would corrupt the captured state.
	agent.Close()
	return nil
}

// doHibernate pauses a running VM, takes a Firecracker snapshot (mem + vmstate),
// and kicks off an async S3 upload.
//
// Unlike QEMU's savevm (which captures state into qcow2 overlays), Firecracker
// snapshots produce two separate files: `mem` (full guest memory dump) and
// `vmstate` (device state including vsock, network, and block device state).
// These are portable across workers — no qcow2 rebase needed.
//
// Flow:
//  1. SyncFS via agent (flush disk buffers — agent stays alive)
//  2. Close gRPC connection to agent (vsock must be inactive for snapshot)
//  3. Pause VM via fcClient.PauseVM()
//  4. Wait for paused state via fcClient.WaitForVMState("Paused")
//  5. Create snapshot via fcClient.CreateSnapshot(true, memPath, vmstatePath)
//  6. Wait for snapshot complete
//  7. Kill Firecracker process
//  8. Write snapshot-meta.json atomically
//  9. Clean up network (RemoveDNAT, DeleteTAP, Release subnet)
//
// 10. Clean up API socket
// 11. Async upload to S3 via checkpointStore
// 12. Return HibernateResult with key and size
func (m *Manager) doHibernate(ctx context.Context, vm *VMInstance, checkpointStore *storage.CheckpointStore) (*sandbox.HibernateResult, error) {
	t0 := time.Now()

	snapshotDir := snapDir(vm.sandboxDir, vm.ID)
	if err := os.MkdirAll(snapshotDir, 0755); err != nil {
		return nil, fmt.Errorf("mkdir snapshot dir: %w", err)
	}
	memPath := memFile(snapshotDir)
	vmstatePath := vmstateFile(snapshotDir)

	// Step 1-2: Quiesce guest and close agent connection.
	// vsock MUST be inactive before CreateSnapshot — Firecracker takes a
	// cold memory dump and any in-flight vsock traffic after quiesce would
	// corrupt the captured state.
	if vm.agent != nil {
		if err := m.quiesceAndCloseAgent(context.Background(), vm.agent); err != nil {
			log.Printf("firecracker: hibernate %s: refusing snapshot — %v", vm.ID, err)
			return nil, fmt.Errorf("hibernate %s: %w", vm.ID, err)
		}
		vm.agent = nil
	}
	log.Printf("firecracker: hibernate %s: guest sync + agent close done (%dms)",
		vm.ID, time.Since(t0).Milliseconds())

	// Step 3: Pause the VM. Firecracker requires the VM to be paused before
	// taking a snapshot. Unlike QEMU's savevm (which pauses internally), we
	// explicitly pause first to avoid a race where in-flight virtio-blk writes
	// land after SyncFS but before the memory dump starts.
	if vm.fcClient == nil {
		return nil, fmt.Errorf("no Firecracker client for VM %s", vm.ID)
	}
	if err := vm.fcClient.PauseVM(); err != nil {
		return nil, fmt.Errorf("pause VM: %w", err)
	}

	// Step 4: Wait for paused state. This is important because PauseVM returns
	// immediately but the VMM may still be finishing the pause operation.
	if err := vm.fcClient.WaitForVMState("Paused", 10*time.Second); err != nil {
		return nil, fmt.Errorf("wait for Paused state: %w", err)
	}
	log.Printf("firecracker: hibernate %s: VM paused (%dms)", vm.ID, time.Since(t0).Milliseconds())

	// Step 5: Create the snapshot. This produces two files:
	//   - mem: full guest physical memory dump (size = allocated RAM)
	//   - vmstate: device state (vsock, network, block devices)
	if err := vm.fcClient.CreateSnapshot(true, vmstatePath, memPath); err != nil {
		// Resume so we don't leave the VM wedged paused on the error path.
		if contErr := vm.fcClient.ResumeVM(); contErr != nil {
			log.Printf("firecracker: hibernate %s: failed to resume after CreateSnapshot error: %v", vm.ID, contErr)
		}
		return nil, fmt.Errorf("create snapshot: %w", err)
	}
	log.Printf("firecracker: hibernate %s: snapshot created (%dms)",
		vm.ID, time.Since(t0).Milliseconds())

	// Step 6: Wait for snapshot to be fully written. The Firecracker API
	// returns 200 when the snapshot is queued for writing but may still be
	// flushing to disk. Give it up to 30s for large memory snapshots.
	if err := vm.fcClient.WaitForVMState("Paused", 30*time.Second); err != nil {
		log.Printf("firecracker: hibernate %s: snapshot may still be flushing (expected for large mem)", vm.ID)
	}

	// Step 7: Kill Firecracker process. The snapshot files are self-contained
	// on disk — no need to keep the process alive.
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

	// Step 8: Write snapshot metadata atomically.
	meta := &SnapshotMeta{
		SandboxID:     vm.ID,
		Network:       vm.network,
		GuestCID:      vm.guestCID,
		GuestMAC:      vm.guestMAC,
		BootArgs:      vm.bootArgs,
		CpuCount:      vm.CpuCount,
		MemoryMB:      vm.MemoryMB,
		Template:      vm.Template,
		GuestPort:     vm.GuestPort,
		GoldenVersion: "",
		SnapshotedAt:  time.Now(),
	}

	// Persist secrets proxy state so wake can re-register the session.
	// SealedTokens, SealedNames, EgressAllowlist, and TokenHosts are all
	// necessary for the proxy to re-establish its session on the restored VM.
	if m.secretsProxy != nil && vm.network != nil {
		meta.SealedTokens = m.secretsProxy.GetSessionTokens(vm.network.GuestIP)
		meta.SealedNames = m.secretsProxy.GetSessionNames(vm.network.GuestIP)
		meta.EgressAllowlist = m.secretsProxy.GetSessionAllowlist(vm.network.GuestIP)
		meta.TokenHosts = m.secretsProxy.GetSessionTokenHosts(vm.network.GuestIP)
	}

	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal snapshot meta: %w", err)
	}
	metaPath := metaFile(snapshotDir)
	// Atomic write: write to temp file then rename to avoid partial JSON on crash
	tmpMetaPath := metaPath + ".tmp"
	if err := os.WriteFile(tmpMetaPath, metaJSON, 0644); err != nil {
		return nil, fmt.Errorf("write snapshot meta: %w", err)
	}
	if err := os.Rename(tmpMetaPath, metaPath); err != nil {
		return nil, fmt.Errorf("rename snapshot meta: %w", err)
	}
	log.Printf("firecracker: hibernate %s: meta written", vm.ID)

	// Step 9: Clean up network resources. The snapshot is on disk; no need to
	// keep the TAP or DNAT rules.
	if vm.network != nil {
		RemoveDNAT(vm.network)
		DeleteTAP(vm.network.TAPName)
		m.subnets.Release(vm.network.TAPName)
	}

	// Step 10: Clean up API socket.
	if vm.apiSockPath != "" {
		os.Remove(vm.apiSockPath)
	}

	// Build checkpoint key and kick off async upload.
	// Each hibernation gets a unique checkpoint key to avoid collisions.
	epochSec := time.Now().Unix()
	checkpointKey := fmt.Sprintf("checkpoints/%s/%d.fc.tar.zst", vm.ID, epochSec)
	localElapsed := time.Since(t0)
	log.Printf("firecracker: hibernate %s: local snapshot complete (%dms), starting async S3 upload",
		vm.ID, localElapsed.Milliseconds())

	// Step 11: Async upload to S3. Firecracker snapshots are two flat files
	// (mem + vmstate) plus the meta JSON — no qcow2 rebase or archive staging
	// needed like QEMU. We tar.zst the snapshot dir directly for S3 upload.
	sandboxDir := vm.sandboxDir
	sandboxID := vm.ID

	archiveDir := filepath.Join(sandboxDir, fmt.Sprintf("archive-staging-%d", time.Now().UnixNano()))
	if err := os.MkdirAll(archiveDir, 0755); err != nil {
		return nil, fmt.Errorf("mkdir archive-staging: %w", err)
	}
	// Copy the snapshot dir contents to staging for tar
	snapshotStaging := filepath.Join(archiveDir, "snapshot")
	if err := copyDirRecursive(snapshotDir, snapshotStaging); err != nil {
		os.RemoveAll(archiveDir)
		return nil, fmt.Errorf("copy snapshot to staging: %w", err)
	}

	// Copy rootfs and workspace for cross-worker portability. Without these,
	// wake on a different worker can't reconstruct the VM (mem + vmstate
	// alone don't include the block device backing files).
	for _, driveFile := range []string{"rootfs.ext4", "workspace.ext4"} {
		src := filepath.Join(sandboxDir, driveFile)
		if !fileExists(src) {
			continue
		}
		dst := filepath.Join(archiveDir, driveFile)
		if err := copyFileReflink(src, dst); err != nil {
			os.RemoveAll(archiveDir)
			return nil, fmt.Errorf("copy %s for archive staging: %w", driveFile, err)
		}
	}

	// Signal channel for archive completion (unused — no external waiter).
	archiveDone := make(chan struct{})

	m.uploadWg.Add(1)
	go func() {
		defer m.uploadWg.Done()
		defer close(archiveDone)
		defer os.RemoveAll(archiveDir) // clean up staging copies when done

		var sizeBytes int64

		archivePath := filepath.Join(archiveDir, "checkpoint.tar.zst")

		// Archive from the staging copies. The snapshot dir contains the
		// portable mem + vmstate files; the rootfs/workspace copies make it
		// self-contained for cross-worker wake.
		if err := createArchive(archivePath, archiveDir, []string{
			"snapshot/snapshot-meta.json",
			"snapshot/mem",
			"snapshot/vmstate",
			"rootfs.ext4",
			"workspace.ext4",
		}); err != nil {
			log.Printf("firecracker: async archive failed for %s: %v", sandboxID, err)
			return
		}
		archiveInfo, err := os.Stat(archivePath)
		if err != nil {
			log.Printf("firecracker: async archive stat failed for %s: %v", sandboxID, err)
			return
		}
		sizeBytes = archiveInfo.Size()
		log.Printf("firecracker: hibernate %s: archive created (%dms, %.1f MB)",
			sandboxID, time.Since(t0).Milliseconds(), float64(sizeBytes)/(1024*1024))

		t2 := time.Now()
		uploadCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if _, err := checkpointStore.Upload(uploadCtx, checkpointKey, archivePath); err != nil {
			log.Printf("firecracker: async S3 upload failed for %s: %v", sandboxID, err)
			return
		}
		log.Printf("firecracker: hibernate %s: S3 upload complete (%dms, key=%s)",
			sandboxID, time.Since(t2).Milliseconds(), checkpointKey)
	}()

	return &sandbox.HibernateResult{
		SandboxID:      sandboxID,
		HibernationKey: checkpointKey,
		SizeBytes:      0, // actual size known only after async upload completes
	}, nil
}

// doWake restores a VM from a Firecracker snapshot (mem + vmstate files).
//
// Unlike QEMU wake (which loadvm's into a running qcow2-backed VM), Firecracker
// wake requires:
//   - Starting a fresh Firecracker instance with the same machine config
//   - Loading the snapshot into the new instance
//
// All guest state (processes, memory, network, vsock) is restored from the
// snapshot files. The rootfs and workspace are re-attached as block devices.
//
// Flow:
//  1. Download checkpoint from S3 (restore mem + vmstate + rootfs + workspace)
//  2. Read snapshot-meta.json
//  3. Set up network (TAP, DNAT) — prefer original TAP/subnet for stable IPs
//  4. Start Firecracker process with API socket
//  5. Configure VM (machine config, boot source, drives, network, vsock)
//  6. Start instance
//  7. Wait for VM to reach "Running" state
//  8. Load snapshot via fcClient.LoadSnapshot(true, vmstatePath, memPath)
//  9. Wait for "Resumed" state
//
// 10. Wait for agent to be ready over vsock
// 11. Re-register secrets proxy session if applicable
// 12. Re-inject sealed env vars
// 13. Register in vms map
func (m *Manager) doWake(ctx context.Context, sandboxID, checkpointKey string, checkpointStore *storage.CheckpointStore, timeout int) (*types.Sandbox, error) {
	sandboxDir := filepath.Join(m.cfg.DataDir, "sandboxes", sandboxID)
	snapshotDir := filepath.Join(sandboxDir, "snapshot")
	metaPath := metaFile(snapshotDir)

	t0 := time.Now()

	// Step 1: Ensure snapshot files are local.
	rootfsPath := filepath.Join(sandboxDir, "rootfs.ext4")
	rootfsExists := fileExists(rootfsPath)

	isLocalWorkspace := len(checkpointKey) > 0 && checkpointKey[:6] == "local:"

	if !rootfsExists {
		if isLocalWorkspace {
			log.Printf("firecracker: wake %s: local workspace recovery (no snapshot)", sandboxID)
			return m.coldBootLocal(ctx, sandboxID, timeout)
		}
		log.Printf("firecracker: wake %s: local files missing, downloading from S3 (key=%s)", sandboxID, checkpointKey)
		if err := os.MkdirAll(sandboxDir, 0755); err != nil {
			return nil, fmt.Errorf("mkdir sandbox dir: %w", err)
		}
		if err := os.MkdirAll(snapshotDir, 0755); err != nil {
			return nil, fmt.Errorf("mkdir snapshot dir: %w", err)
		}

		archiveData, err := checkpointStore.Download(ctx, checkpointKey)
		if err != nil {
			return nil, fmt.Errorf("download checkpoint: %w", err)
		}

		archivePath := filepath.Join(sandboxDir, "checkpoint.tar.zst")
		archiveFile, err := os.Create(archivePath)
		if err != nil {
			archiveData.Close()
			return nil, fmt.Errorf("create archive file: %w", err)
		}
		if _, err := io.Copy(archiveFile, archiveData); err != nil {
			archiveFile.Close()
			archiveData.Close()
			return nil, fmt.Errorf("write archive: %w", err)
		}
		archiveFile.Close()
		archiveData.Close()

		log.Printf("firecracker: wake %s: downloaded archive (%dms)", sandboxID, time.Since(t0).Milliseconds())
		if err := extractArchive(archivePath, sandboxDir); err != nil {
			return nil, fmt.Errorf("extract archive: %w", err)
		}
		os.Remove(archivePath)
		log.Printf("firecracker: wake %s: extracted (%dms total)", sandboxID, time.Since(t0).Milliseconds())
		rootfsPath = filepath.Join(sandboxDir, "rootfs.ext4")
	} else {
		log.Printf("firecracker: wake %s: local files found", sandboxID)
	}

	// Step 2: Read snapshot metadata.
	metaJSON, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, fmt.Errorf("read snapshot meta: %w", err)
	}
	var meta SnapshotMeta
	if err := json.Unmarshal(metaJSON, &meta); err != nil {
		return nil, fmt.Errorf("parse snapshot meta: %w", err)
	}

	workspacePath := filepath.Join(sandboxDir, "workspace.ext4")
	if !fileExists(workspacePath) {
		return nil, fmt.Errorf("workspace not found at %s", workspacePath)
	}

	// Step 3: Set up network. Prefer the original TAP/subnet so the gateway IP
	// remains stable across hibernate->wake cycles. The VM's HTTPS_PROXY env var
	// was baked at create time pointing at the original gateway IP. If wake
	// reallocates a fresh subnet, the env still points at the stale gateway
	// and every outbound HTTPS through the secrets proxy times out — silent
	// breakage of the entire proxy path for any sandbox with a secret store.
	//
	// Fall back to a fresh allocation if the original block was claimed by a
	// different sandbox while this one was hibernated.
	var netCfg *NetworkConfig
	if meta.Network != nil && meta.Network.TAPName != "" {
		netCfg, err = m.subnets.AllocateSpecific(meta.Network.TAPName)
		if err != nil {
			log.Printf("firecracker: wake %s: original TAP %q unavailable (%v) — falling back to fresh subnet; HTTPS_PROXY env will be stale, outbound HTTPS through proxy will fail until sandbox is recreated",
				sandboxID, meta.Network.TAPName, err)
		}
	}
	if netCfg == nil {
		netCfg, err = m.subnets.Allocate()
		if err != nil {
			return nil, fmt.Errorf("allocate subnet: %w", err)
		}
	}
	if err := CreateTAP(netCfg); err != nil {
		m.subnets.Release(netCfg.TAPName)
		return nil, fmt.Errorf("create TAP: %w", err)
	}

	hostPort, err := FindFreePort()
	if err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		return nil, fmt.Errorf("find free port: %w", err)
	}
	netCfg.HostPort = hostPort
	netCfg.GuestPort = meta.GuestPort
	if netCfg.GuestPort == 0 {
		netCfg.GuestPort = 80
	}

	if err := AddDNAT(netCfg); err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		return nil, fmt.Errorf("add DNAT: %w", err)
	}

	// Step 4-6: Start Firecracker with API socket and configure VM.
	// Configuration mirrors createWithID exactly — same machine config,
	// boot source, drives, network interface, and vsock. The only difference
	// is we load a snapshot afterward instead of booting from scratch.
	guestCID := m.allocateCID()
	guestMAC := generateMAC(sandboxID)
	bootArgs := meta.BootArgs
	if bootArgs == "" {
		// Reconstruct boot args from saved network config if missing.
		bootArgs = fmt.Sprintf(
			"keep_bootcon console=ttyS0 reboot=k panic=1 pci=off "+
				"ip=%s::%s:%s::eth0:off "+
				"init=/sbin/init "+
				"osb.gateway=%s",
			netCfg.GuestIP, netCfg.HostIP, netCfg.Mask, netCfg.HostIP,
		)
	}

	apiSockPath := filepath.Join(sandboxDir, "firecracker.sock")
	os.Remove(apiSockPath) // clean stale socket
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

	// Configure VM via API socket — same sequence as createWithID.
	fcClient := New(apiSockPath)
	if err := WaitUntilSocket(fcClient.SocketPath(), 5*time.Second); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("wait for API socket: %w", err)
	}

	if err := fcClient.PutMachineConfig(meta.CpuCount, meta.MemoryMB); err != nil {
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
	if err := fcClient.StartInstance(); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("start instance: %w", err)
	}
	log.Printf("firecracker: wake %s: VM started (loaded snapshot later)", sandboxID)

	// Step 7: Wait for VM to reach Running state before loading snapshot.
	if err := fcClient.WaitForVMState("Running", 30*time.Second); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("wait for Running state before snapshot load: %w", err)
	}

	// Step 8: Load the snapshot. Firecracker's LoadSnapshot with resume_vm=true
	// will:
	//   1. Pause the VM
	//   2. Load mem file into guest physical memory
	//   3. Load vmstate (restores device state)
	//   4. Resume the VM
	// This is a single atomic operation from the API perspective.
	snapParent := filepath.Join(sandboxDir, "snapshot")
	snapSubdir := findSnapshotDir(snapParent)

	if snapSubdir == "" {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("wake %s: no snapshot files found", sandboxID)
	}

	vmstatePath := filepath.Join(snapSubdir, "vmstate")
	memPath := filepath.Join(snapSubdir, "mem")

	if !fileExists(vmstatePath) || !fileExists(memPath) {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("wake %s: snapshot files missing (vmstate=%v, mem=%v)",
			sandboxID, fileExists(vmstatePath), fileExists(memPath))
	}

	if err := fcClient.LoadSnapshot(true, vmstatePath, memPath); err != nil {
		// loadvm failed — fall back to cold boot from local disks.
		log.Printf("firecracker: wake %s: load snapshot failed (%v), falling back to cold boot", sandboxID, err)
		fcClient.Close()
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return m.coldBootLocal(ctx, sandboxID, timeout)
	}

	// Step 9: Wait for Resumed state. Firecracker returns from LoadSnapshot
	// once the VM is resumed, but we verify via the API to be safe.
	if err := fcClient.WaitForVMState("Resumed", 10*time.Second); err != nil {
		log.Printf("firecracker: wake %s: did not reach Resumed state (%v), continuing anyway", sandboxID, err)
	}
	log.Printf("firecracker: wake %s: snapshot loaded + resumed (%dms)", sandboxID, time.Since(t0).Milliseconds())

	fcClient.Close()

	// Step 10: Wait for agent to come up over vsock. The guest's kernel boot
	// already happened during the initial StartInstance (step 7). Loading the
	// snapshot restores the exact kernel state from hibernate, so the agent
	// should be ready immediately — but we still wait for the vsock connection.
	agentClient, err := m.waitForAgent(context.Background(), vsockPath, 30*time.Second)
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("agent not ready after wake: %w", err)
	}
	log.Printf("firecracker: wake %s: agent ready (%dms)", sandboxID, time.Since(t0).Milliseconds())

	// Step 11: Re-register secrets proxy session from persisted tokens.
	// An allowlist alone is enough — without a session the proxy 407s every request.
	if m.secretsProxy != nil && (len(meta.SealedTokens) > 0 || len(meta.EgressAllowlist) > 0) {
		m.secretsProxy.ReregisterSession(sandboxID, netCfg.GuestIP, meta.SealedTokens, meta.EgressAllowlist, meta.TokenHosts, meta.SealedNames)
		log.Printf("firecracker: wake %s: re-registered secrets proxy session (%d tokens, %d allowlist, %d names)",
			sandboxID, len(meta.SealedTokens), len(meta.EgressAllowlist), len(meta.SealedNames))
	}

	// Step 12: Re-inject sealed env vars that survived the snapshot. The guest
	// OS preserves environment variables across hibernate/wake since they live
	// in the guest's memory (which is what we restore). However, the agent
	// connection is fresh, so we re-send the env vars to ensure the agent
	// process sees them.
	if m.secretsProxy != nil && len(meta.SealedTokens) > 0 {
		// The sealed env vars were injected via SetEnvs at Create time.
		// After wake, we re-inject them to ensure consistency.
		sealedEnvs := m.secretsProxy.CreateSealedEnvs(sandboxID, netCfg.GuestIP, netCfg.HostIP,
			nil, meta.SealedTokens, meta.EgressAllowlist, meta.TokenHosts)
		if len(sealedEnvs) > 0 {
			envCtx, envCancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := agentClient.SetEnvs(envCtx, sealedEnvs); err != nil {
				envCancel()
				log.Printf("firecracker: wake %s: SetEnvs failed: %v", sandboxID, err)
			} else {
				envCancel()
			}
		}
	}

	// Build the VM instance.
	now := time.Now()
	ttl := time.Duration(timeout) * time.Second
	if ttl <= 0 {
		ttl = 300 * time.Second
	}

	vm := &VMInstance{
		ID:           sandboxID,
		Template:     meta.Template,
		Status:       types.SandboxStatusRunning,
		StartedAt:    now,
		EndAt:        now.Add(ttl),
		CpuCount:     meta.CpuCount,
		MemoryMB:     meta.MemoryMB,
		HostPort:     hostPort,
		GuestPort:    meta.GuestPort,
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
		sealedTokens: meta.SealedTokens,
	}
	vm.agent = agentClient

	// Register VM in tracking map.
	m.mu.Lock()
	m.vms[sandboxID] = vm
	m.mu.Unlock()

	log.Printf("firecracker: woke VM %s (port=%d, tap=%s, mem=%dMB)",
		sandboxID, hostPort, netCfg.TAPName, meta.MemoryMB)
	return vmToSandbox(vm), nil
}

// findSnapshotDir locates the snapshot subdirectory under the given parent
// (which itself is the snapshot/ dir under a sandbox). The archive extraction
// from QEMU-style tar.zst puts snapshot-meta.json at snapshot/snapshot-meta.json,
// but Firecracker hibernate puts it at snapshot/{snapID}/snapshot-meta.json.
// We check both patterns.
func findSnapshotDir(snapParent string) string {
	// Pattern 1: Firecracker hibernate — snapshot/{snapID}/
	entries, err := os.ReadDir(snapParent)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		innerMeta := filepath.Join(snapParent, entry.Name(), "snapshot-meta.json")
		if fileExists(innerMeta) {
			return filepath.Join(snapParent, entry.Name())
		}
	}
	// Pattern 2: Direct snapshot/ dir with mem/vmstate (from cold recovery)
	if fileExists(filepath.Join(snapParent, "mem")) && fileExists(filepath.Join(snapParent, "vmstate")) {
		return snapParent
	}
	return ""
}

// coldBootLocal boots a fresh VM using existing rootfs.ext4 and workspace.ext4
// on disk. Used as a fallback when snapshot restore fails.
func (m *Manager) coldBootLocal(ctx context.Context, sandboxID string, timeout int) (*types.Sandbox, error) {
	log.Printf("firecracker: cold-boot-local %s: starting", sandboxID)
	return m.coldBootLocalInner(ctx, sandboxID, timeout)
}

func (m *Manager) coldBootLocalInner(ctx context.Context, sandboxID string, timeout int) (*types.Sandbox, error) {
	sandboxDir := filepath.Join(m.cfg.DataDir, "sandboxes", sandboxID)
	workspacePath := filepath.Join(sandboxDir, "workspace.ext4")
	rootfsPath := filepath.Join(sandboxDir, "rootfs.ext4")

	if !fileExists(workspacePath) {
		return nil, fmt.Errorf("workspace not found at %s", workspacePath)
	}

	// Resolve the sandbox config. sandbox-meta.json lives on the worker that
	// created the sandbox; on cross-worker recovery it may be absent. Fall back
	// to snapshot-meta.json which IS in the archive.
	var template, bootArgs string
	var cpus, memMB, guestPort int
	sbMetaPath := filepath.Join(sandboxDir, "sandbox-meta.json")
	if metaJSON, readErr := os.ReadFile(sbMetaPath); readErr == nil {
		var meta SandboxMeta
		if err := json.Unmarshal(metaJSON, &meta); err == nil {
			template = meta.Template
			cpus = meta.CpuCount
			memMB = meta.MemoryMB
			guestPort = meta.GuestPort
		}
	}
	if template == "" {
		// Try snapshot-meta.json as fallback.
		snapPath := filepath.Join(sandboxDir, "snapshot", "snapshot-meta.json")
		if snapJSON, snapErr := os.ReadFile(snapPath); snapErr == nil {
			var snap SnapshotMeta
			if err := json.Unmarshal(snapJSON, &snap); err == nil {
				template = snap.Template
				cpus = snap.CpuCount
				memMB = snap.MemoryMB
				guestPort = snap.GuestPort
			}
		}
	}
	if template == "" {
		template = "default"
	}
	if cpus <= 0 {
		cpus = m.cfg.DefaultCPUs
	}
	if memMB <= 0 {
		memMB = m.cfg.DefaultMemoryMB
	}
	if guestPort == 0 {
		guestPort = m.cfg.DefaultPort
	}

	if !fileExists(rootfsPath) {
		baseImage, err := ResolveBaseImage(m.cfg.ImagesDir, template)
		if err != nil {
			return nil, fmt.Errorf("resolve base image: %w", err)
		}
		if err := PrepareRootfs(baseImage, rootfsPath); err != nil {
			return nil, fmt.Errorf("prepare rootfs: %w", err)
		}
		log.Printf("firecracker: cold-boot-local %s: rootfs recreated from template %q", sandboxID, template)
	}

	netCfg, err := m.subnets.Allocate()
	if err != nil {
		return nil, fmt.Errorf("allocate subnet: %w", err)
	}
	if err := CreateTAP(netCfg); err != nil {
		m.subnets.Release(netCfg.TAPName)
		return nil, fmt.Errorf("create TAP: %w", err)
	}

	hostPort, err := FindFreePort()
	if err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		return nil, fmt.Errorf("find free port: %w", err)
	}
	netCfg.HostPort = hostPort
	netCfg.GuestPort = guestPort

	if err := AddDNAT(netCfg); err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		return nil, fmt.Errorf("add DNAT: %w", err)
	}

	guestCID := m.allocateCID()
	guestMAC := generateMAC(sandboxID)
	bootArgs = fmt.Sprintf(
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
	if err := fcClient.StartInstance(); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("start instance: %w", err)
	}

	now := time.Now()
	ttl := time.Duration(timeout) * time.Second
	if ttl <= 0 {
		ttl = 300 * time.Second
	}

	vm := &VMInstance{
		ID:          sandboxID,
		Template:    template,
		Status:      types.SandboxStatusRunning,
		StartedAt:   now,
		EndAt:       now.Add(ttl),
		CpuCount:    cpus,
		MemoryMB:    memMB,
		HostPort:    hostPort,
		GuestPort:   guestPort,
		pid:         cmd.Process.Pid,
		cmd:         cmd,
		network:     netCfg,
		vsockPath:   vsockPath,
		sandboxDir:  sandboxDir,
		apiSockPath: apiSockPath,
		fcClient:    fcClient,
		guestMAC:    guestMAC,
		guestCID:    guestCID,
		bootArgs:    bootArgs,
	}

	agentClient, err := m.waitForAgent(context.Background(), vsockPath, 30*time.Second)
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, sandboxDir)
		return nil, fmt.Errorf("agent not ready after cold boot: %w", err)
	}
	vm.agent = agentClient

	m.mu.Lock()
	m.vms[sandboxID] = vm
	m.mu.Unlock()

	log.Printf("firecracker: cold-boot-local %s (template=%s, port=%d, tap=%s)", sandboxID, template, hostPort, netCfg.TAPName)
	return vmToSandbox(vm), nil
}

// copyDirRecursive recursively copies a directory tree. Used to stage snapshot
// contents for archive creation.
func copyDirRecursive(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		relPath, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		dstPath := filepath.Join(dst, relPath)
		if info.IsDir() {
			return os.MkdirAll(dstPath, 0755)
		}
		return copyFileReflink(path, dstPath)
	})
}

// createArchive creates a tar.zst archive of specific files from a directory.
func createArchive(archivePath, baseDir string, files []string) error {
	args := []string{
		"--zstd",
		"-cf", archivePath,
		"-C", baseDir,
	}
	args = append(args, files...)

	cmd := exec.Command("tar", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("tar create: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// extractArchive extracts a tar.zst archive to a directory.
func extractArchive(archivePath, destDir string) error {
	cmd := exec.Command("tar", "--zstd", "-xf", archivePath, "-C", destDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("tar extract: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// PrepareGoldenSnapshot boots a temporary VM from the base image, takes a
// clean snapshot, and installs it as the golden snapshot for the given template.
// Used during initial worker setup or after base image updates.
//
// Flow:
//  1. Create a temporary sandbox directory
//  2. Prepare rootfs and workspace from template base image
//  3. Create TAP, configure Firecracker, start VM
//  4. Wait for agent to be ready
//  5. SyncFS to flush buffers
//  6. Quiesce and close agent (vsock must be inactive for snapshot)
//  7. Pause VM, take snapshot
//  8. Kill Firecracker process
//  9. Write golden snapshot-meta.json
//
// 10. Clean up TAP and network
// 11. Set golden snapshot as available
func (m *Manager) PrepareGoldenSnapshot(template string) error {
	if template == "" {
		template = "default"
	}

	log.Printf("firecracker: preparing golden snapshot for template %q", template)

	tmpDir, err := os.MkdirTemp("", "golden-snapshot-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir) // clean up temp dir on exit

	// Step 1-2: Prepare rootfs and workspace from base image.
	rootfsPath := filepath.Join(tmpDir, "rootfs.ext4")
	workspacePath := filepath.Join(tmpDir, "workspace.ext4")

	baseImage, err := ResolveBaseImage(m.cfg.ImagesDir, template)
	if err != nil {
		return fmt.Errorf("resolve base image: %w", err)
	}
	if err := PrepareRootfs(baseImage, rootfsPath); err != nil {
		return fmt.Errorf("prepare rootfs: %w", err)
	}

	diskMB := m.cfg.DefaultDiskMB
	if err := CreateWorkspace(workspacePath, diskMB); err != nil {
		return fmt.Errorf("create workspace: %w", err)
	}

	// Step 3: Set up networking.
	netCfg, err := m.subnets.Allocate()
	if err != nil {
		return fmt.Errorf("allocate subnet: %w", err)
	}
	if err := CreateTAP(netCfg); err != nil {
		m.subnets.Release(netCfg.TAPName)
		return fmt.Errorf("create TAP: %w", err)
	}

	hostPort, err := FindFreePort()
	if err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		return fmt.Errorf("find free port: %w", err)
	}
	netCfg.HostPort = hostPort
	netCfg.GuestPort = 80

	if err := AddDNAT(netCfg); err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		return fmt.Errorf("add DNAT: %w", err)
	}

	// Step 4: Start Firecracker and configure VM.
	cpus := m.cfg.DefaultCPUs
	memMB := m.cfg.DefaultMemoryMB

	guestCID := m.allocateCID()
	guestMAC := generateMAC("golden-" + template)
	bootArgs := fmt.Sprintf(
		"keep_bootcon console=ttyS0 reboot=k panic=1 pci=off "+
			"ip=%s::%s:%s::eth0:off "+
			"init=/sbin/init "+
			"osb.gateway=%s",
		netCfg.GuestIP, netCfg.HostIP, netCfg.Mask, netCfg.HostIP,
	)

	apiSockPath := filepath.Join(tmpDir, "firecracker.sock")
	os.Remove(apiSockPath)
	vsockPath := filepath.Join(tmpDir, "vsock.sock")
	os.Remove(vsockPath)

	logPath := filepath.Join(tmpDir, "firecracker.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("create log: %w", err)
	}

	cmd := exec.Command(m.cfg.FirecrackerBin, "--api-sock", apiSockPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("start firecracker: %w", err)
	}
	logFile.Close()

	fcClient := New(apiSockPath)
	if err := WaitUntilSocket(fcClient.SocketPath(), 5*time.Second); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("wait for API socket: %w", err)
	}

	if err := fcClient.PutMachineConfig(cpus, memMB); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("put machine config: %w", err)
	}
	if err := fcClient.PutBootSource(m.cfg.KernelPath, bootArgs); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("put boot source: %w", err)
	}
	if err := fcClient.PutDrive("rootfs", rootfsPath, true, false); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("put rootfs drive: %w", err)
	}
	if err := fcClient.PutDrive("workspace", workspacePath, false, false); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("put workspace drive: %w", err)
	}
	if err := fcClient.PutNetworkInterface("eth0", guestMAC, netCfg.TAPName); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("put network interface: %w", err)
	}
	if err := fcClient.PutVsock(guestCID, vsockPath); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("put vsock: %w", err)
	}
	if err := fcClient.StartInstance(); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("start instance: %w", err)
	}
	log.Printf("firecracker: golden snapshot %s: VM started", template)

	// Step 5: Wait for agent to become ready. The golden snapshot is only
	// useful if the agent can boot and connect — without it, the snapshot
	// captures a dead OS with no way to accept sandbox requests.
	t0 := time.Now()
	agentClient, err := m.waitForAgent(context.Background(), vsockPath, 60*time.Second)
	if err != nil {
		log.Printf("firecracker: golden snapshot %s: agent timeout (%v), killing VM", template, err)
		fcClient.Close()
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("golden snapshot %s: agent not ready after 60s: %w", template, err)
	}
	log.Printf("firecracker: golden snapshot %s: agent ready (%dms)", template, time.Since(t0).Milliseconds())

	// Step 6: SyncFS to flush all buffers.
	syncCtx, syncCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if syncErr := agentClient.SyncFS(syncCtx); syncErr != nil {
		log.Printf("firecracker: golden snapshot %s: syncfs warning: %v (continuing)", template, syncErr)
	}
	syncCancel()

	// Step 7: Quiesce and close agent.
	if closeErr := m.quiesceAndCloseAgent(context.Background(), agentClient); closeErr != nil {
		log.Printf("firecracker: golden snapshot %s: quiesce warning: %v (continuing)", template, closeErr)
	}

	// Step 8: Pause VM.
	if pauseErr := fcClient.PauseVM(); pauseErr != nil {
		log.Printf("firecracker: golden snapshot %s: pause warning: %v", template, pauseErr)
	}

	// Step 9: Take snapshot.
	goldenDirPath := goldenDir(m.cfg.DataDir, template)
	if err := os.MkdirAll(goldenDirPath, 0755); err != nil {
		fcClient.ResumeVM()
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("create golden dir: %w", err)
	}

	snapMemPath := filepath.Join(goldenDirPath, "mem")
	snapVmstatePath := filepath.Join(goldenDirPath, "vmstate")

	// Remove existing snapshot files to avoid conflicts.
	os.Remove(snapMemPath)
	os.Remove(snapVmstatePath)

	if err := fcClient.CreateSnapshot(true, snapVmstatePath, snapMemPath); err != nil {
		fcClient.ResumeVM()
		cmd.Process.Kill()
		cmd.Wait()
		m.cleanupVM(netCfg, "")
		return fmt.Errorf("golden snapshot %s: CreateSnapshot: %w", template, err)
	}
	log.Printf("firecracker: golden snapshot %s: snapshot created", template)

	// Wait for snapshot flush to complete.
	if err := fcClient.WaitForVMState("Paused", 30*time.Second); err != nil {
		log.Printf("firecracker: golden snapshot %s: snapshot flush may be incomplete", template)
	}

	// Step 10: Kill Firecracker.
	if err := fcClient.Quit(); err != nil {
		log.Printf("firecracker: golden snapshot %s: Quit warning: %v", template, err)
	}
	if cmd.Process != nil {
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	}

	// Step 11: Write golden snapshot meta.
	goldenMeta := &SnapshotMeta{
		SandboxID:     fmt.Sprintf("golden-%s", template),
		Network:       netCfg,
		GuestCID:      guestCID,
		GuestMAC:      guestMAC,
		BootArgs:      bootArgs,
		CpuCount:      cpus,
		MemoryMB:      memMB,
		Template:      template,
		GuestPort:     80,
		GoldenVersion: fmt.Sprintf("golden-%s-%s", template, time.Now().Format(time.RFC3339)),
		SnapshotedAt:  time.Now(),
	}
	metaJSON, err := json.Marshal(goldenMeta)
	if err != nil {
		log.Printf("firecracker: golden snapshot %s: meta marshal failed: %v", template, err)
	} else {
		tmpMetaPath := filepath.Join(goldenDirPath, "snapshot-meta.json.tmp")
		if writeErr := os.WriteFile(tmpMetaPath, metaJSON, 0644); writeErr == nil {
			_ = os.Rename(tmpMetaPath, filepath.Join(goldenDirPath, "snapshot-meta.json"))
		}
	}

	// Step 12: Clean up network.
	RemoveDNAT(netCfg)
	DeleteTAP(netCfg.TAPName)
	m.subnets.Release(netCfg.TAPName)

	// Step 13: Copy rootfs and workspace to golden dir for cross-worker use.
	// These are the block device backing files needed to reconstruct the VM
	// when loading the golden snapshot on a different worker.
	for _, driveFile := range []string{"rootfs.ext4", "workspace.ext4"} {
		src := filepath.Join(tmpDir, driveFile)
		dst := filepath.Join(goldenDirPath, driveFile)
		if err := copyFileReflink(src, dst); err != nil {
			log.Printf("firecracker: golden snapshot %s: copy %s: %v", template, driveFile, err)
		}
	}

	// Mark as ready in-memory.
	m.goldenMu.Lock()
	m.golden = &GoldenSnapshot{
		Dir:   goldenDirPath,
		Meta:  *goldenMeta,
		Ready: true,
	}
	m.goldenMu.Unlock()

	log.Printf("firecracker: golden snapshot %s: installed at %s (%dms)",
		template, goldenDirPath, time.Since(t0).Milliseconds())
	return nil
}

// RebuildGoldenSnapshot atomically replaces the current golden snapshot with a
// freshly prepared one. Returns the old and new versions so the caller can
// track what changed.
//
// Flow:
//  1. Save current golden meta (old version)
//  2. Prepare new golden snapshot in staging dir
//  3. Atomic rename of golden dir (old -> .bak, new -> golden)
//  4. Update in-memory golden reference
func (m *Manager) RebuildGoldenSnapshot(template string) (oldVersion, newVersion string, err error) {
	if template == "" {
		template = "default"
	}

	// Step 1: Save current golden version.
	m.goldenMu.RLock()
	existingGolden := m.golden
	m.goldenMu.RUnlock()

	if existingGolden != nil && existingGolden.Ready {
		oldVersion = existingGolden.Meta.GoldenVersion
		if oldVersion == "" {
			oldVersion = existingGolden.Meta.SnapshotedAt.Format(time.RFC3339)
		}
	}

	// Step 2: Prepare new golden snapshot in a staging directory.
	stagingDir, err := os.MkdirTemp("", "golden-staging-*")
	if err != nil {
		return "", "", fmt.Errorf("create staging dir: %w", err)
	}
	defer os.RemoveAll(stagingDir)

	// Move existing golden to .bak before preparing new one, so if prepare
	// fails we don't lose the old golden.
	goldenDirPath := goldenDir(m.cfg.DataDir, template)
	bakDir := goldenDirPath + ".bak"

	m.goldenMu.Lock()
	if existingGolden != nil {
		if info, statErr := os.Stat(goldenDirPath); statErr == nil && info.IsDir() {
			// Move existing to .bak atomically.
			os.RemoveAll(bakDir)
			if err := os.Rename(goldenDirPath, bakDir); err != nil {
				m.goldenMu.Unlock()
				return "", "", fmt.Errorf("rename existing golden to .bak: %w", err)
			}
		}
	}

	// Prepare new golden snapshot using the same flow as PrepareGoldenSnapshot
	// but in the staging directory so failures don't affect the live golden.
	// We use a minimal VM that boots, syncs, and snapshots.
	tmpSandboxDir := filepath.Join(stagingDir, "sandbox")
	if err := os.MkdirAll(tmpSandboxDir, 0755); err != nil {
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("mkdir staging sandbox: %w", err)
	}

	// Prepare rootfs and workspace.
	rootfsPath := filepath.Join(tmpSandboxDir, "rootfs.ext4")
	workspacePath := filepath.Join(tmpSandboxDir, "workspace.ext4")

	baseImage, err := ResolveBaseImage(m.cfg.ImagesDir, template)
	if err != nil {
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("resolve base image: %w", err)
	}
	if err := PrepareRootfs(baseImage, rootfsPath); err != nil {
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("prepare rootfs: %w", err)
	}

	diskMB := m.cfg.DefaultDiskMB
	if err := CreateWorkspace(workspacePath, diskMB); err != nil {
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("create workspace: %w", err)
	}

	// Set up networking.
	netCfg, err := m.subnets.Allocate()
	if err != nil {
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("allocate subnet: %w", err)
	}
	if err := CreateTAP(netCfg); err != nil {
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("create TAP: %w", err)
	}

	hostPort, err := FindFreePort()
	if err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("find free port: %w", err)
	}
	_ = hostPort
	netCfg.HostPort = hostPort
	netCfg.GuestPort = 80

	if err := AddDNAT(netCfg); err != nil {
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("add DNAT: %w", err)
	}

	cpus := m.cfg.DefaultCPUs
	memMB := m.cfg.DefaultMemoryMB

	guestCID := m.allocateCID()
	guestMAC := generateMAC("golden-" + template)
	bootArgs := fmt.Sprintf(
		"keep_bootcon console=ttyS0 reboot=k panic=1 pci=off "+
			"ip=%s::%s:%s::eth0:off "+
			"init=/sbin/init "+
			"osb.gateway=%s",
		netCfg.GuestIP, netCfg.HostIP, netCfg.Mask, netCfg.HostIP,
	)

	apiSockPath := filepath.Join(tmpSandboxDir, "firecracker.sock")
	os.Remove(apiSockPath)
	vsockPath := filepath.Join(tmpSandboxDir, "vsock.sock")
	os.Remove(vsockPath)

	logPath := filepath.Join(tmpSandboxDir, "firecracker.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("create log: %w", err)
	}

	cmd := exec.Command(m.cfg.FirecrackerBin, "--api-sock", apiSockPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("start firecracker: %w", err)
	}
	logFile.Close()

	fcClient := New(apiSockPath)
	if err := WaitUntilSocket(fcClient.SocketPath(), 5*time.Second); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("wait for API socket: %w", err)
	}

	if err := fcClient.PutMachineConfig(cpus, memMB); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("put machine config: %w", err)
	}
	if err := fcClient.PutBootSource(m.cfg.KernelPath, bootArgs); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("put boot source: %w", err)
	}
	if err := fcClient.PutDrive("rootfs", rootfsPath, true, false); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("put rootfs drive: %w", err)
	}
	if err := fcClient.PutDrive("workspace", workspacePath, false, false); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("put workspace drive: %w", err)
	}
	if err := fcClient.PutNetworkInterface("eth0", guestMAC, netCfg.TAPName); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("put network interface: %w", err)
	}
	if err := fcClient.PutVsock(guestCID, vsockPath); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("put vsock: %w", err)
	}
	if err := fcClient.StartInstance(); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("start instance: %w", err)
	}

	// Wait for agent.
	t0 := time.Now()
	agentClient, err := m.waitForAgent(context.Background(), vsockPath, 60*time.Second)
	if err != nil {
		log.Printf("firecracker: rebuild golden %s: agent timeout (%v)", template, err)
		fcClient.Close()
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("golden rebuild %s: agent not ready: %w", template, err)
	}
	log.Printf("firecracker: rebuild golden %s: agent ready (%dms)", template, time.Since(t0).Milliseconds())

	// SyncFS.
	syncCtx, syncCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if syncErr := agentClient.SyncFS(syncCtx); syncErr != nil {
		log.Printf("firecracker: rebuild golden %s: syncfs warning: %v", template, syncErr)
	}
	syncCancel()

	// Quiesce agent.
	if closeErr := m.quiesceAndCloseAgent(context.Background(), agentClient); closeErr != nil {
		log.Printf("firecracker: rebuild golden %s: quiesce warning: %v", template, closeErr)
	}

	// Pause VM.
	if pauseErr := fcClient.PauseVM(); pauseErr != nil {
		log.Printf("firecracker: rebuild golden %s: pause warning: %v", template, pauseErr)
	}

	// Take snapshot into the staging golden dir.
	newGoldenDir := filepath.Join(stagingDir, "golden")
	if err := os.MkdirAll(newGoldenDir, 0755); err != nil {
		fcClient.ResumeVM()
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("create new golden dir: %w", err)
	}

	newMemPath := filepath.Join(newGoldenDir, "mem")
	newVmstatePath := filepath.Join(newGoldenDir, "vmstate")
	os.Remove(newMemPath)
	os.Remove(newVmstatePath)

	if err := fcClient.CreateSnapshot(true, newVmstatePath, newMemPath); err != nil {
		fcClient.ResumeVM()
		cmd.Process.Kill()
		cmd.Wait()
		RemoveDNAT(netCfg)
		DeleteTAP(netCfg.TAPName)
		m.subnets.Release(netCfg.TAPName)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("golden rebuild %s: CreateSnapshot: %w", template, err)
	}

	// Kill Firecracker.
	fcClient.Quit()
	if cmd.Process != nil {
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	}

	// Write meta into new golden dir.
	newVersion = fmt.Sprintf("golden-%s-%s", template, time.Now().Format(time.RFC3339))
	newGoldenMeta := &SnapshotMeta{
		SandboxID:     fmt.Sprintf("golden-%s", template),
		Network:       netCfg,
		GuestCID:      guestCID,
		GuestMAC:      guestMAC,
		BootArgs:      bootArgs,
		CpuCount:      cpus,
		MemoryMB:      memMB,
		Template:      template,
		GuestPort:     80,
		GoldenVersion: newVersion,
		SnapshotedAt:  time.Now(),
	}
	metaJSON, err := json.Marshal(newGoldenMeta)
	if err == nil {
		tmpMetaPath := filepath.Join(newGoldenDir, "snapshot-meta.json.tmp")
		if os.WriteFile(tmpMetaPath, metaJSON, 0644) == nil {
			_ = os.Rename(tmpMetaPath, filepath.Join(newGoldenDir, "snapshot-meta.json"))
		}
	}

	// Copy rootfs and workspace to new golden dir.
	for _, driveFile := range []string{"rootfs.ext4", "workspace.ext4"} {
		src := filepath.Join(tmpSandboxDir, driveFile)
		dst := filepath.Join(newGoldenDir, driveFile)
		if err := copyFileReflink(src, dst); err != nil {
			log.Printf("firecracker: rebuild golden %s: copy %s: %v", template, driveFile, err)
		}
	}

	// Step 3: Atomic rename — new golden replaces old.
	// Remove .bak (the old golden we moved aside).
	os.RemoveAll(goldenDirPath)
	if err := os.Rename(newGoldenDir, goldenDirPath); err != nil {
		// Restore .bak as golden on failure.
		os.RemoveAll(goldenDirPath)
		os.Rename(bakDir, goldenDirPath)
		m.goldenMu.Unlock()
		return "", "", fmt.Errorf("atomic rename golden: %w", err)
	}

	// Step 4: Update in-memory reference.
	m.golden = &GoldenSnapshot{
		Dir:   goldenDirPath,
		Meta:  *newGoldenMeta,
		Ready: true,
	}
	m.goldenMu.Unlock()

	// Clean up .bak.
	go func() {
		time.Sleep(1 * time.Minute)
		os.RemoveAll(bakDir)
	}()

	// Clean up networking.
	RemoveDNAT(netCfg)
	DeleteTAP(netCfg.TAPName)
	m.subnets.Release(netCfg.TAPName)

	log.Printf("firecracker: golden snapshot %s: rebuilt (old=%s, new=%s)", template, oldVersion, newVersion)
	return oldVersion, newVersion, nil
}

// GoldenVersion returns the version string from the current golden snapshot meta,
// or an empty string if no golden snapshot is available.
func (m *Manager) GoldenVersion() string {
	m.goldenMu.RLock()
	defer m.goldenMu.RUnlock()
	if m.golden == nil || !m.golden.Ready {
		return ""
	}
	return m.golden.Meta.GoldenVersion
}

// MemoryAllocatedBytes returns the total memory (in bytes) used by all tracked
// VMs. This is useful for capacity planning and host-level memory accounting.
func (m *Manager) MemoryAllocatedBytes() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var total uint64
	for _, vm := range m.vms {
		total += uint64(vm.MemoryMB) * 1024 * 1024
	}
	return total
}

// ActiveSandboxesByTemplate returns a map of template name to the count of
// running sandboxes for that template. Useful for monitoring and alerting on
// resource distribution across templates.
func (m *Manager) ActiveSandboxesByTemplate() map[string]int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make(map[string]int)
	for _, vm := range m.vms {
		result[vm.Template]++
	}
	return result
}
