# Firecracker Backend — Architecture & Implementation Guide

This document describes the Firecracker backend (`internal/firecracker/`) for OpenComputer. It's a drop-in replacement for the QEMU backend (`internal/qemu/`) that provides the same `sandbox.Manager` interface with smaller attack surface and faster boot times.

## TL;DR for a New Agent

| | QEMU Backend | Firecracker Backend |
|---|---|---|
| Package | `internal/qemu` | `internal/firecracker` |
| VM manager binary | `qemu-system-x86_64` | `firecracker` |
| Snapshot format | qcow2 (single file, via QMP `savevm`/`loadvm`) | mem + vmstate (separate files, via Firecracker API) |
| Agent transport | virtio-serial chardev → Unix socket | vsock (exposed as UDS by Firecracker) |
| Boot time | ~2s cold boot | ~300ms from golden snapshot |
| Network | virtio-net + QMP | TAP + iptables DNAT |
| `vm-` prefix | `qm-tap*` | `fc-tap*` |
| Golden snapshot dir | `{DataDir}/golden-snapshot/default/` | `{DataDir}/golden-snapshot/default/` (same layout) |
| Agent gRPC proto | Shared: `proto/agent/` | Shared: `proto/agent/` |

## Architecture

```
                          ┌─────────────────────────────┐
                          │  sandbox.Manager (interface)  │
                          └─────────────┬───────────────┘
                                        │
                ┌───────────────────────┴───────────────────────┐
                │                                               │
    ┌─────────────────────┐                         ┌─────────────────────┐
    │  internal/qemu      │                         │ internal/firecracker│
    │  manager.go         │                         │ manager.go          │
    │  snapshot.go        │                         │ snapshot.go         │
    │  checkpoint.go      │                         │ checkpoint.go       │
    │  network.go         │                         │ network.go          │
    │  agent_client.go    │                         │ agent_client.go     │
    │  rootfs.go          │                         │ rootfs.go           │
    │  reset.go           │                         │ reset.go            │
    │  golden_version.go  │                         │ golden.go           │
    │  migration.go       │                         │ fc_client.go        │
    │  qmp.go             │                         │ (new)               │
    └─────────────────────┘                         └─────────────────────┘
```

Both backends share:
- `internal/sandbox/interface.go` — `Manager` interface (36 methods)
- `internal/sandbox/pty.go` — PTY session manager
- `internal/sandbox/exec_session.go` — exec session manager
- `proto/agent/` — gRPC agent protocol (same for both)
- `proto/worker/` — worker protocol (same for both)

### VM Lifecycle (both backends)

```
Create() → prepare rootfs → create TAP → start VM binary → wait for agent → register
  │
  ├── Operations: Exec, ReadFile, WriteFile, Stats, etc.
  │
  ├── Hibernate() → syncFS → close agent → pause VM → create snapshot → kill VM
  │   └── Wake() → download snapshot → start VM → load snapshot → wait agent → resume
  │
  ├── CreateCheckpoint() → pause → snapshot → archive tar.zst → upload to S3
  │   ├── RestoreFromCheckpoint() → download → extract → restore VM
  │   └── ForkFromCheckpoint() → create new VM from checkpoint
  │
  ├── RebootSandbox() → guest reboot via agent → re-inject env vars
  └── PowerCycleSandbox() → snapshot → kill → recreate → load snapshot
```

## File Reference

### `internal/firecracker/manager.go`
The main entry point. Implements `sandbox.Manager` (36 methods).

**Key exported functions:**
- `NewManager(cfg Config) (*Manager, error)` — Factory. Validates kernel path, firecracker binary, enables IP forwarding.
- `(*Manager) Create(ctx, cfg) (*Sandbox, error)` — Public create. Tries golden snapshot first (~300ms), falls back to cold boot (~2s).
- `(*Manager) Kill(ctx, id) error` — Graceful shutdown via agent, then kill FC process.
- `(*Manager) Hibernate(ctx, id, store) (*HibernateResult, error)` — Single VM hibernate.
- `(*Manager) Wake(ctx, id, checkpointKey, store, timeout) (*Sandbox, error)` — Restore from checkpoint.
- `(*Manager) RebootSandbox(ctx, id) error` — Guest reboot via `sudo reboot` in agent.
- `(*Manager) PowerCycleSandbox(ctx, id) (int, error)` — Full power cycle with snapshot.

### `internal/firecracker/fc_client.go`
HTTP client for the Firecracker VMM API over Unix domain socket.

**Key exported functions:**
- `New(socketPath) *FirecrackerClient` — Creates client pointing at FC API socket.
- `PutMachineConfig(vcpu, mem)` — Configure vCPU count and memory.
- `PutBootSource(kernel, args)` — Set kernel image and boot args.
- `PutDrive(id, path, root, ro)` — Attach a drive.
- `PutNetworkInterface(id, mac, hostDev)` — Attach network interface.
- `PutVsock(cid, uds)` — Configure vsock.
- `StartInstance()` — Start the VM.
- `CreateSnapshot(full, snapPath, memPath) error` — Create snapshot (mem + vmstate files).
- `LoadSnapshot(full, snapPath, memPath) error` — Load snapshot into running VM.
- `PauseVM() error`, `ResumeVM() error` — Pause/resume VM state.
- `GetVMState() (string, error)` — Get current VM state.
- `WaitForVMState(expected, timeout) error` — Poll until VM reaches expected state.

### `internal/firecracker/agent_client.go`
gRPC client to the in-VM `osb-agent` over Unix domain socket.

**Key exported functions:**
- `NewAgentClient(udsPath) (*AgentClient, error)` — Connect to agent via UDS.
- `Ping(ctx) (*PingResponse, error)` — Health check.
- `Exec(ctx, req) (*ExecResponse, error)` — Run command in VM.
- `ReadFile(ctx, path) ([]byte, error)` — Read file from VM.
- `WriteFile(ctx, path, content) error` — Write file in VM.
- `PTYCreate(ctx, cols, rows, shell) (sessionID, dataPort, error)` — Create PTY session.
- `ExecSessionCreate(ctx, req) (string, error)` — Create exec session.
- `Redial() error` — Reconnect gRPC connection (for recovery).
- `IsTransportError(err) bool` — Check if error is reconnection-worthy.

**All 30+ agent methods are implemented.** This file is the Firecracker equivalent of `internal/qemu/agent_client.go`.

### `internal/firecracker/network.go`
Network management: TAP devices, subnet allocation, DNAT, rate limiting.

**Key exported functions:**
- `NewSubnetAllocator() *SubnetAllocator` — Creates allocator for /30 subnets from 172.16.0.0/16.
- `(*SubnetAllocator) Allocate() (*NetworkConfig, error)` — Allocate next /30 block.
- `CreateTAP(cfg *NetworkConfig) error` — Create TAP device with rate limiting.
- `AddDNAT(cfg *NetworkConfig) error` — Add iptables DNAT for port forwarding.
- `AddProxyRedirect(cfg *NetworkConfig) error` — Redirect to secrets proxy (169.254.169.253:3128).
- `EnableForwarding() error` — Enable IP forwarding + masquerading.

### `internal/firecracker/rootfs.go`
Rootfs and workspace management.

**Key exported functions:**
- `PrepareRootfs(baseImage, destPath) error` — Reflink copy of base image.
- `CreateWorkspace(path, sizeMB) error` — Create ext4 workspace image.
- `ResolveBaseImage(imagesDir, template) (string, error)` — Find base image by template name.

### `internal/firecracker/snapshot.go`
Hibernate/Wake with golden snapshot support.

**Key exported functions:**
- `(*Manager) PrepareGoldenSnapshot(template) error` — Boot temp VM, sync, snapshot, install as golden.
- `(*Manager) RebuildGoldenSnapshot(template) (string, string, error)` — Atomically replace golden.
- `(*Manager) doHibernate(ctx, vm, store) (*HibernateResult, error)` — Full hibernate flow.
- `(*Manager) doWake(ctx, id, key, store, timeout) (*Sandbox, error)` — Full wake flow.

**Snapshot directory layout:**
```
{DataDir}/
  sandboxes/sb-{id}/
    rootfs.ext4
    workspace.ext4
    vsock.sock
    firecracker.sock
    sandbox-meta.json
    snapshot/
      snap-{id}-{timestamp}/
        mem
        vmstate
        snapshot-meta.json
  golden-snapshot/default/
    rootfs.ext4
    workspace.ext4
    mem
    vmstate
    snapshot-meta.json
```

### `internal/firecracker/checkpoint.go`
Checkpoint/restore/fork operations.

**Key exported functions:**
- `(*Manager) CreateCheckpoint(ctx, id, checkpointID, store, onReady) (rootfsKey, workspaceKey string, sizeBytes int64, error)` — Pause, snapshot, archive, upload.
- `(*Manager) RestoreFromCheckpoint(ctx, id, checkpointID) error` — Download, extract, restore.
- `(*Manager) ForkFromCheckpoint(ctx, checkpointID, cfg) (*Sandbox, error)` — Fork new VM from checkpoint.
- `(*Manager) CheckpointCachePath(checkpointID, filename) string` — Local cache path.
- `(*Manager) CleanCheckpointCache(checkpointID)` — Remove cache.

**Archive format:** `tar.zst` containing `mem`, `vmstate`, `snapshot-meta.json`.

### `internal/firecracker/reset.go`
Reboot and power cycle operations.

**Key exported functions:**
- `(*Manager) RebootSandbox(ctx, id) error` — Guest reboot via agent `sudo reboot`, then re-inject env vars.
- `(*Manager) PowerCycleSandbox(ctx, id) (int, error)` — Full power cycle: snapshot → kill → recreate → load snapshot.

### `internal/firecracker/golden.go`
Golden snapshot management for fast VM creation.

**Key exported functions:**
- `errNoGoldenSnapshot` — Sentinel error when no golden snapshot is available.
- `(*Manager) createFromGoldenSnapshot(ctx, id, cfg) (*Sandbox, error)` — Fast path: copy golden rootfs/workspace, start VM, load snapshot (~300ms).

### `internal/firecracker/manager.go` — Config type
```go
type Config struct {
    DataDir         string // e.g., /data
    KernelPath      string // e.g., /data/firecracker/vmlinux-arm64
    ImagesDir       string // e.g., /data/firecracker/images/
    FirecrackerBin  string // e.g., "firecracker" (default)
    DefaultMemoryMB int    // default RAM per VM (default: 512)
    DefaultCPUs     int    // default vCPUs per VM (default: 1)
    DefaultDiskMB   int    // default workspace size (default: 20480 = 20GB)
    DefaultPort     int    // default guest port (default: 80)
}
```

## Missing Features (FC vs QEMU)

The following QEMU-specific features are **not implemented** in the FC backend:

| QEMU Feature | FC Status | Notes |
|---|---|---|
| `StartOrphanReaper()` | ❌ Not implemented | FC uses `fcVMAlive` signal-0 probe instead |
| `StartStatsCollector()` / `GetAllSandboxStats()` | ❌ Not implemented | FC just calls agent `Stats()` on demand |
| `SetMigrationOutgoingCallback()` | ❌ Not implemented | No live migration for FC |
| `SetLifecycleObserver()` | ❌ Not implemented | |
| `SetMetadataCallbacks()` / metadata server | ❌ Not implemented | FC doesn't need metadata server (169.254.169.254) |
| `SetCheckpointStore()` | ❌ Not implemented | FC uses checkpoint directly |
| `SetHibernationUploadCallback()` | ❌ Not implemented | Upload is internal to FC |
| `GoldenVersion()` | ❌ Not implemented | Version is in golden snapshot meta |
| `MemoryAllocatedBytes()` | ❌ Not implemented | Track in-memory |
| `ActiveSandboxesByTemplate()` | ❌ Not implemented | Track in-memory |
| `watchMemoryHotplug()` | ❌ Not implemented | FC doesn't support memory hotplug |
| `verifyWakeIntegrity()` | ⚠️ Stub | Not yet verified |
| `ensureCheckpointRebased()` | ❌ Not implemented | qcow2-specific operation |
| `UploadBaseImageIfNew()` | ❌ Not implemented | FC doesn't upload base images |
| `LiveMigrate()` / `PreCopyDrives()` | ❌ Not implemented | No live migration in FC |
| `recoverLocalSandboxes()` via worker | ❌ Not wired | Method exists, not called from worker |

## Worker Integration

### Backend Selection

Set `OPENSANDBOX_VM_BACKEND=firecracker` in the worker env. The worker reads this from config and instantiates the appropriate manager:

```go
switch cfg.VMBackend {
case "firecracker":
    fcMgr, err := firecracker.NewManager(fcCfg)
    // ...
default: // qemu (default)
    qmMgr, err := qm.NewManager(qmCfg)
    // ...
}
```

### Environment Variables

| Variable | Purpose | Firecracker Default |
|---|---|---|
| `OPENSANDBOX_VM_BACKEND` | `"qemu"` or `"firecracker"` | `"qemu"` |
| `OPENSANDBOX_FIRECRACKER_BIN` | Path to firecracker binary | `"firecracker"` |
| `OPENSANDBOX_KERNEL_PATH` | Path to vmlinux | derived from DataDir |
| `OPENSANDBOX_IMAGES_DIR` | Path to base rootfs images | derived from DataDir |
| `OPENSANDBOX_DEFAULT_SANDBOX_MEMORY_MB` | Default RAM per sandbox | `1024` |
| `OPENSANDBOX_DEFAULT_SANDBOX_CPUS` | Default vCPUs per sandbox | `1` |
| `OPENSANDBOX_DEFAULT_SANDBOX_DISK_MB` | Default disk per sandbox | `0` (uses default 20GB) |

### Worker Startup Sequence (Firecracker)

1. Parse config, load secrets
2. Initialize blob store (primary + fallback)
3. `firecracker.NewManager(cfg)` — validates kernel, firecracker binary, enables IP forwarding
4. `fcMgr.SetSecretsProxy(sp)` — wire secrets proxy
5. `fcMgr.CleanupOrphanedProcesses()` — kill stray firecracker processes and TAPs
6. `fcMgr.PrepareGoldenSnapshot("default")` — prepare golden snapshot (non-fatal if fails)
7. Wire exec/PTY session factories
8. Start metadata server (not used for FC, but wired for QEMU compatibility)

## How to Test

### Unit Tests

```bash
# Run all FC package tests (skips integration tests)
go test ./internal/firecracker/ -v -short

# Run all project tests
go test ./... -short
```

The test file `internal/firecracker/manager_test.go` covers:
- Config validation (missing data dir, kernel, binary)
- Subnet allocation (allocate, release, reuse)
- MAC generation (determinism)
- Manager lifecycle (list empty, count empty, get/kill nonexistent)
- ContainerName and DataDir getters

### Integration Tests (require Firecracker)

Integration tests are guarded by `testing.Short()` — they skip unless `-short` is not passed. To run them:

```bash
# Requires: firecracker binary, vmlinux kernel, rootfs image, KVM support
go test ./internal/firecracker/ -v  # NOT -short

# Or specifically:
go test ./internal/firecracker/ -v -run TestManagerCreate
```

### Building

```bash
# Build entire project
go build ./...

# Build just the worker
go build ./cmd/worker/

# Build with ldflags (sets version)
go build -ldflags "-X main.WorkerVersion=1.2.3" ./cmd/worker/
```

### Running the Worker

```bash
# QEMU backend (default)
OPENSANDBOX_MODE=worker OPENSANDBOX_DATA_DIR=/data \
  OPENSANDBOX_DATABASE_URL=... \
  OPENSANDBOX_REDIS_URL=... \
  ./opensandbox-worker

# Firecracker backend
OPENSANDBOX_MODE=worker OPENSANDBOX_VM_BACKEND=firecracker \
  OPENSANDBOX_DATA_DIR=/data \
  OPENSANDBOX_KERNEL_PATH=/data/firecracker/vmlinux \
  OPENSANDBOX_FIRECRACKER_BIN=/usr/local/bin/firecracker \
  OPENSANDBOX_DATABASE_URL=... \
  OPENSANDBOX_REDIS_URL=... \
  ./opensandbox-worker
```

## Migration: QEMU → Firecracker

### What transfers
- SDK code (no changes needed — same API)
- In-VM agent (`cmd/agent/`) — supports both transports
- Checkpoint archive format (`tar.zst`) — same
- Secrets proxy integration — same
- Network config format — same (/30 subnets)

### What does NOT transfer
- **Snapshots**: FC mem+vmstate ≠ QEMU qcow2. Cannot migrate between backends.
- **Golden snapshots**: FC golden ≠ QEMU golden. Must prepare new golden for FC.
- **Live migration**: FC doesn't support live migration.
- **Metadata server**: FC doesn't need the 169.254.169.254 metadata service.

### Preparing for FC deployment

1. Install Firecracker: `apt install firecracker` or build from source
2. Prepare kernel: Download/build `vmlinux` for the target architecture
3. Prepare rootfs: Build Ubuntu-based rootfs image (same as QEMU)
4. Prepare golden snapshot: Run `PrepareGoldenSnapshot("default")` on first startup
5. Configure worker: Set `OPENSANDBOX_VM_BACKEND=firecracker`

## Code Mapping: QEMU → Firecracker

When porting a feature from QEMU to FC, use this mapping:

| QEMU concept | Firecracker equivalent |
|---|---|
| `qm.AgentClient(guestCID)` | `firecracker.AgentClient(udsPath)` |
| `qm.NewAgentClient(guestCID)` | `firecracker.NewAgentClient(udsPath)` |
| `qm.NewAgentClientSocket(path)` | `firecracker.NewAgentClient(udsPath)` |
| `qm.QMPClient` (QMP socket) | `firecracker.FirecrackerClient` (HTTP API) |
| `qmp.Stop()` | `fcClient.PauseVM()` |
| `qmp.Cont()` | `fcClient.ResumeVM()` |
| `qmp.SaveVM(name)` | `fcClient.CreateSnapshot(true, path, memPath)` |
| `qmp.LoadVM(name)` | `fcClient.LoadSnapshot(true, path, memPath)` |
| `qmp.Quit()` | `fcClient.Quit()` |
| `qmp.QueryMigrate()` | `fcClient.WaitForVMState()` |
| `qm.TAP` (via QEMU `-netdev tap`) | `CreateTAP(cfg)` (via `ip tuntap`) |
| `qm.QEMU args` (buildQEMUArgs) | `fcClient.Put*()` calls |
| `qm.snapshot.qcow2` | `snapshot/mem` + `snapshot/vmstate` |
| `qm.snapshot-meta.json` | `snapshot/snapshot-meta.json` (same format) |
| `qm.prepareRootfs(base, dest)` (qcow2 overlay) | `firecracker.PrepareRootfs(base, dest)` (reflink copy) |
| `qm.CreateWorkspace(path, size)` (qcow2) | `firecracker.CreateWorkspace(path, size)` (raw ext4) |

## Known Issues and Edge Cases

1. **FC exec/PTY factories are stubs** in `cmd/worker/main.go` — `createExecSessionFC`, `createPTYSessionFC` return errors. They need proper implementation using the gRPC agent client.

2. **No `StartOrphanReaper`** — FC relies on `fcVMAlive` (signal-0 probe) for dead VM detection. The orphan reaper is QEMU-specific.

3. **No live migration** — FC doesn't support migrating sandboxes between workers.

4. **No metadata server** — FC doesn't use the 169.254.169.254 metadata endpoint. The QEMU-specific metadata server code in the worker is skipped when backend is FC.

5. **Golden snapshot path** — FC golden snapshots are at `{DataDir}/golden-snapshot/default/` with `rootfs.ext4`, `workspace.ext4`, `mem`, `vmstate`, `snapshot-meta.json`. The QEMU golden uses the same directory but with qcow2 files.

6. **Network TAP prefix** — FC uses `fc-tap` prefix, QEMU uses `qm-tap`. Make sure cleanup code uses the right prefix.

7. **Reboot method** — FC uses `sudo reboot` via agent (guest reboot). QEMU uses QMP `mach_remote_reset`. Both achieve the same result but via different paths.

8. **Power cycle** — FC power cycle snapshots → kills → recreates → loads snapshot. QEMU does similar but with qcow2 overlay management.

## Testing Strategy

1. **Unit tests** (`-short`): Test pure logic — subnet allocation, MAC generation, config validation, manager getters.
2. **Integration tests** (no `-short`): Require Firecracker binary and kernel. Test Create → Exec → Kill lifecycle.
3. **Smoke test**: Build worker with `-ldflags`, start it, create a sandbox via CLI, run a command.

## Debugging

- FC logs go to `firecracker.log` in the sandbox directory
- FC API socket: `firecracker.sock` in sandbox directory
- Agent socket: `vsock.sock` in sandbox directory
- Snapshot files: `snapshot/` subdirectory in sandbox directory
- Golden snapshot: `{DataDir}/golden-snapshot/default/`
