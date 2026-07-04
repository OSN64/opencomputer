package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// FirecrackerClient communicates with a Firecracker VMM process
// via its Unix domain socket API.
type FirecrackerClient struct {
	socketPath string
	httpClient *http.Client
	ctx        context.Context
	cancel     context.CancelFunc
}

// New creates a new FirecrackerClient targeting the given Unix socket path.
// The caller should ensure WaitUntilSocket is successful before issuing API calls.
func New(socketPath string) *FirecrackerClient {
	ctx, cancel := context.WithCancel(context.Background())

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", socketPath)
		},
	}

	return &FirecrackerClient{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
		ctx:    ctx,
		cancel: cancel,
	}
}

// NewWithContext creates a FirecrackerClient bound to an existing context.
func NewWithContext(socketPath string, ctx context.Context) *FirecrackerClient {
	if ctx == nil {
		ctx = context.Background()
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", socketPath)
		},
	}

	return &FirecrackerClient{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
		ctx: ctx,
	}
}

// SocketPath returns the path of the Unix socket the client connects to.
func (c *FirecrackerClient) SocketPath() string {
	return c.socketPath
}

// Close closes the client's HTTP transport.
func (c *FirecrackerClient) Close() error {
	c.httpClient.Transport.(*http.Transport).CloseIdleConnections()
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}

// putRequest issues a PUT request to the Firecracker API with the given payload.
func (c *FirecrackerClient) putRequest(path string, payload interface{}) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("firecracker: marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(c.ctx, http.MethodPut, path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("firecracker: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("firecracker: PUT %s: %w", path, err)
	}
	defer resp.Body.Close()

	return checkResponse(resp, "PUT", path)
}

// postRequest issues a POST request to the Firecracker API with the given payload.
func (c *FirecrackerClient) postRequest(path string, payload interface{}) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("firecracker: marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("firecracker: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("firecracker: POST %s: %w", path, err)
	}
	defer resp.Body.Close()

	return checkResponse(resp, "POST", path)
}

// getRequest issues a GET request to the Firecracker API and reads the response body into data.
func (c *FirecrackerClient) getRequest(path string, data interface{}) error {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, path, nil)
	if err != nil {
		return fmt.Errorf("firecracker: create request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("firecracker: GET %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("firecracker: read body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("firecracker: GET %s returned %d: %s", path, resp.StatusCode, string(body))
	}

	if data != nil && len(body) > 0 {
		if err := json.Unmarshal(body, data); err != nil {
			return fmt.Errorf("firecracker: unmarshal GET %s: %w", path, err)
		}
	}

	return nil
}

// deleteRequest issues a DELETE request to the Firecracker API.
func (c *FirecrackerClient) deleteRequest(path string) error {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodDelete, path, nil)
	if err != nil {
		return fmt.Errorf("firecracker: create request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("firecracker: DELETE %s: %w", path, err)
	}
	defer resp.Body.Close()

	return checkResponse(resp, "DELETE", path)
}

// checkResponse validates the HTTP response and checks for Firecracker API errors.
func checkResponse(resp *http.Response, method, path string) error {
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("firecracker: read body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Firecracker returns {"status":"error","errors":["msg"]} on failure.
		var apiErr struct {
			Status string   `json:"status"`
			Errors []string `json:"errors"`
		}
		if err := json.Unmarshal(body, &apiErr); err == nil && len(apiErr.Errors) > 0 {
			return fmt.Errorf("firecracker: %s %s returned %d: %s: %v", method, path, resp.StatusCode, apiErr.Status, apiErr.Errors)
		}
		return fmt.Errorf("firecracker: %s %s returned %d: %s", method, path, resp.StatusCode, string(body))
	}

	return nil
}

// WaitUntilSocket polls until the Unix socket at the given path exists.
// It returns an error if the socket does not appear within the timeout.
func WaitUntilSocket(socketPath string, timeout time.Duration) error {
	absPath, err := filepath.Abs(socketPath)
	if err != nil {
		return fmt.Errorf("firecracker: resolve socket path: %w", err)
	}

	deadline := time.Now().Add(timeout)
	interval := 100 * time.Millisecond

	for {
		if _, err := os.Stat(absPath); err == nil {
			return nil
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("firecracker: socket %s not available within %s", absPath, timeout)
		}

		time.Sleep(interval)
	}
}

// PutMachineConfig configures the VM's vCPU count and memory size.
func (c *FirecrackerClient) PutMachineConfig(vcpuCount, memSizeMib int) error {
	payload := map[string]interface{}{
		"vcpu_count":  vcpuCount,
		"mem_size_mib": memSizeMib,
	}
	return c.putRequest("/machine-config", payload)
}

// PutBootSource configures the boot source with kernel and boot arguments.
func (c *FirecrackerClient) PutBootSource(kernelPath, bootArgs string) error {
	payload := map[string]interface{}{
		"kernel_image_path": kernelPath,
		"boot_args":         bootArgs,
	}
	return c.putRequest("/boot-source", payload)
}

// PutDrive configures a virtual block device attached to the VM.
func (c *FirecrackerClient) PutDrive(driveID, hostPath string, isRootDevice, isReadOnly bool) error {
	payload := map[string]interface{}{
		"drive_id":       driveID,
		"path_on_host":   hostPath,
		"is_root_device": isRootDevice,
		"is_read_only":   isReadOnly,
	}
	return c.putRequest(fmt.Sprintf("/drives/%s", driveID), payload)
}

// PutNetworkInterface configures a virtual network interface attached to the VM.
func (c *FirecrackerClient) PutNetworkInterface(ifID, guestMAC, hostDevName string) error {
	payload := map[string]interface{}{
		"if_id":        ifID,
		"guest_mac":    guestMAC,
		"host_dev_name": hostDevName,
	}
	return c.putRequest(fmt.Sprintf("/network-interfaces/%s", ifID), payload)
}

// PutVsock configures a vsock for guest<->host communication.
func (c *FirecrackerClient) PutVsock(guestCID uint32, udsPath string) error {
	payload := map[string]interface{}{
		"guest_cid": guestCID,
		"uds_path":  udsPath,
	}
	return c.putRequest("/vsock", payload)
}

// StartInstance starts the VM.
func (c *FirecrackerClient) StartInstance() error {
	payload := map[string]interface{}{
		"action_type": "InstanceStart",
	}
	return c.postRequest("/actions", payload)
}

// CreateSnapshot creates a snapshot of the VM state.
func (c *FirecrackerClient) CreateSnapshot(full bool, snapPath, memPath string) error {
	payload := map[string]interface{}{
		"snapshot_type":   "Full",
		"path":            snapPath,
		"mem_file_path":   memPath,
		"snapshot_path":   snapPath,
	}
	return c.putRequest("/snapshot/create", payload)
}

// LoadSnapshot loads a previously saved snapshot into the VM.
func (c *FirecrackerClient) LoadSnapshot(full bool, snapPath, memPath string) error {
	payload := map[string]interface{}{
		"snapshot_type": "Full",
		"resume_vm":     true,
		"snapshot_path": snapPath,
		"mem_file_path": memPath,
	}
	return c.putRequest("/snapshot/load", payload)
}

// PauseVM pauses the running VM.
func (c *FirecrackerClient) PauseVM() error {
	payload := map[string]interface{}{
		"vm_state": "Paused",
	}
	return c.putRequest("/vm", payload)
}

// ResumeVM resumes a paused VM.
func (c *FirecrackerClient) ResumeVM() error {
	payload := map[string]interface{}{
		"vm_state": "Resumed",
	}
	return c.putRequest("/vm", payload)
}

// GetVMState returns the current VM state ("Running", "Paused", etc.).
func (c *FirecrackerClient) GetVMState() (string, error) {
	var result struct {
		VMState string `json:"vm_state"`
	}
	if err := c.getRequest("/vm", &result); err != nil {
		return "", err
	}
	return result.VMState, nil
}

// WaitForVMState polls the VM state until it matches the expected value or the timeout elapses.
func (c *FirecrackerClient) WaitForVMState(expected string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	interval := 200 * time.Millisecond

	for {
		state, err := c.GetVMState()
		if err != nil {
			return fmt.Errorf("firecracker: wait for state %q: %w", expected, err)
		}

		if state == expected {
			return nil
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("firecracker: VM state did not reach %q within %s (current: %q)", expected, timeout, state)
		}

		time.Sleep(interval)
	}
}

// Quit sends the DELETE request to gracefully shut down the Firecracker process.
func (c *FirecrackerClient) Quit() error {
	return c.deleteRequest("/")
}
