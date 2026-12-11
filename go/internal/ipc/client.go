// Package ipc manages the private connection between the MCP gateway and the
// Rust kernel daemon.
package ipc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	pb "github.com/sialki-labs/sialki-cinema-core/go/gen/sialki/cinema/v1"
	"google.golang.org/protobuf/proto"
)

const (
	MaxFrameBytes = 64 << 20
	secretBytes   = 32
	startTimeout  = 15 * time.Second
	callTimeout   = 30 * time.Second
	stopTimeout   = 3 * time.Second
)

type descriptor struct {
	Endpoint string
	Bearer   []byte
	PID      int
}

type Client struct {
	endpoint string
	bearer   [secretBytes]byte
	pid      int
	child    *childProcess
}

type childProcess struct {
	command     *exec.Cmd
	stdin       io.WriteCloser
	done        chan struct{}
	exitErr     error
	releaseJob  func() error
	releasePath func()
	mu          sync.Mutex
	closed      bool
	descriptor  string
	fileInfo    os.FileInfo
	proofPath   string
	proofInfo   os.FileInfo
	control     *controlDirectory
}

// ReadControllerProof reads exactly 32 bytes from an owner only regular file.
func ReadControllerProof(path string) ([secretBytes]byte, error) {
	var proof [secretBytes]byte
	raw, err := readPrivateFile(path, secretBytes)
	if err != nil {
		return proof, err
	}
	defer clear(raw)
	if len(raw) != len(proof) {
		return proof, errors.New("controller proof must be exactly 32 bytes")
	}
	copy(proof[:], raw)
	return proof, nil
}

func writeControllerProof(control *controlDirectory, path string, proof [secretBytes]byte) (os.FileInfo, error) {
	defer clear(proof[:])
	file, err := control.create(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil {
		_, err = file.Write(proof[:])
	}
	err = errors.Join(err, file.Close())
	if err != nil {
		control.removeSameFile(path, info)
	}
	return info, err
}

// Start launches a kernel and waits until a protected ping succeeds.
func Start(ctx context.Context, kernelPath, root, stateDir, controllerProofFile string) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve project root: %w", err)
	}
	if stateDir == "" {
		return nil, errors.New("--state-dir is required when launching a kernel")
	}
	stateDir, err = filepath.Abs(stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve private state directory: %w", err)
	}
	var bootstrap [3 * secretBytes]byte
	defer clear(bootstrap[:])
	if _, err := rand.Read(bootstrap[:]); err != nil {
		return nil, fmt.Errorf("generate daemon credentials: %w", err)
	}
	endpoint, releasePath, err := newEndpoint()
	if err != nil {
		return nil, fmt.Errorf("create private kernel endpoint: %w", err)
	}
	command := exec.Command(kernelPath, "--root", root, "--state-dir", stateDir, "--endpoint", endpoint,
		"--parent-pid", strconv.Itoa(os.Getpid()))
	command.Stderr = os.Stderr
	stdin, err := command.StdinPipe()
	if err != nil {
		releasePath()
		return nil, fmt.Errorf("open daemon bootstrap channel: %w", err)
	}
	if err := command.Start(); err != nil {
		_ = stdin.Close()
		releasePath()
		return nil, fmt.Errorf("start kernel daemon: %w", err)
	}
	child := &childProcess{
		command: command, stdin: stdin, done: make(chan struct{}), releasePath: releasePath,
	}
	go func() {
		child.exitErr = command.Wait()
		close(child.done)
	}()
	client := &Client{endpoint: endpoint, child: child, pid: command.Process.Pid}
	copy(client.bearer[:], bootstrap[:secretBytes])
	child.releaseJob, err = bindChild(command)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("bind kernel daemon to launcher: %w", err)
	}
	// Keep the anonymous bootstrap channel open while the parent is alive.
	if _, err := stdin.Write(bootstrap[:]); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("bootstrap kernel daemon: %w", err)
	}
	if err := client.waitReady(ctx); err != nil {
		_ = client.Close()
		return nil, err
	}
	child.control, err = openControlDirectory(filepath.Join(stateDir, "control"))
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("open operator control directory: %w", err)
	}
	if controllerProofFile != "" {
		proofPath, err := filepath.Abs(controllerProofFile)
		if err == nil {
			child.proofInfo, err = writeControllerProof(child.control, proofPath, [secretBytes]byte(bootstrap[secretBytes:2*secretBytes]))
		}
		if err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("publish owner controller proof: %w", err)
		}
		child.proofPath = proofPath
	}
	return client, nil
}

func (c *Client) waitReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	retry := time.NewTicker(40 * time.Millisecond)
	defer retry.Stop()
	for {
		attempt, cancelAttempt := context.WithTimeout(ctx, 500*time.Millisecond)
		err := c.ping(attempt)
		cancelAttempt()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("kernel daemon did not become ready: %w", ctx.Err())
		case <-c.child.done:
			if c.child.exitErr != nil {
				return fmt.Errorf("kernel daemon exited before readiness: %w", c.child.exitErr)
			}
			return errors.New("kernel daemon exited before readiness")
		case <-retry.C:
		}
	}
}

func (c *Client) ping(ctx context.Context) error {
	req := &pb.KernelRequest{Operation: &pb.KernelRequest_Ping{Ping: &pb.PingRequest{}}}
	resp, err := c.Call(ctx, req)
	if err != nil {
		return err
	}
	if resp.GetPing() == nil || resp.GetError() != nil {
		return errors.New("kernel daemon rejected readiness check")
	}
	return nil
}

// Call opens one authenticated connection for one typed request and response.
func (c *Client) Call(ctx context.Context, req *pb.KernelRequest) (*pb.KernelResponse, error) {
	if req == nil || req.Operation == nil || proto.Size(req) > MaxFrameBytes-secretBytes-2 {
		return nil, errors.New("invalid kernel request or frame size")
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	conn, err := dial(ctx, c.endpoint)
	if err != nil {
		return nil, fmt.Errorf("connect to kernel daemon: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set kernel connection deadline: %w", err)
	}
	if err := c.authenticate(conn); err != nil {
		return nil, fmt.Errorf("authenticate kernel daemon: %w", err)
	}
	copyReq := proto.CloneOf(req)
	copyReq.TransportBearer = c.bearer[:]
	raw, err := proto.Marshal(copyReq)
	if err != nil {
		return nil, fmt.Errorf("encode kernel request: %w", err)
	}
	defer clear(raw)
	if err := writeFrame(conn, raw); err != nil {
		return nil, fmt.Errorf("write kernel request: %w", err)
	}
	reply, err := readFrame(conn)
	if err != nil {
		return nil, fmt.Errorf("read kernel response: %w", err)
	}
	resp := new(pb.KernelResponse)
	if err := proto.Unmarshal(reply, resp); err != nil {
		return nil, fmt.Errorf("decode kernel response: %w", err)
	}
	if (resp.GetError() == nil) == (resp.Result == nil) {
		return nil, errors.New("invalid kernel response")
	}
	return resp, nil
}

func writeFrame(dst io.Writer, frame []byte) error {
	if len(frame) == 0 || len(frame) > MaxFrameBytes {
		return errors.New("invalid kernel frame size")
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(frame)))
	if _, err := io.Copy(dst, bytes.NewReader(header[:])); err != nil {
		return err
	}
	_, err := io.Copy(dst, bytes.NewReader(frame))
	return err
}

func readFrame(src io.Reader) ([]byte, error) {
	return readBoundedFrame(src, MaxFrameBytes)
}

func readBoundedFrame(src io.Reader, limit uint32) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(src, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > limit {
		return nil, errors.New("invalid kernel frame size")
	}
	frame := make([]byte, size)
	_, err := io.ReadFull(src, frame)
	return frame, err
}

// PublishEndpoint exports only the transport credential to a new private file.
func (c *Client) PublishEndpoint(path string) error {
	if c.child == nil {
		return errors.New("only the kernel launcher may publish its endpoint")
	}
	child := c.child
	child.mu.Lock()
	defer child.mu.Unlock()
	if child.closed || child.descriptor != "" {
		return errors.New("kernel endpoint is closed or already published")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	file, err := child.control.create(path)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err == nil {
		err = json.NewEncoder(file).Encode(descriptor{Endpoint: c.endpoint, Bearer: c.bearer[:], PID: c.pid})
	}
	err = errors.Join(err, file.Close())
	if err != nil {
		child.control.removeSameFile(path, info)
		return err
	}
	child.descriptor, child.fileInfo = path, info
	return nil
}

// Attach opens an explicitly published endpoint without taking process ownership.
func Attach(ctx context.Context, endpointFile string) (*Client, error) {
	raw, err := readPrivateFile(endpointFile, 1024)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var saved descriptor
	err = json.Unmarshal(raw, &saved)
	defer clear(saved.Bearer)
	if err != nil {
		return nil, errors.New("invalid kernel endpoint descriptor")
	}
	if len(saved.Bearer) != secretBytes || saved.PID <= 1 || !validEndpoint(saved.Endpoint) {
		return nil, errors.New("invalid kernel endpoint descriptor")
	}
	client := &Client{endpoint: saved.Endpoint, pid: saved.PID}
	copy(client.bearer[:], saved.Bearer)
	if err := client.ping(ctx); err != nil {
		return nil, err
	}
	return client, nil
}

// Close stops and reaps a kernel owned by this client.
func (c *Client) Close() error {
	if c.child == nil {
		return nil
	}
	child := c.child
	child.mu.Lock()
	defer child.mu.Unlock()
	if child.closed {
		return nil
	}
	child.closed = true
	if child.control != nil {
		defer child.control.close()
		child.control.removeSameFile(child.descriptor, child.fileInfo)
		child.control.removeSameFile(child.proofPath, child.proofInfo)
	}
	_ = child.stdin.Close()
	timer := time.NewTimer(stopTimeout)
	defer timer.Stop()
	select {
	case <-child.done:
	case <-timer.C:
		var jobErr error
		if child.releaseJob != nil {
			jobErr = child.releaseJob()
			child.releaseJob = nil
		}
		killErr := child.command.Process.Kill()
		select {
		case <-child.done:
		case <-time.After(stopTimeout):
			return errors.Join(errors.New("kernel daemon did not stop"), jobErr, killErr)
		}
		child.releasePath()
		return errors.Join(child.exitErr, jobErr)
	}
	child.releasePath()
	if child.releaseJob != nil {
		return errors.Join(child.exitErr, child.releaseJob())
	}
	return child.exitErr
}

func readPrivateFile(path string, capBytes int64) ([]byte, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	control, err := openControlDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer control.close()
	file, err := control.open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, capBytes+1))
	if err != nil {
		clear(raw)
		return nil, err
	}
	if int64(len(raw)) > capBytes {
		clear(raw)
		return nil, errors.New("private IPC file exceeds its allowed size")
	}
	return raw, nil
}
