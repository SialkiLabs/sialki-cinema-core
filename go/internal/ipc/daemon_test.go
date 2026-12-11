package ipc

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	pb "github.com/sialki-labs/sialki-cinema-core/go/gen/sialki/cinema/v1"
)

func testKernel(t *testing.T) string {
	t.Helper()
	kernel := os.Getenv("SIALKI_TEST_KERNEL")
	if kernel == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("SIALKI_TEST_KERNEL is required for daemon process tests in CI")
		}
		t.Skip("SIALKI_TEST_KERNEL is required for daemon process tests")
	}
	return kernel
}

func testState(t *testing.T, kernel string) string {
	t.Helper()
	parent := t.TempDir()
	if runtime.GOOS == "windows" {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		parent, err = os.MkdirTemp(home, "sialki-test-state-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(parent) })
	}
	parent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(parent, "state")
	if output, err := exec.Command(kernel, "--provision-state", state).CombinedOutput(); err != nil {
		t.Fatalf("provision test state: %v\n%s", err, output)
	}
	return state
}

func TestDaemonRejectsWrongTransportBearer(t *testing.T) {
	kernel := testKernel(t)
	client, err := Start(t.Context(), kernel, t.TempDir(), testState(t, kernel), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Error(err)
		}
	})
	if runtime.GOOS != "windows" {
		socket, err := os.Lstat(client.endpoint)
		if err != nil || socket.Mode().Type() != os.ModeSocket || socket.Mode().Perm() != 0600 {
			t.Fatalf("kernel socket is not owner only: %v, %v", socket, err)
		}
		dir, err := os.Lstat(filepath.Dir(client.endpoint))
		if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
			t.Fatalf("kernel socket directory is not owner only: %v, %v", dir, err)
		}
	}

	impostor := &Client{endpoint: client.endpoint, bearer: client.bearer, pid: client.pid}
	impostor.bearer[0] ^= 0xff
	attempt, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := impostor.ping(attempt); err == nil || attempt.Err() != nil {
		t.Fatalf("unauthenticated ping should be promptly rejected: %v", err)
	}
	if err := client.ping(t.Context()); err != nil {
		t.Fatalf("authenticated ping after rejection failed: %v", err)
	}
}

func TestUnauthenticatedFramesDoNotBlockReadyDaemon(t *testing.T) {
	kernel := testKernel(t)
	client, err := Start(t.Context(), kernel, t.TempDir(), testState(t, kernel), "")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	stalled, err := dial(t.Context(), client.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	if _, err := stalled.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	oversized, err := dial(t.Context(), client.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer oversized.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 800*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := oversized.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], MaxFrameBytes)
	if _, err := oversized.Write(size[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := oversized.Read(make([]byte, 1)); err == nil || ctx.Err() != nil {
		t.Fatalf("oversized prelude did not close promptly: %v", err)
	}
	if err := client.ping(ctx); err != nil {
		t.Fatalf("valid client could not progress during a stalled prelude: %v", err)
	}
}

func TestDaemonGeneratesFreshControllerProofOnEachLaunch(t *testing.T) {
	kernel := testKernel(t)
	root := t.TempDir()
	state := testState(t, kernel)
	proofPath := filepath.Join(state, "control", "proof")
	launch := func() [secretBytes]byte {
		client, err := Start(t.Context(), kernel, root, state, proofPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		proof, err := ReadControllerProof(proofPath)
		if err != nil {
			t.Fatal(err)
		}
		if proof == client.bearer {
			t.Fatal("controller proof matched the transport credential")
		}
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(proofPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("controller proof remained after daemon shutdown")
		}
		return proof
	}
	if launch() == launch() {
		t.Fatal("repeated launches issued the same controller proof")
	}
}

func TestDaemonStopsAfterLauncherIsKilled(t *testing.T) {
	for _, phase := range []string{"bootstrap", "idle", "active"} {
		t.Run(phase, func(t *testing.T) { checkDaemonExit(t, phase) })
	}
}

func checkDaemonExit(t *testing.T, phase string) {
	kernel := testKernel(t)
	root := t.TempDir()
	state := testState(t, kernel)
	descriptor := filepath.Join(state, "control", "endpoint")
	proofFile := filepath.Join(state, "control", "proof")
	pidFile := filepath.Join(state, "bootstrap-pid")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	launcher := exec.CommandContext(ctx, os.Args[0])
	launcher.Env = append(os.Environ(),
		"SIALKI_TEST_IPC_HELPER_ENDPOINT="+descriptor,
		"SIALKI_TEST_IPC_HELPER_ROOT="+root,
		"SIALKI_TEST_IPC_HELPER_STATE="+state,
		"SIALKI_TEST_IPC_HELPER_PHASE="+phase,
	)
	launcher.Stderr = os.Stderr
	if err := launcher.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	var launcherErr error
	go func() {
		launcherErr = launcher.Wait()
		close(stopped)
	}()
	defer func() {
		_ = launcher.Process.Kill()
		<-stopped
	}()

	var observer *Client
	var pid int
	waitForDaemonTest(t, ctx, "launcher to publish the daemon PID", func(attempt context.Context) bool {
		select {
		case <-stopped:
			t.Fatalf("test launcher exited before readiness: %v", launcherErr)
		default:
		}
		if phase == "bootstrap" {
			raw, err := os.ReadFile(pidFile)
			if err != nil {
				return false
			}
			pid, err = strconv.Atoi(string(raw))
			return err == nil && pid > 1
		}
		var err error
		observer, err = Attach(attempt, descriptor)
		if err == nil {
			pid = observer.pid
		}
		return err == nil
	})
	exited, release := trackProcessExit(t, pid)
	defer release()
	var active chan error
	var priorSession string
	const project = "PRJ-CRASH-WAL"
	unlock := func() {}
	defer func() { unlock() }()
	if observer != nil {
		defer observer.Close()
		proof, err := ReadControllerProof(proofFile)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(proof[:])
		opened, err := initTestProject(ctx, observer, proof, project)
		priorSession = opened.GetProjectInit().GetSessionId()
		if err != nil || priorSession == "" {
			t.Fatalf("could not open the original project: %v, %v", opened, err)
		}
		if phase == "active" {
			unlock = holdLedgerWrite(t, filepath.Join(state, "sialki-ledger.db-shm"))
			active = make(chan error, 1)
			go func() {
				_, err := initTestProject(ctx, observer, proof, "PRJ-ACTIVE")
				active <- err
			}()
			waitForDaemonTest(t, ctx, "request to enter the kernel before its ledger write", func(context.Context) bool {
				_, err := os.Stat(filepath.Join(root, "projects", "PRJ-ACTIVE"))
				return err == nil
			})
			select {
			case err := <-active:
				t.Fatalf("dispatch ended before the launcher was killed: %v", err)
			default:
			}
		}
	}
	if err := launcher.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-stopped

	shutdown, cancelShutdown := context.WithTimeout(ctx, 3*time.Second)
	defer cancelShutdown()
	waitForDaemonTest(t, shutdown, "daemon PID to exit", func(context.Context) bool {
		return exited()
	})
	unlock()
	unlock = func() {}
	if active != nil {
		select {
		case err := <-active:
			if err == nil {
				t.Fatal("active dispatch completed after launcher death")
			}
		case <-shutdown.Done():
			t.Fatal("active dispatch connection survived daemon exit")
		}
	}

	if phase == "bootstrap" {
		return
	}
	newProofFile := filepath.Join(state, "control", "reopened-proof")
	reopened, err := Start(ctx, kernel, root, state, newProofFile)
	if err != nil {
		t.Fatalf("could not reopen the ledger after launcher exit: %v", err)
	}
	defer reopened.Close()
	newProof, err := ReadControllerProof(newProofFile)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(newProof[:])
	blocked, err := initTestProject(ctx, reopened, newProof, project)
	if err != nil || blocked.GetError().GetCode() != "SESSION_UNSETTLED" ||
		!strings.Contains(blocked.GetError().GetMessage(), priorSession) {
		t.Fatalf("expected the prior session to block reopening: %v, %v", blocked, err)
	}
	closed, err := reopened.Call(ctx, &pb.KernelRequest{
		ControllerProof: newProof[:],
		Operation: &pb.KernelRequest_SessionClose{SessionClose: &pb.SessionCloseRequest{
			ProjectId: project, SessionId: priorSession,
		}},
	})
	if err != nil || closed.GetSessionClose() == nil {
		t.Fatalf("could not settle the prior session: %v, %v", closed, err)
	}
	opened, err := initTestProject(ctx, reopened, newProof, project)
	newSession := opened.GetProjectInit().GetSessionId()
	if err != nil || newSession == "" || newSession == priorSession {
		t.Fatalf("durable project did not reopen with a new session: %v, %v", opened, err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func initTestProject(ctx context.Context, client *Client, proof [secretBytes]byte, project string) (*pb.KernelResponse, error) {
	return client.Call(ctx, &pb.KernelRequest{ControllerProof: proof[:],
		Operation: &pb.KernelRequest_ProjectInit{ProjectInit: &pb.ProjectInitRequest{ProjectId: project}},
	})
}

func TestMain(m *testing.M) {
	if descriptor := os.Getenv("SIALKI_TEST_IPC_HELPER_ENDPOINT"); descriptor != "" {
		if err := runDaemonLauncherHelper(descriptor); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runDaemonLauncherHelper(descriptor string) error {
	kernel := os.Getenv("SIALKI_TEST_KERNEL")
	root := os.Getenv("SIALKI_TEST_IPC_HELPER_ROOT")
	state := os.Getenv("SIALKI_TEST_IPC_HELPER_STATE")
	if os.Getenv("SIALKI_TEST_IPC_HELPER_PHASE") == "bootstrap" {
		return holdBootstrap(kernel, root, state)
	}
	client, err := Start(context.Background(), kernel, root, state, filepath.Join(state, "control", "proof"))
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.PublishEndpoint(descriptor); err != nil {
		return err
	}
	time.Sleep(35 * time.Second)
	return errors.New("test launcher was never killed")
}

func holdBootstrap(kernel, root, state string) error {
	endpoint, cleanup, err := newEndpoint()
	if err != nil {
		return err
	}
	defer cleanup()
	child := exec.Command(kernel, "--root", root, "--state-dir", state, "--endpoint", endpoint,
		"--parent-pid", strconv.Itoa(os.Getpid()))
	input, err := child.StdinPipe()
	if err != nil {
		return err
	}
	defer input.Close()
	if err := child.Start(); err != nil {
		return err
	}
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	}()
	release, err := bindChild(child)
	if err != nil {
		return err
	}
	if release != nil {
		defer release()
	}
	if err := os.WriteFile(filepath.Join(state, "bootstrap-pid"), []byte(strconv.Itoa(child.Process.Pid)), 0600); err != nil {
		return err
	}
	time.Sleep(35 * time.Second)
	return errors.New("bootstrap test launcher was never killed")
}

func TestSubstitutedAndStalePeersFailAtReadinessAndOnEachCall(t *testing.T) {
	kernel := testKernel(t)
	launch := func() *Client {
		t.Helper()
		client, err := Start(t.Context(), kernel, t.TempDir(), testState(t, kernel), "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		return client
	}
	original, other := launch(), launch()
	substituted := &Client{endpoint: other.endpoint, pid: original.pid, bearer: original.bearer, child: original.child}
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	if err := substituted.waitReady(ctx); err == nil {
		t.Fatal("a substituted daemon passed readiness")
	}
	if err := substituted.ping(t.Context()); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected native peer rejection before request: %v", err)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(other.child.control.path, "stale")
	file, err := other.child.control.create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(file).Encode(descriptor{Endpoint: other.endpoint, PID: other.pid, Bearer: original.bearer[:]}); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Attach(t.Context(), path); err == nil || !strings.Contains(err.Error(), "launch identity") {
		t.Fatalf("expected stale launch credential rejection: %v", err)
	}
	if err := other.ping(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func waitForDaemonTest(t *testing.T, ctx context.Context, description string, ready func(context.Context) bool) {
	t.Helper()
	retry := time.NewTicker(30 * time.Millisecond)
	defer retry.Stop()
	for {
		attempt, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		ok := ready(attempt)
		cancel()
		if ok {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s: %v", description, ctx.Err())
		case <-retry.C:
		}
	}
}
