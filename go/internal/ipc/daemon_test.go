package ipc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func testKernel(t *testing.T) string {
	t.Helper()
	kernel := os.Getenv("SIALKI_TEST_KERNEL")
	if kernel == "" {
		t.Skip("SIALKI_TEST_KERNEL is required for daemon process tests")
	}
	return kernel
}

func TestDaemonRejectsWrongTransportBearer(t *testing.T) {
	kernel := testKernel(t)
	client, err := Start(t.Context(), kernel, t.TempDir(), "")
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

	impostor := &Client{endpoint: client.endpoint, bearer: client.bearer}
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

func TestDaemonGeneratesFreshControllerProofOnEachLaunch(t *testing.T) {
	kernel := testKernel(t)
	root := t.TempDir()
	proofPath := filepath.Join(t.TempDir(), "proof")
	launch := func() [secretBytes]byte {
		client, err := Start(t.Context(), kernel, root, proofPath)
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
	kernel := testKernel(t)
	root := t.TempDir()
	descriptor := filepath.Join(t.TempDir(), "endpoint")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	launcher := exec.CommandContext(ctx, os.Args[0])
	launcher.Env = append(os.Environ(),
		"SIALKI_TEST_IPC_HELPER_ENDPOINT="+descriptor,
		"SIALKI_TEST_IPC_HELPER_ROOT="+root,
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
	waitForDaemonTest(t, ctx, "launcher to publish a working endpoint", func(attempt context.Context) bool {
		select {
		case <-stopped:
			t.Fatalf("test launcher exited before readiness: %v", launcherErr)
		default:
		}
		var err error
		observer, err = Attach(attempt, descriptor)
		return err == nil
	})
	defer observer.Close()
	if err := launcher.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-stopped

	shutdown, cancelShutdown := context.WithTimeout(ctx, 8*time.Second)
	defer cancelShutdown()
	waitForDaemonTest(t, shutdown, "daemon endpoint to disappear", func(attempt context.Context) bool {
		if runtime.GOOS != "windows" {
			_, err := os.Lstat(observer.endpoint)
			return errors.Is(err, os.ErrNotExist)
		}
		conn, err := dial(attempt, observer.endpoint)
		if err == nil {
			_ = conn.Close()
		}
		return errors.Is(err, os.ErrNotExist)
	})

	reopened, err := Start(ctx, kernel, root, "")
	if err != nil {
		t.Fatalf("could not reopen the ledger after launcher exit: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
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
	client, err := Start(context.Background(), os.Getenv("SIALKI_TEST_KERNEL"), os.Getenv("SIALKI_TEST_IPC_HELPER_ROOT"), "")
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
