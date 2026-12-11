package ipc

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFrameEncoding(t *testing.T) {
	payload := []byte{0x08, 0x01}
	var wire bytes.Buffer
	if err := writeFrame(&wire, payload); err != nil {
		t.Fatal(err)
	}
	want := append([]byte{0, 0, 0, byte(len(payload))}, payload...)
	if !bytes.Equal(wire.Bytes(), want) {
		t.Fatalf("wire frame = %x, want %x", wire.Bytes(), want)
	}
	got, err := readFrame(&wire)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("readFrame = %x, %v", got, err)
	}
}

func TestControlRefusesRedirectedParentDuringAccessAndCleanup(t *testing.T) {
	kernel := testKernel(t)
	realState, redirectState := testState(t, kernel), testState(t, kernel)
	real := filepath.Join(realState, "control")
	redirect := filepath.Join(redirectState, "redirect")
	control, err := openControlDirectory(real)
	if err != nil {
		t.Fatal(err)
	}
	defer control.close()
	proof := [secretBytes]byte{0x11}
	path := filepath.Join(real, "proof")
	info, err := writeControllerProof(control, path, proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realState, redirect); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("create required directory link: %v", err)
		}
		t.Logf("directory link fixture unavailable: %v", err)
	} else if _, err := ReadControllerProof(filepath.Join(redirect, "control", "proof")); err == nil {
		t.Fatal("read a controller proof through a redirected ancestor")
	}
	detached := filepath.Join(realState, "detached")
	if runtime.GOOS == "windows" {
		if err := os.Rename(real, detached); err == nil {
			t.Fatal("the verified Windows control directory could be replaced")
		}
		return
	}
	if err := os.Rename(real, detached); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(detached, real); err != nil {
		t.Fatal(err)
	}
	control.removeSameFile(path, info)
	if _, err := os.Stat(filepath.Join(detached, "proof")); err != nil {
		t.Fatalf("cleanup removed the file through a redirected parent: %v", err)
	}
}

func TestFrameRejectsInvalidSizesAndTruncation(t *testing.T) {
	for _, size := range []uint32{0, MaxFrameBytes + 1} {
		var prefix [4]byte
		binary.BigEndian.PutUint32(prefix[:], size)
		if _, err := readFrame(bytes.NewReader(prefix[:])); err == nil {
			t.Fatalf("accepted invalid frame size %d", size)
		}
	}
	if _, err := readFrame(bytes.NewReader([]byte{0, 0, 0, 2, 0x08})); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated frame error = %v", err)
	}
	if err := writeFrame(io.Discard, nil); err == nil {
		t.Fatal("accepted an empty outgoing frame")
	}
}

func TestControllerProofRequiresPrivateExactFile(t *testing.T) {
	controlPath := filepath.Join(testState(t, testKernel(t)), "control")
	control, err := openControlDirectory(controlPath)
	if err != nil {
		t.Fatal(err)
	}
	defer control.close()
	path := filepath.Join(controlPath, "controller-proof")
	proof := [secretBytes]byte{0xc7, 0x4a}
	if _, err := writeControllerProof(control, path, proof); err != nil {
		t.Fatal(err)
	}
	if _, err := writeControllerProof(control, path, [secretBytes]byte{}); err == nil {
		t.Fatal("overwrote the proof file")
	}
	got, err := ReadControllerProof(path)
	if err != nil || got != proof {
		t.Fatalf("could not recover the original proof: %v", err)
	}

	wrongSize := path + ".short"
	short, err := control.create(wrongSize)
	if err != nil {
		t.Fatal(err)
	}
	if err := short.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadControllerProof(wrongSize); err == nil {
		t.Fatal("accepted a malformed proof")
	}
}
