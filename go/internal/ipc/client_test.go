package ipc

import (
	"bytes"
	"encoding/binary"
	"io"
	"path/filepath"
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
	path := filepath.Join(t.TempDir(), "controller-proof")
	proof := [secretBytes]byte{0xc7, 0x4a}
	if _, err := writeControllerProof(path, proof); err != nil {
		t.Fatal(err)
	}
	if _, err := writeControllerProof(path, [secretBytes]byte{}); err == nil {
		t.Fatal("overwrote the proof file")
	}
	got, err := ReadControllerProof(path)
	if err != nil || got != proof {
		t.Fatalf("could not recover the original proof: %v", err)
	}

	wrongSize := path + ".short"
	short, err := createPrivateFile(wrongSize)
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
