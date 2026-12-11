package ipc

import "testing"

func TestLinuxPrivateStateRequiresKnownLocalFilesystem(t *testing.T) {
	for _, magic := range []uint64{
		0xef53, 0x58465342, 0x9123683e, 0xf2f52010, 0x01021994, 0x2fc12fc1, 0xca451a4e,
	} {
		if !localLinuxFilesystem(magic) {
			t.Errorf("local filesystem %#x was refused", magic)
		}
	}
	for _, magic := range []uint64{
		0x5346414f, 0x6969, 0x517b, 0xff534d42, 0xfe534d42, 0x65735546, 0x01021997,
		0x794c7630, 0xdeadbeef, 0x10000ef53,
	} {
		if localLinuxFilesystem(magic) {
			t.Errorf("unapproved filesystem %#x was accepted", magic)
		}
	}
}
