//go:build linux || darwin

package audit

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAuditRejectsFIFO(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	id := "snap_20010101T000000Z_00000000"
	path := filepath.Join(store.Directory, id+".whodis.json")
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(path); err == nil {
		t.Fatal("accepted FIFO policy")
	}
	if _, err := store.Get(id); err == nil {
		t.Fatal("accepted FIFO snapshot")
	}
	if items, err := store.List(); err != nil || len(items) != 0 {
		t.Fatalf("list %#v: %v", items, err)
	}
	if err := store.Remove(id); err == nil {
		t.Fatal("removed FIFO")
	}
}
