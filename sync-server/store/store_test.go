package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestDiskPersistenceAndReload(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	const cid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := st.SetBirthday(cid, "bday-1"); err != nil {
		t.Fatalf("set birthday: %v", err)
	}
	stored, err := st.Commit(cid, []*Item{
		{ID: "i1", Name: "one", DataType: 32904, Specifics: []byte("enc-1")},
		{ID: "i2", Name: "two", DataType: 32904, Specifics: []byte("enc-2")},
	})
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if len(stored) != 2 || stored[1].Version != 2 {
		t.Fatalf("unexpected stored items: %+v", stored)
	}

	// Ensure no leftover .tmp files remain after atomic rename.
	tmps, err := filepath.Glob(filepath.Join(dir, "*.tmp"))
	if err != nil {
		t.Fatalf("glob tmp: %v", err)
	}
	if len(tmps) != 0 {
		t.Fatalf("unexpected temp files left behind: %v", tmps)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened, err := New(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	if got := reopened.Birthday(cid); got != "bday-1" {
		t.Fatalf("want birthday bday-1, got %q", got)
	}
	if got := reopened.Version(cid); got != 2 {
		t.Fatalf("want version 2, got %d", got)
	}
	items, ver := reopened.Updates(cid, 0, nil, 10)
	if ver != 2 || len(items) != 2 || string(items[0].Specifics) != "enc-1" {
		t.Fatalf("unexpected reloaded items (ver=%d): %+v", ver, items)
	}
}

func TestClearResetsChain(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	const cid = "chain-clear-test"
	if err := st.SetBirthday(cid, "bday-a"); err != nil {
		t.Fatalf("set birthday: %v", err)
	}
	if _, err := st.Commit(cid, []*Item{{ID: "i1", DataType: 1}}); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if err := st.Clear(cid); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if got := st.Birthday(cid); got != "" {
		t.Fatalf("want empty birthday after clear, got %q", got)
	}
	if got := st.Version(cid); got != 0 {
		t.Fatalf("want version 0 after clear, got %d", got)
	}
	items, _ := st.Updates(cid, 0, nil, 10)
	if len(items) != 0 {
		t.Fatalf("want 0 items after clear, got %d", len(items))
	}
}

func TestHealthCheckAndClose(t *testing.T) {
	mem, err := New("")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	if err := mem.HealthCheck(); err != nil {
		t.Fatalf("memory store should be healthy: %v", err)
	}
	if err := mem.Close(); err != nil {
		t.Fatalf("close memory store: %v", err)
	}
	if err := mem.Close(); err != nil {
		t.Fatalf("second close should be idempotent: %v", err)
	}
	if err := mem.HealthCheck(); !errors.Is(err, ErrClosed) {
		t.Fatalf("want ErrClosed after close, got %v", err)
	}
	if err := mem.SetBirthday("c1", "b1"); !errors.Is(err, ErrClosed) {
		t.Fatalf("SetBirthday after close: want ErrClosed, got %v", err)
	}
	if _, err := mem.Commit("c1", []*Item{{ID: "i1"}}); !errors.Is(err, ErrClosed) {
		t.Fatalf("Commit after close: want ErrClosed, got %v", err)
	}
	if err := mem.Clear("c1"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Clear after close: want ErrClosed, got %v", err)
	}

	dir := filepath.Join(t.TempDir(), "data")
	disk, err := New(dir)
	if err != nil {
		t.Fatalf("open disk store: %v", err)
	}
	if err := disk.HealthCheck(); err != nil {
		t.Fatalf("disk store should be healthy: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("remove dir: %v", err)
	}
	if err := disk.HealthCheck(); err == nil {
		t.Fatal("HealthCheck should fail when data directory is removed")
	}
	_ = disk.Close()
}

func TestInvalidChainIDRejected(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	badIDs := []string{"", ".", "..", "../escape", "sub/dir", `sub\dir`, "nul\x00id"}
	for _, id := range badIDs {
		if err := st.SetBirthday(id, "b"); !errors.Is(err, ErrInvalidChainID) {
			t.Fatalf("SetBirthday(%q): want ErrInvalidChainID, got %v", id, err)
		}
		if _, err := st.Commit(id, []*Item{{ID: "x"}}); !errors.Is(err, ErrInvalidChainID) {
			t.Fatalf("Commit(%q): want ErrInvalidChainID, got %v", id, err)
		}
		if err := st.Clear(id); !errors.Is(err, ErrInvalidChainID) {
			t.Fatalf("Clear(%q): want ErrInvalidChainID, got %v", id, err)
		}
	}
}

func TestReadOnlyCallsDoNotAllocateChains(t *testing.T) {
	st, err := New("")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	if got := st.Birthday("missing"); got != "" {
		t.Fatalf("want empty birthday, got %q", got)
	}
	if got := st.Version("missing"); got != 0 {
		t.Fatalf("want version 0, got %d", got)
	}
	items, ver := st.Updates("missing", 0, nil, 10)
	if len(items) != 0 || ver != 0 {
		t.Fatalf("want empty updates, got %d items ver %d", len(items), ver)
	}
	st.mu.Lock()
	count := len(st.data)
	st.mu.Unlock()
	if count != 0 {
		t.Fatalf("read-only operations allocated %d chains", count)
	}
}

func TestConcurrentAccess(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			cid := "chain-concurrent"
			for i := range 20 {
				if err := st.SetBirthday(cid, "bday"); err != nil {
					t.Errorf("worker %d set birthday: %v", worker, err)
					return
				}
				if _, err := st.Commit(cid, []*Item{
					{ID: "item", DataType: int32(i % 3), Specifics: []byte("blob")},
				}); err != nil {
					t.Errorf("worker %d commit: %v", worker, err)
					return
				}
				_, _ = st.Updates(cid, 0, nil, 10)
				_ = st.Birthday(cid)
				_ = st.Version(cid)
				if err := st.HealthCheck(); err != nil {
					t.Errorf("worker %d healthcheck: %v", worker, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
