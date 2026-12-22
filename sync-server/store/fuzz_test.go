package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzStorePutGetApply(f *testing.F) {
	f.Add("chain-valid-01", "item-1", "parent-0", "Bookmark", int32(32904), false, false, []byte("opaque-blob"), int64(0), 10, uint8(0))
	f.Add("chain-valid-02", "item-tombstone", "", "", int32(0), true, false, []byte{}, int64(-1), 0, uint8(0x03))
	f.Add("chain-valid-03", "", "p", "Folder", int32(-42), false, true, []byte{0x00, 0xff, 0xfe}, int64(1), 1, uint8(0x07))
	f.Add("", "item-1", "", "", int32(1), false, false, []byte("x"), int64(0), 5, uint8(0))
	f.Add(".", "item-1", "", "", int32(1), false, false, []byte("x"), int64(0), 5, uint8(0))
	f.Add("..", "item-1", "", "", int32(1), false, false, []byte("x"), int64(0), 5, uint8(0))
	f.Add("../escape", "item-1", "", "", int32(1), false, false, []byte("x"), int64(0), 5, uint8(0))
	f.Add(`sub\dir`, "item-1", "", "", int32(1), false, false, []byte("x"), int64(0), 5, uint8(0))
	f.Add("nul\x00id", "item-1", "", "", int32(1), false, false, []byte("x"), int64(0), 5, uint8(0))
	f.Add("chain-roundtrip", "k-json", "root", "Name", int32(32904), false, false, []byte("payload"), int64(0), 500, uint8(0xAA))

	f.Fuzz(func(
		t *testing.T,
		chainID string,
		itemID string,
		parentID string,
		name string,
		dataType int32,
		deleted bool,
		folder bool,
		specifics []byte,
		sinceVersion int64,
		limit int,
		opMask uint8,
	) {
		// Bound slice size so fuzzing stays fast and within realistic sync items.
		if len(specifics) > 32<<10 {
			specifics = specifics[:32<<10]
		}
		if len(itemID) > 1024 {
			itemID = itemID[:1024]
		}
		if len(chainID) > 512 {
			chainID = chainID[:512]
		}

		st, err := New("")
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		unsafeID := chainID == "" || chainID == "." || chainID == ".." ||
			strings.ContainsAny(chainID, `/\`+"\x00")

		if unsafeID {
			if err := st.SetBirthday(chainID, "bday"); !errors.Is(err, ErrInvalidChainID) {
				t.Fatalf("SetBirthday(%q): want ErrInvalidChainID, got %v", chainID, err)
			}
			if _, err := st.Commit(chainID, []*Item{{ID: itemID}}); !errors.Is(err, ErrInvalidChainID) {
				t.Fatalf("Commit(%q): want ErrInvalidChainID, got %v", chainID, err)
			}
			if err := st.Clear(chainID); !errors.Is(err, ErrInvalidChainID) {
				t.Fatalf("Clear(%q): want ErrInvalidChainID, got %v", chainID, err)
			}
			if got := st.Birthday(chainID); got != "" {
				t.Fatalf("Birthday(%q) on empty store = %q, want empty", chainID, got)
			}
			if got := st.Version(chainID); got != 0 {
				t.Fatalf("Version(%q) on empty store = %d, want 0", chainID, got)
			}
			if items, ver := st.Updates(chainID, sinceVersion, nil, limit); len(items) != 0 || ver != 0 {
				t.Fatalf("Updates(%q) on empty store = (%d, %d), want (0, 0)", chainID, len(items), ver)
			}
			st.mu.Lock()
			allocated := len(st.data)
			st.mu.Unlock()
			if allocated != 0 {
				t.Fatalf("invalid/read-only operations allocated %d chains", allocated)
			}
			return
		}

		if err := st.SetBirthday(chainID, "bday-"+name); err != nil {
			t.Fatalf("SetBirthday(%q): %v", chainID, err)
		}
		if got := st.Birthday(chainID); got != "bday-"+name {
			t.Fatalf("Birthday mismatch: want %q, got %q", "bday-"+name, got)
		}

		// Build a mixed batch: primary item, optional overwrite/tombstone, and optional second item.
		var batch []*Item
		if opMask&0x04 == 0 {
			batch = append(batch, &Item{
				ID:        itemID,
				ParentID:  parentID,
				Name:      name,
				DataType:  dataType,
				Deleted:   deleted,
				Folder:    folder,
				Specifics: append([]byte(nil), specifics...),
				Ctime:     sinceVersion,
				Mtime:     sinceVersion + 1,
			})
			if opMask&0x01 != 0 {
				// Overwrite the same item ID as a tombstone in the same batch.
				batch = append(batch, &Item{
					ID:        itemID,
					ParentID:  parentID,
					Name:      name,
					DataType:  dataType,
					Deleted:   true,
					Folder:    false,
					Specifics: nil,
				})
			}
			if opMask&0x02 != 0 {
				batch = append(batch, &Item{
					ID:        itemID + "-second",
					ParentID:  itemID,
					Name:      "second",
					DataType:  dataType + 1,
					Deleted:   false,
					Folder:    !folder,
					Specifics: []byte("second"),
				})
			}
		}

		stored, err := st.Commit(chainID, batch)
		if err != nil {
			t.Fatalf("Commit: %v", err)
		}
		if len(stored) != len(batch) {
			t.Fatalf("Commit returned %d items, want %d", len(stored), len(batch))
		}
		var prevVer int64
		for i, item := range stored {
			if item.Version <= prevVer {
				t.Fatalf("non-monotonic version at index %d: %d <= %d", i, item.Version, prevVer)
			}
			prevVer = item.Version
		}
		if gotVer := st.Version(chainID); gotVer != prevVer {
			t.Fatalf("Version(%q) = %d, want %d", chainID, gotVer, prevVer)
		}

		var filter map[int32]bool
		if opMask&0x08 != 0 {
			filter = map[int32]bool{dataType: true}
		}
		gotItems, currentVer := st.Updates(chainID, sinceVersion, filter, limit)
		if currentVer != prevVer {
			t.Fatalf("Updates returned currentVer=%d, want %d", currentVer, prevVer)
		}
		if limit > 0 && len(gotItems) > limit {
			t.Fatalf("Updates exceeded limit %d: got %d", limit, len(gotItems))
		}
		var lastOutVer int64
		for i, item := range gotItems {
			if item.Version <= sinceVersion {
				t.Fatalf("Updates returned stale item version %d <= since %d", item.Version, sinceVersion)
			}
			if i > 0 && item.Version <= lastOutVer {
				t.Fatalf("Updates not strictly sorted ascending: %d <= %d", item.Version, lastOutVer)
			}
			if len(filter) > 0 && !filter[item.DataType] {
				t.Fatalf("Updates returned filtered-out data type %d", item.DataType)
			}
			lastOutVer = item.Version
			// Mutate returned struct to ensure caller cannot corrupt internal store state.
			item.Name = "mutated-by-caller"
			item.Version = -1
		}

		// Periodically verify JSON serialization round-trip (matches disk persistence format).
		if opMask&0xF0 == 0xA0 {
			st.mu.Lock()
			raw, marshalErr := json.Marshal(st.data[chainID])
			st.mu.Unlock()
			if marshalErr != nil {
				t.Fatalf("json.Marshal chain failed: %v", marshalErr)
			}
			decoded := &chain{Items: map[string]*Item{}}
			if unmarshalErr := json.Unmarshal(raw, decoded); unmarshalErr != nil {
				t.Fatalf("json.Unmarshal chain failed: %v", unmarshalErr)
			}
			if decoded.Version != prevVer {
				t.Fatalf("JSON round-trip version mismatch: %d vs %d", decoded.Version, prevVer)
			}
			if len(batch) == 1 && utf8.ValidString(itemID) {
				gotItem, ok := decoded.Items[itemID]
				if !ok || gotItem == nil {
					t.Fatalf("JSON round-trip lost valid UTF-8 item %q", itemID)
				}
				if !bytes.Equal(gotItem.Specifics, specifics) &&
					(len(gotItem.Specifics) != 0 || len(specifics) != 0) {
					t.Fatalf("JSON round-trip specifics mismatch")
				}
			}
		}

		if opMask&0x10 != 0 {
			if err := st.Clear(chainID); err != nil {
				t.Fatalf("Clear: %v", err)
			}
			if st.Version(chainID) != 0 || st.Birthday(chainID) != "" {
				t.Fatalf("Clear did not reset chain state")
			}
			afterClear, ver := st.Updates(chainID, 0, nil, 100)
			if len(afterClear) != 0 || ver != 0 {
				t.Fatalf("Updates after Clear returned (%d, %d)", len(afterClear), ver)
			}
		}

		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := st.Commit(chainID, batch); !errors.Is(err, ErrClosed) {
			t.Fatalf("Commit after Close: want ErrClosed, got %v", err)
		}
	})
}
