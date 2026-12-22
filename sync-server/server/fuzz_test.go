package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/JD-D3V/boring-web-browser/sync-server/protocol"
	"github.com/JD-D3V/boring-web-browser/sync-server/store"
)

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func FuzzParseBearerToken(f *testing.F) {
	seeds := []string{
		"",
		"Bearer ",
		"Bearer short",
		"Bearer 123456789012345",
		"Bearer 1234567890123456",
		"bearer " + testToken,
		"BEARER   " + testToken + "   ",
		"Basic dXNlcjpwYXNz",
		"Token " + testToken,
		"Bearer ../etc/passwd/0123456789abcdef",
		"Bearer nul\x00byte-0123456789abcdef",
		"Bearer " + strings.Repeat("a", 4096),
		"Bearer \xff\xfe\xfd0123456789abcdef",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, rawHeader string) {
		req := httptest.NewRequest(http.MethodPost, "/v1/command/", nil)
		req.Header.Set("Authorization", rawHeader)

		id, err := chainID(req)
		if err == nil {
			if len(id) != 64 {
				t.Fatalf("chainID returned length %d, want 64", len(id))
			}
			if !isLowerHex(id) {
				t.Fatalf("chainID returned non-hex digest: %q", id)
			}
			if strings.ContainsAny(id, `/\.`+"\x00") {
				t.Fatalf("chainID returned unsafe path characters: %q", id)
			}
			id2, err2 := chainID(req)
			if err2 != nil || id2 != id {
				t.Fatalf("chainID not deterministic: (%q, %v) vs (%q, %v)", id, err, id2, err2)
			}
			const prefix = "Bearer "
			if len(rawHeader) <= len(prefix) || !strings.EqualFold(rawHeader[:len(prefix)], prefix) {
				t.Fatalf("accepted header without Bearer prefix: %q", rawHeader)
			}
			trimmed := strings.TrimSpace(rawHeader[len(prefix):])
			if len(trimmed) < minTokenLength {
				t.Fatalf("accepted token shorter than %d bytes: len=%d", minTokenLength, len(trimmed))
			}
			if id == trimmed {
				t.Fatalf("chainID leaked raw token directly")
			}
		}

		// Also fuzz progress token decoding against the same arbitrary byte stream.
		ver := versionFromToken([]byte(rawHeader))
		if ver < 0 {
			t.Fatalf("versionFromToken returned negative version %d for %q", ver, rawHeader)
		}
		if got := versionFromToken(tokenFromVersion(ver)); got != ver {
			t.Fatalf("token round-trip mismatch: want %d, got %d", ver, got)
		}
	})
}

func FuzzHandleCommandProtobuf(f *testing.F) {
	mustMarshal := func(msg *pb.ClientToServerMessage) []byte {
		raw, err := proto.Marshal(msg)
		if err != nil {
			panic(err)
		}
		return raw
	}

	f.Add([]byte{})
	f.Add([]byte{0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02})
	f.Add([]byte{0x0a, 0xff, 0x7f, 0x00, 0x01})
	f.Add(mustMarshal(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		MessageContents: pb.ClientToServerMessage_COMMIT.Enum(),
		Commit: &pb.CommitMessage{
			Entries: []*pb.SyncEntity{
				bookmark("fuzz-seed"),
				{
					IdString:       proto.String("deleted-item"),
					ParentIdString: proto.String("parent"),
					Name:           proto.String("gone"),
					Deleted:        proto.Bool(true),
					Folder:         proto.Bool(false),
					Ctime:          proto.Int64(1),
					Mtime:          proto.Int64(2),
				},
			},
		},
	}))
	f.Add(mustMarshal(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		MessageContents: pb.ClientToServerMessage_GET_UPDATES.Enum(),
		GetUpdates: &pb.GetUpdatesMessage{
			FromProgressMarker: []*pb.DataTypeProgressMarker{
				{DataTypeId: proto.Int32(bookmarkType), Token: []byte("0")},
				{DataTypeId: proto.Int32(-1), Token: []byte("-999")},
				{DataTypeId: proto.Int32(0), Token: []byte("not-a-number")},
			},
		},
	}))
	f.Add(mustMarshal(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		MessageContents: pb.ClientToServerMessage_CLEAR_SERVER_DATA.Enum(),
	}))
	f.Add(mustMarshal(&pb.ClientToServerMessage{
		Share:           proto.String(""),
		StoreBirthday:   proto.String("stale-birthday"),
		MessageContents: pb.ClientToServerMessage_GET_UPDATES.Enum(),
		GetUpdates:      &pb.GetUpdatesMessage{},
	}))

	const fuzzMaxBody int64 = 64 << 10

	f.Fuzz(func(t *testing.T, payload []byte) {
		st, err := store.New("")
		if err != nil {
			t.Fatalf("store.New: %v", err)
		}
		srv := NewWithConfig(st, Config{
			MaxBodyBytes:     fuzzMaxBody,
			DisableRateLimit: true,
			DisableMetrics:   true,
		})
		handler := srv.Handler()

		req := httptest.NewRequest(http.MethodPost, "/v1/command/", bytes.NewReader(payload))
		req.Header.Set("Authorization", tokenHeader(testToken))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Header().Get("Cache-Control") != "no-store" ||
			rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
			rec.Header().Get("X-Frame-Options") != "DENY" ||
			rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("missing security headers on response code %d", rec.Code)
		}

		if int64(len(payload)) > fuzzMaxBody {
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("oversized payload (%d bytes): want 413, got %d", len(payload), rec.Code)
			}
			return
		}

		switch rec.Code {
		case http.StatusBadRequest:
			return
		case http.StatusOK:
			resp := &pb.ClientToServerResponse{}
			if err := proto.Unmarshal(rec.Body.Bytes(), resp); err != nil {
				t.Fatalf("server wrote invalid protobuf response: %v", err)
			}
			if resp.GetStoreBirthday() == "" {
				t.Fatalf("server returned 200 without store birthday")
			}
			if gu := resp.GetGetUpdates(); gu != nil && len(gu.GetEntries()) > maxBatch {
				t.Fatalf("getUpdates exceeded maxBatch: %d > %d", len(gu.GetEntries()), maxBatch)
			}

			// Follow up with a bounded GetUpdates request on the same chain to
			// exercise deserialization of whatever Commit just persisted.
			followUp, err := proto.Marshal(&pb.ClientToServerMessage{
				Share:           proto.String(""),
				StoreBirthday:   proto.String(resp.GetStoreBirthday()),
				MessageContents: pb.ClientToServerMessage_GET_UPDATES.Enum(),
				GetUpdates: &pb.GetUpdatesMessage{
					FromProgressMarker: []*pb.DataTypeProgressMarker{
						{DataTypeId: proto.Int32(bookmarkType), Token: []byte("0")},
					},
				},
			})
			if err != nil {
				t.Fatalf("marshal follow-up: %v", err)
			}
			req2 := httptest.NewRequest(http.MethodPost, "/v1/command/", bytes.NewReader(followUp))
			req2.Header.Set("Authorization", tokenHeader(testToken))
			rec2 := httptest.NewRecorder()
			handler.ServeHTTP(rec2, req2)
			if rec2.Code != http.StatusOK {
				t.Fatalf("follow-up GetUpdates returned status %d", rec2.Code)
			}
			resp2 := &pb.ClientToServerResponse{}
			if err := proto.Unmarshal(rec2.Body.Bytes(), resp2); err != nil {
				t.Fatalf("follow-up response unmarshal failed: %v", err)
			}
			if len(resp2.GetGetUpdates().GetEntries()) > maxBatch {
				t.Fatalf("follow-up exceeded maxBatch: %d", len(resp2.GetGetUpdates().GetEntries()))
			}
		default:
			t.Fatalf("unexpected HTTP status %d for payload len %d", rec.Code, len(payload))
		}
	})
}

func FuzzChainIDValidation(f *testing.F) {
	f.Add("", "")
	f.Add(".", "..")
	f.Add("../escape", `sub\dir`)
	f.Add("nul\x00id", "sub/dir")
	f.Add("alicetoken0123456789", "alice.token.0123456789")
	f.Add("chain-a-0123456789abcdef", "chain-b-0123456789abcdef")
	f.Add("  spaced-token-0123456789  ", "spaced-token-0123456789")

	f.Fuzz(func(t *testing.T, tokA, tokB string) {
		st, err := store.New("")
		if err != nil {
			t.Fatalf("store.New: %v", err)
		}

		// Any unsafe raw chain ID must be rejected by the store layer.
		rawUnsafe := tokA == "" || tokA == "." || tokA == ".." || strings.ContainsAny(tokA, `/\`+"\x00")
		if rawUnsafe {
			if err := st.SetBirthday(tokA, "b"); err != store.ErrInvalidChainID {
				t.Fatalf("store.SetBirthday(%q): want ErrInvalidChainID, got %v", tokA, err)
			}
			if _, err := st.Commit(tokA, []*store.Item{{ID: "x"}}); err != store.ErrInvalidChainID {
				t.Fatalf("store.Commit(%q): want ErrInvalidChainID, got %v", tokA, err)
			}
			if err := st.Clear(tokA); err != store.ErrInvalidChainID {
				t.Fatalf("store.Clear(%q): want ErrInvalidChainID, got %v", tokA, err)
			}
		}

		idA, errA := chainID(withToken(tokA))
		idB, errB := chainID(withToken(tokB))

		// Every derived chain ID accepted by chainID must be safe for store operations.
		if errA == nil {
			if err := st.SetBirthday(idA, "bday"); err != nil {
				t.Fatalf("derived chainID %q rejected by SetBirthday: %v", idA, err)
			}
			if _, err := st.Commit(idA, []*store.Item{{ID: "k1", DataType: bookmarkType}}); err != nil {
				t.Fatalf("derived chainID %q rejected by Commit: %v", idA, err)
			}
			if err := st.Clear(idA); err != nil {
				t.Fatalf("derived chainID %q rejected by Clear: %v", idA, err)
			}
		}

		if errA == nil && errB == nil {
			if strings.TrimSpace(tokA) != strings.TrimSpace(tokB) && idA == idB {
				t.Fatalf("distinct tokens collided to same chainID %q", idA)
			}
			if strings.TrimSpace(tokA) == strings.TrimSpace(tokB) && idA != idB {
				t.Fatalf("equivalent trimmed tokens produced different chainIDs: %q vs %q", idA, idB)
			}
		}
	})
}
