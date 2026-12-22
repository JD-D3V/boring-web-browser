package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func TestScryptRFC7914Vectors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		password string
		salt     string
		n, r, p  int
		wantHex  string
	}{
		{
			name:     "empty-N16-r1-p1",
			password: "",
			salt:     "",
			n:        16,
			r:        1,
			p:        1,
			wantHex:  "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
		},
		{
			name:     "password-N1024-r8-p16",
			password: "password",
			salt:     "NaCl",
			n:        1024,
			r:        8,
			p:        16,
			wantHex:  "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
		},
		{
			name:     "pleaseletmein-N16384-r8-p1",
			password: "pleaseletmein",
			salt:     "SodiumChloride",
			n:        16384,
			r:        8,
			p:        1,
			wantHex:  "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := deriveScryptKey([]byte(tc.password), []byte(tc.salt), tc.n, tc.r, tc.p, 64, MaxScryptMemoryBytes)
			if err != nil {
				t.Fatalf("deriveScryptKey: %v", err)
			}
			want := mustHex(t, tc.wantHex)
			if !bytes.Equal(got, want) {
				t.Fatalf("scrypt mismatch:\n got: %x\nwant: %x", got, want)
			}
		})
	}
}

func TestScryptMemoryAndParamLimits(t *testing.T) {
	t.Parallel()

	// N=65536, r=8, p=1 needs 128*8*(65536+1+1) > 64 MiB -> rejected cleanly.
	if _, err := deriveScryptKey([]byte("pw"), []byte("salt"), 1<<16, 8, 1, 32, MaxScryptMemoryBytes); !errors.Is(err, ErrScryptMemoryLimit) {
		t.Fatalf("expected ErrScryptMemoryLimit for N=65536 r=8 p=1, got %v", err)
	}
	// Non-power-of-two N rejected.
	if _, err := deriveScryptKey([]byte("pw"), []byte("salt"), 1000, 8, 1, 32, MaxScryptMemoryBytes); !errors.Is(err, ErrInvalidScryptParams) {
		t.Fatalf("expected ErrInvalidScryptParams for N=1000, got %v", err)
	}
	// Zero r or p rejected.
	if _, err := deriveScryptKey([]byte("pw"), []byte("salt"), 1024, 0, 1, 32, MaxScryptMemoryBytes); !errors.Is(err, ErrInvalidScryptParams) {
		t.Fatalf("expected ErrInvalidScryptParams for r=0, got %v", err)
	}
}

func TestPoly1305AndChaCha20Poly1305RFC8439Vectors(t *testing.T) {
	t.Parallel()

	// RFC 8439 Section 2.5.2 Poly1305 test vector.
	var polyKey [32]byte
	copy(polyKey[:], mustHex(t, "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"))
	var polyTag [16]byte
	poly1305Sum(&polyTag, &polyKey, []byte("Cryptographic Forum Research Group"))
	wantPolyTag := mustHex(t, "a8061dc1305136c6c22b8baf0c0127a9")
	if !bytes.Equal(polyTag[:], wantPolyTag) {
		t.Fatalf("poly1305 mismatch:\n got: %x\nwant: %x", polyTag[:], wantPolyTag)
	}

	// RFC 8439 Section 2.8.2 AEAD_CHACHA20_POLY1305 test vector.
	key := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := mustHex(t, "070000004041424344454647")
	aad := mustHex(t, "50515253c0c1c2c3c4c5c6c7")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT := mustHex(t, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116")
	wantTag := mustHex(t, "1ae10b594f09e26a7e902ecbd0600691")

	aead, err := newChaCha20Poly1305(key)
	if err != nil {
		t.Fatalf("newChaCha20Poly1305: %v", err)
	}
	sealed := aead.Seal(nil, nonce, plaintext, aad)
	wantSealed := append(append([]byte(nil), wantCT...), wantTag...)
	if !bytes.Equal(sealed, wantSealed) {
		t.Fatalf("RFC 8439 seal mismatch:\n got: %x\nwant: %x", sealed, wantSealed)
	}

	opened, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		t.Fatalf("RFC 8439 open: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("RFC 8439 plaintext mismatch: got %q", opened)
	}

	// Flipping a tag bit or AAD byte must fail auth and return nil plaintext.
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0x01
	if pt, err := aead.Open(nil, nonce, tampered, aad); err == nil || len(pt) != 0 {
		t.Fatalf("expected auth failure on tampered tag, got err=%v len=%d", err, len(pt))
	}
	badAAD := append([]byte(nil), aad...)
	badAAD[0] ^= 0x80
	if pt, err := aead.Open(nil, nonce, sealed, badAAD); err == nil || len(pt) != 0 {
		t.Fatalf("expected auth failure on tampered AAD, got err=%v len=%d", err, len(pt))
	}
}

func makeSampleSnapshotJSON(t *testing.T) []byte {
	t.Helper()
	snap := SyncSnapshot{
		SchemaVersion:    1,
		OriginDeviceID:   "dev-laptop-1",
		SnapshotRevision: 7,
		UpdatedAtMs:      1770000000000,
		DeviceRevisions: map[string]uint64{
			"dev-laptop-1":  5,
			"dev-desktop-2": 4,
		},
		Bookmarks: []SyncBookmark{
			{
				ID:         "bm-1",
				URL:        "https://example.invalid/docs?a=1&b=2",
				Title:      "Docs <script>alert('xss')</script> & \"Quotes\"",
				FolderPath: "bar/Reading & <Tech>",
				Position:   1,
				Deleted:    false,
				Rev:        ItemRevision{TimestampMs: 1770000000000, Counter: 2, DeviceID: "dev-laptop-1"},
			},
			{
				ID:         "bm-2",
				URL:        "https://example.invalid/news",
				Title:      "Daily News",
				FolderPath: "other",
				Position:   0,
				Deleted:    false,
				Rev:        ItemRevision{TimestampMs: 1769990000000, Counter: 1, DeviceID: "dev-desktop-2"},
			},
			{
				ID:         "bm-deleted",
				URL:        "https://example.invalid/gone",
				Title:      "Deleted Bookmark",
				FolderPath: "bar",
				Position:   2,
				Deleted:    true,
				Rev:        ItemRevision{TimestampMs: 1769995000000, Counter: 3, DeviceID: "dev-laptop-1"},
			},
			{
				ID:         "bm-unsafe-js",
				URL:        "javascript:alert(1)",
				Title:      "Unsafe JS Bookmark",
				FolderPath: "bar",
				Position:   3,
				Deleted:    false,
				Rev:        ItemRevision{TimestampMs: 1769996000000, Counter: 4, DeviceID: "dev-laptop-1"},
			},
		},
		Settings: []SyncSetting{
			{
				Key:       "boring.blocking_level",
				ValueJSON: "1",
				Deleted:   false,
				Rev:       ItemRevision{TimestampMs: 1770000000000, Counter: 5, DeviceID: "dev-laptop-1"},
			},
		},
		CustomRules: []SyncCustomRule{
			{
				ID:       "r1",
				RuleText: "||tracker.example.invalid^",
				Deleted:  false,
				Rev:      ItemRevision{TimestampMs: 1770000000000, Counter: 5, DeviceID: "dev-laptop-1"},
			},
		},
		DeviceTabs: []DeviceTabSet{
			{
				DeviceID:    "dev-laptop-1",
				DeviceLabel: "Work Laptop [Main]",
				UpdatedAtMs: 1770000000000,
				Deleted:     false,
				Rev:         ItemRevision{TimestampMs: 1770000000000, Counter: 5, DeviceID: "dev-laptop-1"},
				Tabs: []SyncOpenTab{
					{
						URL:           "https://example.invalid/spec(v2)",
						Title:         "Architecture [Draft] <v2>",
						Pinned:        true,
						WorkspaceID:   "work",
						WorkspaceName: "Work",
					},
					{
						URL:          "https://example.invalid/private",
						Title:        "Should Never Appear",
						OffTheRecord: true,
					},
					{
						URL:   "chrome://settings",
						Title: "Internal Page Filtered",
					},
				},
			},
			{
				DeviceID:    "dev-desktop-2",
				DeviceLabel: "Home Desktop",
				UpdatedAtMs: 1769990000000,
				Deleted:     false,
				Rev:         ItemRevision{TimestampMs: 1769990000000, Counter: 4, DeviceID: "dev-desktop-2"},
				Tabs: []SyncOpenTab{
					{
						URL:           "https://example.invalid/recipes",
						Title:         "Pasta Guide",
						Pinned:        false,
						WorkspaceID:   "default",
						WorkspaceName: "Personal",
					},
				},
			},
			{
				DeviceID:    "dev-retired-3",
				DeviceLabel: "Old Tablet",
				UpdatedAtMs: 1760000000000,
				Deleted:     true,
				Rev:         ItemRevision{TimestampMs: 1760000000000, Counter: 1, DeviceID: "dev-retired-3"},
				Tabs:        nil,
			},
		},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	return raw
}

func TestEnvelopeMatrixRoundTripAndTamperRejection(t *testing.T) {
	t.Parallel()

	payload := makeSampleSnapshotJSON(t)
	pass := []byte("correct horse battery staple")

	combos := []struct {
		name string
		opts EncryptOptions
		aad  string
	}{
		{
			name: "PBKDF2+AES256GCM+defaultAAD",
			opts: EncryptOptions{KDF: KDFPBKDF2HMACSHA256, Cipher: AEADAES256GCM, PBKDF2Iterations: 1000},
			aad:  DefaultVaultContextAAD,
		},
		{
			name: "PBKDF2+ChaCha20Poly1305+defaultAAD",
			opts: EncryptOptions{KDF: KDFPBKDF2HMACSHA256, Cipher: AEADChaCha20Poly1305, PBKDF2Iterations: 1000},
			aad:  DefaultVaultContextAAD,
		},
		{
			name: "scrypt+AES256GCM+emptyAAD",
			opts: EncryptOptions{KDF: KDFScrypt, Cipher: AEADAES256GCM, ScryptLog2N: 10, ScryptR: 8, ScryptP: 1},
			aad:  "",
		},
		{
			name: "scrypt+ChaCha20Poly1305+customAAD",
			opts: EncryptOptions{KDF: KDFScrypt, Cipher: AEADChaCha20Poly1305, ScryptLog2N: 10, ScryptR: 8, ScryptP: 1},
			aad:  "custom-domain-v1",
		},
	}

	for _, tc := range combos {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env, err := EncryptEnvelope(payload, pass, tc.opts, tc.aad)
			if err != nil {
				t.Fatalf("EncryptEnvelope: %v", err)
			}
			if len(env) != EnvelopeHeaderSize+len(payload)+EnvelopeTagSize {
				t.Fatalf("unexpected envelope length %d", len(env))
			}

			gotPlain, hdr, err := DecryptEnvelope(env, pass, tc.aad)
			if err != nil {
				t.Fatalf("DecryptEnvelope: %v", err)
			}
			if !bytes.Equal(gotPlain, payload) {
				t.Fatalf("decrypted payload mismatch")
			}
			if hdr.KDF != tc.opts.KDF || hdr.Cipher != tc.opts.Cipher {
				t.Fatalf("header mismatch: got (%v,%v)", hdr.KDF, hdr.Cipher)
			}

			// Wrong passphrase fails cleanly.
			if pt, _, err := DecryptEnvelope(env, []byte("wrong-pass"), tc.aad); !errors.Is(err, ErrAuthFailed) || len(pt) != 0 {
				t.Fatalf("expected ErrAuthFailed for wrong passphrase, got err=%v len=%d", err, len(pt))
			}
			// Wrong context AAD fails cleanly.
			if pt, _, err := DecryptEnvelope(env, pass, tc.aad+"-mismatch"); !errors.Is(err, ErrAuthFailed) || len(pt) != 0 {
				t.Fatalf("expected ErrAuthFailed for wrong AAD, got err=%v len=%d", err, len(pt))
			}

			// Flip a bit in every envelope region.
			offsets := []int{0, 9, 10, 11, 15, 19, 23, 24, 39, 40, 51, 52, len(env) - 17, len(env) - 16, len(env) - 1}
			for _, off := range offsets {
				mut := append([]byte(nil), env...)
				mut[off] ^= 0x01
				if pt, _, err := DecryptEnvelope(mut, pass, tc.aad); err == nil || len(pt) != 0 {
					t.Fatalf("tamper at offset %d unexpectedly succeeded", off)
				}
			}
		})
	}
}

func TestHeaderBoundsAndDoSGuards(t *testing.T) {
	t.Parallel()

	baseEnv, err := EncryptEnvelope([]byte(`{"schema_version":1}`), []byte("pw"), EncryptOptions{
		KDF:              KDFPBKDF2HMACSHA256,
		Cipher:           AEADAES256GCM,
		PBKDF2Iterations: 1000,
	}, DefaultVaultContextAAD)
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}

	// Huge PBKDF2 iteration count rejected instantly in ParseEnvelopeHeader.
	forgedIters := append([]byte(nil), baseEnv...)
	binary.BigEndian.PutUint32(forgedIters[12:16], 999_999_999)
	if _, err := ParseEnvelopeHeader(forgedIters); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for huge PBKDF2 iters, got %v", err)
	}

	// Non-zero flags rejected.
	forgedFlags := append([]byte(nil), baseEnv...)
	binary.BigEndian.PutUint32(forgedFlags[20:24], 1)
	if _, err := ParseEnvelopeHeader(forgedFlags); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for non-zero flags, got %v", err)
	}

	// Scrypt header exceeding 64 MiB memory cap (log2N=18, r=8, p=1 => 256 MiB) rejected before KDF.
	forgedScrypt := append([]byte(nil), baseEnv...)
	forgedScrypt[10] = byte(KDFScrypt)
	binary.BigEndian.PutUint32(forgedScrypt[12:16], 18)
	binary.BigEndian.PutUint32(forgedScrypt[16:20], (8<<16)|1)
	if _, err := ParseEnvelopeHeader(forgedScrypt); !errors.Is(err, ErrScryptMemoryLimit) {
		t.Fatalf("expected ErrScryptMemoryLimit for 256 MiB scrypt header, got %v", err)
	}

	// Truncated envelopes rejected.
	for _, cut := range []int{0, 8, 51, 52, 67} {
		if _, _, err := DecryptEnvelope(baseEnv[:cut], []byte("pw"), DefaultVaultContextAAD); !errors.Is(err, ErrTruncated) {
			t.Fatalf("expected ErrTruncated for cut=%d, got %v", cut, err)
		}
	}

	// Oversized plaintext rejected.
	oversized := make([]byte, MaxSnapshotPlaintextBytes+1)
	if _, err := EncryptEnvelope(oversized, []byte("pw"), EncryptOptions{PBKDF2Iterations: 1000}, ""); !errors.Is(err, ErrPlaintextTooLarge) {
		t.Fatalf("expected ErrPlaintextTooLarge, got %v", err)
	}
}

func TestCLICommandsAndSecurityInvariants(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "boring-sync.vault")
	payload := makeSampleSnapshotJSON(t)
	pass := "vault-secret-passphrase"

	env, err := EncryptEnvelope(payload, []byte(pass), EncryptOptions{
		KDF:         KDFScrypt,
		Cipher:      AEADChaCha20Poly1305,
		ScryptLog2N: 10,
		ScryptR:     8,
		ScryptP:     1,
	}, DefaultVaultContextAAD)
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}
	if err := os.WriteFile(vaultPath, env, 0o600); err != nil {
		t.Fatalf("write vault: %v", err)
	}

	envMap := map[string]string{"BORING_VAULT_PASS": pass}
	getenv := func(k string) string { return envMap[k] }

	run := func(stdin string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := runCLI(args, cliIO{
			stdin:  strings.NewReader(stdin),
			stdout: &stdout,
			stderr: &stderr,
			getenv: getenv,
		})
		return code, stdout.String(), stderr.String()
	}

	// 1. inspect works WITHOUT passphrase (text & JSON).
	code, out, errOut := run("", "inspect", vaultPath)
	if code != 0 {
		t.Fatalf("inspect failed rc=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"BSYNC01", "scrypt (N=1024, r=8, p=1)", "ChaCha20-Poly1305"} {
		if !strings.Contains(out, want) {
			t.Errorf("inspect output missing %q:\n%s", want, out)
		}
	}

	code, out, errOut = run("", "inspect", "--json", vaultPath)
	if code != 0 {
		t.Fatalf("inspect --json failed rc=%d stderr=%s", code, errOut)
	}
	var insp inspectReport
	if err := json.Unmarshal([]byte(out), &insp); err != nil {
		t.Fatalf("unmarshal inspect json: %v", err)
	}
	if insp.Magic != "BSYNC01" || insp.KDF != "scrypt" || insp.Cipher != "ChaCha20-Poly1305" || insp.PayloadSizeBytes != len(payload) {
		t.Fatalf("unexpected inspect json: %+v", insp)
	}

	// 2. verify via --passphrase-env.
	code, out, errOut = run("", "verify", vaultPath, "--passphrase-env", "BORING_VAULT_PASS")
	if code != 0 {
		t.Fatalf("verify failed rc=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "Status:          OK") || !strings.Contains(out, "2 live (1 deleted)") {
		t.Fatalf("unexpected verify output:\n%s", out)
	}

	// 3. verify via --passphrase-file (with trailing CRLF).
	passFile := filepath.Join(tmpDir, "pass.txt")
	if err := os.WriteFile(passFile, []byte(pass+"\r\n"), 0o600); err != nil {
		t.Fatalf("write pass file: %v", err)
	}
	code, _, errOut = run("", "verify", "--passphrase-file", passFile, vaultPath)
	if code != 0 {
		t.Fatalf("verify --passphrase-file failed rc=%d stderr=%s", code, errOut)
	}

	// 4. verify via interactive stdin prompt.
	code, _, errOut = run(pass+"\n", "verify", vaultPath)
	if code != 0 {
		t.Fatalf("verify interactive prompt failed rc=%d stderr=%s", code, errOut)
	}

	// 5. list-bookmarks excludes deleted and javascript: bookmarks.
	code, out, errOut = run("", "list-bookmarks", vaultPath, "--passphrase-env", "BORING_VAULT_PASS")
	if code != 0 {
		t.Fatalf("list-bookmarks failed rc=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "Daily News") || strings.Contains(out, "Deleted Bookmark") || strings.Contains(out, "javascript:") {
		t.Fatalf("unexpected list-bookmarks output:\n%s", out)
	}

	// 6. list-tabs excludes OTR, chrome://, and deleted devices.
	code, out, errOut = run("", "list-tabs", vaultPath, "--passphrase-env", "BORING_VAULT_PASS")
	if code != 0 {
		t.Fatalf("list-tabs failed rc=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "Work Laptop") || !strings.Contains(out, "Pasta Guide") {
		t.Fatalf("list-tabs missing expected tabs:\n%s", out)
	}
	for _, forbidden := range []string{"Should Never Appear", "chrome://settings", "Old Tablet"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("list-tabs leaked forbidden item %q:\n%s", forbidden, out)
		}
	}

	// 7. export-bookmarks --format html (flags AFTER positional arg!) is XSS-safe Netscape HTML.
	code, out, errOut = run("", "export-bookmarks", vaultPath, "--format", "html", "--passphrase-env", "BORING_VAULT_PASS")
	if code != 0 {
		t.Fatalf("export-bookmarks html failed rc=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "<!DOCTYPE NETSCAPE-Bookmark-file-1>") {
		t.Fatalf("missing Netscape doctype:\n%s", out)
	}
	if !strings.Contains(out, `PERSONAL_TOOLBAR_FOLDER="true"`) {
		t.Fatalf("missing Bookmarks bar toolbar attribute:\n%s", out)
	}
	if strings.Contains(out, "<script>") || strings.Contains(out, "javascript:") {
		t.Fatalf("XSS / unsafe scheme leaked in bookmark HTML:\n%s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;") {
		t.Fatalf("expected escaped script title in bookmark HTML:\n%s", out)
	}
	if !strings.Contains(out, `HREF="https://example.invalid/docs?a=1&amp;b=2"`) {
		t.Fatalf("expected escaped href ampersand in bookmark HTML:\n%s", out)
	}

	// 8. export-bookmarks --format json.
	code, out, errOut = run("", "export-bookmarks", vaultPath, "--format", "json", "--passphrase-env", "BORING_VAULT_PASS")
	if code != 0 {
		t.Fatalf("export-bookmarks json failed rc=%d stderr=%s", code, errOut)
	}
	var bmJSON exportedBookmarksPayload
	if err := json.Unmarshal([]byte(out), &bmJSON); err != nil {
		t.Fatalf("unmarshal bookmarks json: %v", err)
	}
	if len(bmJSON.Bookmarks) != 2 {
		t.Fatalf("expected 2 live safe bookmarks, got %d", len(bmJSON.Bookmarks))
	}

	// 9. export-tabs --format md & --format json.
	code, out, errOut = run("", "export-tabs", vaultPath, "--format", "md", "--passphrase-env", "BORING_VAULT_PASS")
	if code != 0 {
		t.Fatalf("export-tabs md failed rc=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, `\[Draft\] &lt;v2&gt;`) || !strings.Contains(out, "https://example.invalid/spec%28v2%29") {
		t.Fatalf("expected escaped markdown title/url:\n%s", out)
	}
	if strings.Contains(out, "Should Never Appear") || strings.Contains(out, "Old Tablet") {
		t.Fatalf("OTR or deleted device leaked in tabs markdown:\n%s", out)
	}

	code, out, errOut = run("", "export-tabs", vaultPath, "--format", "json", "--passphrase-env", "BORING_VAULT_PASS")
	if code != 0 {
		t.Fatalf("export-tabs json failed rc=%d stderr=%s", code, errOut)
	}
	var tabJSON exportedTabsPayload
	if err := json.Unmarshal([]byte(out), &tabJSON); err != nil {
		t.Fatalf("unmarshal tabs json: %v", err)
	}
	if len(tabJSON.DeviceTabs) != 2 {
		t.Fatalf("expected 2 live device tab sets, got %d", len(tabJSON.DeviceTabs))
	}

	// 10. Security invariant: --passphrase CLI flag is strictly refused.
	code, _, errOut = run("", "verify", vaultPath, "--passphrase", pass)
	if code == 0 || !strings.Contains(errOut, "refusing --passphrase") {
		t.Fatalf("expected --passphrase refusal, got rc=%d stderr=%s", code, errOut)
	}

	// 11. Security invariant: directory input refused.
	code, _, errOut = run("", "inspect", tmpDir)
	if code == 0 || !strings.Contains(errOut, "directory") {
		t.Fatalf("expected directory refusal, got rc=%d stderr=%s", code, errOut)
	}

	// 12. Security invariant: symlink input refused (when OS allows creating symlinks).
	linkPath := filepath.Join(tmpDir, "vault-link.vault")
	if symErr := os.Symlink(vaultPath, linkPath); symErr == nil {
		code, _, errOut = run("", "inspect", linkPath)
		if code == 0 || !strings.Contains(errOut, "symlink") {
			t.Fatalf("expected symlink refusal, got rc=%d stderr=%s", code, errOut)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatalf("os.Symlink failed unexpectedly: %v", symErr)
	}

	// 13. Security invariant: refusing to overwrite vault with --out.
	code, _, errOut = run("", "export-bookmarks", vaultPath, "--format", "json", "--out", vaultPath, "--passphrase-env", "BORING_VAULT_PASS")
	if code == 0 || !strings.Contains(errOut, "input vault file") {
		t.Fatalf("expected --out vault overwrite refusal, got rc=%d stderr=%s", code, errOut)
	}

	// 14. Security invariant: oversized file (> MaxEnvelopeBytes) refused cleanly.
	hugePath := filepath.Join(tmpDir, "huge.vault")
	hf, err := os.Create(hugePath)
	if err != nil {
		t.Fatalf("create huge file: %v", err)
	}
	if err := hf.Truncate(int64(MaxEnvelopeBytes) + 1); err != nil {
		_ = hf.Close()
		t.Fatalf("truncate huge file: %v", err)
	}
	_ = hf.Close()
	code, _, errOut = run("", "inspect", hugePath)
	if code == 0 || !strings.Contains(errOut, "exceeds limit") {
		t.Fatalf("expected oversized refusal, got rc=%d stderr=%s", code, errOut)
	}
}
