package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

// Wire layout constants matching components/boring/folder_copy/folder_sync_crypto.h
// and components/boring/folder_copy/folder_sync_service.h byte-for-byte.
const (
	EnvelopeFormatVersion uint16 = 1
	EnvelopeSaltSize             = 16
	EnvelopeNonceSize            = 12
	EnvelopeKeySize              = 32
	EnvelopeTagSize              = 16
	EnvelopeHeaderSize           = 52
	MinEnvelopeSize              = EnvelopeHeaderSize + EnvelopeTagSize

	MaxSnapshotPlaintextBytes = 16 * 1024 * 1024
	MaxEnvelopeBytes          = EnvelopeHeaderSize + MaxSnapshotPlaintextBytes + EnvelopeTagSize
	MaxPassphraseBytes        = 4096

	DefaultPBKDF2Iterations uint32 = 600000
	MinPBKDF2Iterations     uint32 = 1000
	MaxPBKDF2Iterations     uint32 = 2000000

	DefaultScryptLog2N uint32 = 15 // N = 32768
	MinScryptLog2N     uint32 = 10
	MaxScryptLog2N     uint32 = 18
	DefaultScryptR     uint16 = 8
	MaxScryptR         uint16 = 16
	DefaultScryptP     uint16 = 1
	MaxScryptP         uint16 = 4

	SyncSchemaVersion uint32 = 1

	// DefaultVaultContextAAD matches boring::folder_copy::kSyncVaultContextAad.
	DefaultVaultContextAAD = "boring-folder-sync-vault-v1"
)

// EnvelopeMagic is the 8-byte BSYNC01 wire header magic ("BSYNC01\0").
var EnvelopeMagic = [8]byte{'B', 'S', 'Y', 'N', 'C', '0', '1', 0}

// KDFAlgorithm identifies the envelope key derivation function.
type KDFAlgorithm uint8

const (
	// KDFPBKDF2HMACSHA256 is PBKDF2-HMAC-SHA256 (wire ID 1).
	KDFPBKDF2HMACSHA256 KDFAlgorithm = 1
	// KDFScrypt is RFC 7914 scrypt (wire ID 2).
	KDFScrypt KDFAlgorithm = 2
)

func (k KDFAlgorithm) String() string {
	switch k {
	case KDFPBKDF2HMACSHA256:
		return "PBKDF2-HMAC-SHA256"
	case KDFScrypt:
		return "scrypt"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(k))
	}
}

// AEADAlgorithm identifies the envelope authenticated encryption cipher.
type AEADAlgorithm uint8

const (
	// AEADAES256GCM is AES-256-GCM (wire ID 1).
	AEADAES256GCM AEADAlgorithm = 1
	// AEADChaCha20Poly1305 is RFC 8439 ChaCha20-Poly1305 (wire ID 2).
	AEADChaCha20Poly1305 AEADAlgorithm = 2
)

func (a AEADAlgorithm) String() string {
	switch a {
	case AEADAES256GCM:
		return "AES-256-GCM"
	case AEADChaCha20Poly1305:
		return "ChaCha20-Poly1305"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(a))
	}
}

var (
	// ErrEmptyPassphrase indicates an empty passphrase was supplied.
	ErrEmptyPassphrase = errors.New("passphrase must not be empty")
	// ErrPassphraseTooLong indicates the passphrase exceeded MaxPassphraseBytes.
	ErrPassphraseTooLong = errors.New("passphrase exceeds maximum length")
	// ErrPlaintextTooLarge indicates the snapshot exceeded MaxSnapshotPlaintextBytes.
	ErrPlaintextTooLarge = errors.New("plaintext exceeds 16 MiB cap")
	// ErrInvalidParameters indicates invalid encryption or KDF parameters.
	ErrInvalidParameters = errors.New("invalid envelope parameters")
	// ErrTruncated indicates the envelope is shorter than required.
	ErrTruncated = errors.New("vault envelope is truncated")
	// ErrTooLarge indicates the vault file exceeds MaxEnvelopeBytes.
	ErrTooLarge = errors.New("vault envelope exceeds maximum size")
	// ErrInvalidMagic indicates the file does not start with BSYNC01\0.
	ErrInvalidMagic = errors.New("invalid vault magic (expected BSYNC01)")
	// ErrUnsupportedVersion indicates an unsupported BSYNC format version.
	ErrUnsupportedVersion = errors.New("unsupported vault format version")
	// ErrUnsupportedAlgorithm indicates an unrecognized KDF or AEAD cipher ID.
	ErrUnsupportedAlgorithm = errors.New("unsupported vault KDF or AEAD algorithm")
	// ErrInvalidHeader indicates out-of-bounds KDF parameters or reserved flags.
	ErrInvalidHeader = errors.New("invalid vault header parameters")
	// ErrAuthFailed indicates AEAD authentication failure (wrong passphrase, AAD, or tampered bytes).
	ErrAuthFailed = errors.New("vault authentication failed (wrong passphrase, context AAD, or corrupted file)")
	// ErrUnsupportedSchema indicates an unsupported JSON snapshot schema_version.
	ErrUnsupportedSchema = errors.New("unsupported snapshot schema version")
	// ErrCorruptSnapshot indicates malformed JSON inside a decrypted snapshot.
	ErrCorruptSnapshot = errors.New("corrupt snapshot JSON")
	// ErrUnsafeInputPath indicates a symlink, directory, or non-regular file was refused.
	ErrUnsafeInputPath = errors.New("refusing non-regular file or symlink input")
)

// EnvelopeHeader is the parsed 52-byte BSYNC01 header.
type EnvelopeHeader struct {
	Version   uint16
	KDF       KDFAlgorithm
	Cipher    AEADAlgorithm
	KDFParam1 uint32
	KDFParam2 uint32
	Flags     uint32
	Salt      [EnvelopeSaltSize]byte
	Nonce     [EnvelopeNonceSize]byte
}

// ScryptParams unpacks (N, r, p) for a scrypt header.
func (h EnvelopeHeader) ScryptParams() (n, r, p int) {
	if h.KDF != KDFScrypt {
		return 0, 0, 0
	}
	n = 1 << h.KDFParam1
	r = int((h.KDFParam2 >> 16) & 0xffff)
	p = int(h.KDFParam2 & 0xffff)
	return n, r, p
}

// EncryptOptions configures envelope encryption (used by unit tests).
type EncryptOptions struct {
	KDF              KDFAlgorithm
	Cipher           AEADAlgorithm
	PBKDF2Iterations uint32
	ScryptLog2N      uint32
	ScryptR          uint16
	ScryptP          uint16
}

// ItemRevision matches boring::folder_copy::ItemRevision.
type ItemRevision struct {
	TimestampMs int64  `json:"ts"`
	Counter     uint64 `json:"c"`
	DeviceID    string `json:"dev"`
}

// SyncBookmark matches boring::folder_copy::SyncBookmark.
type SyncBookmark struct {
	ID         string       `json:"id"`
	URL        string       `json:"url"`
	Title      string       `json:"title"`
	FolderPath string       `json:"folder"`
	Position   int64        `json:"pos"`
	Deleted    bool         `json:"deleted"`
	Rev        ItemRevision `json:"rev"`
}

// SyncSetting matches boring::folder_copy::SyncSetting.
type SyncSetting struct {
	Key       string       `json:"key"`
	ValueJSON string       `json:"value"`
	Deleted   bool         `json:"deleted"`
	Rev       ItemRevision `json:"rev"`
}

// SyncCustomRule matches boring::folder_copy::SyncCustomRule.
type SyncCustomRule struct {
	ID       string       `json:"id"`
	RuleText string       `json:"rule"`
	Deleted  bool         `json:"deleted"`
	Rev      ItemRevision `json:"rev"`
}

// SyncOpenTab matches boring::folder_copy::SyncOpenTab.
type SyncOpenTab struct {
	URL           string `json:"url"`
	Title         string `json:"title"`
	Pinned        bool   `json:"pinned"`
	WorkspaceID   string `json:"workspace_id"`
	WorkspaceName string `json:"workspace_name"`
	OffTheRecord  bool   `json:"off_the_record,omitempty"`
	Incognito     bool   `json:"incognito,omitempty"`
	OTR           bool   `json:"otr,omitempty"`
}

// DeviceTabSet matches boring::folder_copy::DeviceTabSet.
type DeviceTabSet struct {
	DeviceID    string        `json:"device_id"`
	DeviceLabel string        `json:"device_label"`
	UpdatedAtMs int64         `json:"updated_at_ms"`
	Deleted     bool          `json:"deleted"`
	Rev         ItemRevision  `json:"rev"`
	Tabs        []SyncOpenTab `json:"tabs"`
}

// SyncSnapshot matches boring::folder_copy::SyncSnapshot.
type SyncSnapshot struct {
	SchemaVersion    uint32            `json:"schema_version"`
	OriginDeviceID   string            `json:"origin_device_id"`
	SnapshotRevision uint64            `json:"snapshot_revision"`
	UpdatedAtMs      int64             `json:"updated_at_ms"`
	DeviceRevisions  map[string]uint64 `json:"device_revisions"`
	Bookmarks        []SyncBookmark    `json:"bookmarks"`
	Settings         []SyncSetting     `json:"settings"`
	CustomRules      []SyncCustomRule  `json:"custom_rules"`
	DeviceTabs       []DeviceTabSet    `json:"device_tabs,omitempty"`
}

func validateKDFHeader(h EnvelopeHeader) error {
	if h.Flags != 0 {
		return ErrInvalidHeader
	}
	switch h.KDF {
	case KDFPBKDF2HMACSHA256:
		if h.KDFParam1 < MinPBKDF2Iterations || h.KDFParam1 > MaxPBKDF2Iterations || h.KDFParam2 != 0 {
			return ErrInvalidHeader
		}
		return nil
	case KDFScrypt:
		log2N := h.KDFParam1
		r := (h.KDFParam2 >> 16) & 0xffff
		p := h.KDFParam2 & 0xffff
		if log2N < MinScryptLog2N || log2N > MaxScryptLog2N ||
			r < 1 || r > uint32(MaxScryptR) ||
			p < 1 || p > uint32(MaxScryptP) {
			return ErrInvalidHeader
		}
		blockBytes := uint64(128) * uint64(r)
		maxBlocks := MaxScryptMemoryBytes / blockBytes
		n := uint64(1) << log2N
		if maxBlocks < uint64(p)+1 || maxBlocks-uint64(p)-1 < n {
			return ErrScryptMemoryLimit
		}
		return nil
	default:
		return ErrUnsupportedAlgorithm
	}
}

// ParseEnvelopeHeader parses and validates the 52-byte BSYNC01 header without
// executing any KDF work.
func ParseEnvelopeHeader(envelope []byte) (EnvelopeHeader, error) {
	if len(envelope) > MaxEnvelopeBytes {
		return EnvelopeHeader{}, ErrTooLarge
	}
	if len(envelope) < EnvelopeHeaderSize {
		return EnvelopeHeader{}, ErrTruncated
	}
	if !bytes.Equal(envelope[:8], EnvelopeMagic[:]) {
		return EnvelopeHeader{}, ErrInvalidMagic
	}

	var h EnvelopeHeader
	h.Version = binary.BigEndian.Uint16(envelope[8:10])
	if h.Version != EnvelopeFormatVersion {
		return EnvelopeHeader{}, fmt.Errorf("%w: %d", ErrUnsupportedVersion, h.Version)
	}

	kdfRaw := KDFAlgorithm(envelope[10])
	if kdfRaw != KDFPBKDF2HMACSHA256 && kdfRaw != KDFScrypt {
		return EnvelopeHeader{}, fmt.Errorf("%w: kdf=%d", ErrUnsupportedAlgorithm, envelope[10])
	}
	h.KDF = kdfRaw

	cipherRaw := AEADAlgorithm(envelope[11])
	if cipherRaw != AEADAES256GCM && cipherRaw != AEADChaCha20Poly1305 {
		return EnvelopeHeader{}, fmt.Errorf("%w: cipher=%d", ErrUnsupportedAlgorithm, envelope[11])
	}
	h.Cipher = cipherRaw

	h.KDFParam1 = binary.BigEndian.Uint32(envelope[12:16])
	h.KDFParam2 = binary.BigEndian.Uint32(envelope[16:20])
	h.Flags = binary.BigEndian.Uint32(envelope[20:24])
	if err := validateKDFHeader(h); err != nil {
		return EnvelopeHeader{}, err
	}

	copy(h.Salt[:], envelope[24:40])
	copy(h.Nonce[:], envelope[40:52])
	return h, nil
}

func serializeHeader(h EnvelopeHeader) [EnvelopeHeaderSize]byte {
	var raw [EnvelopeHeaderSize]byte
	copy(raw[0:8], EnvelopeMagic[:])
	binary.BigEndian.PutUint16(raw[8:10], h.Version)
	raw[10] = byte(h.KDF)
	raw[11] = byte(h.Cipher)
	binary.BigEndian.PutUint32(raw[12:16], h.KDFParam1)
	binary.BigEndian.PutUint32(raw[16:20], h.KDFParam2)
	binary.BigEndian.PutUint32(raw[20:24], h.Flags)
	copy(raw[24:40], h.Salt[:])
	copy(raw[40:52], h.Nonce[:])
	return raw
}

func buildAAD(rawHeader []byte, contextAAD string) []byte {
	aad := make([]byte, len(rawHeader)+len(contextAAD))
	copy(aad, rawHeader)
	copy(aad[len(rawHeader):], contextAAD)
	return aad
}

func deriveEnvelopeKey(h EnvelopeHeader, passphrase []byte) ([]byte, error) {
	switch h.KDF {
	case KDFPBKDF2HMACSHA256:
		return pbkdf2.Key(sha256.New, string(passphrase), h.Salt[:], int(h.KDFParam1), EnvelopeKeySize)
	case KDFScrypt:
		n, r, p := h.ScryptParams()
		return deriveScryptKey(passphrase, h.Salt[:], n, r, p, EnvelopeKeySize, MaxScryptMemoryBytes)
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func newEnvelopeAEAD(alg AEADAlgorithm, key []byte) (cipher.AEAD, error) {
	switch alg {
	case AEADAES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case AEADChaCha20Poly1305:
		return newChaCha20Poly1305(key)
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

// DecryptEnvelope parses the header, enforces all bounds, derives the 32-byte
// key (scrubbing it in defer), authenticates header || contextAAD, and decrypts
// the payload. Never returns partial plaintext on failure.
func DecryptEnvelope(envelope, passphrase []byte, contextAAD string) ([]byte, EnvelopeHeader, error) {
	if len(passphrase) == 0 {
		return nil, EnvelopeHeader{}, ErrEmptyPassphrase
	}
	if len(passphrase) > MaxPassphraseBytes {
		return nil, EnvelopeHeader{}, ErrPassphraseTooLong
	}

	hdr, err := ParseEnvelopeHeader(envelope)
	if err != nil {
		return nil, EnvelopeHeader{}, err
	}
	if len(envelope) < MinEnvelopeSize {
		return nil, EnvelopeHeader{}, ErrTruncated
	}
	plaintextLen := len(envelope) - EnvelopeHeaderSize - EnvelopeTagSize
	if plaintextLen > MaxSnapshotPlaintextBytes {
		return nil, EnvelopeHeader{}, ErrPlaintextTooLarge
	}

	key, err := deriveEnvelopeKey(hdr, passphrase)
	if err != nil {
		return nil, EnvelopeHeader{}, err
	}
	defer clear(key)

	aead, err := newEnvelopeAEAD(hdr.Cipher, key)
	if err != nil {
		return nil, EnvelopeHeader{}, err
	}

	aad := buildAAD(envelope[:EnvelopeHeaderSize], contextAAD)
	ct := envelope[EnvelopeHeaderSize:]
	plaintext, err := aead.Open(nil, hdr.Nonce[:], ct, aad)
	if err != nil {
		return nil, EnvelopeHeader{}, ErrAuthFailed
	}
	if len(plaintext) > MaxSnapshotPlaintextBytes {
		clear(plaintext)
		return nil, EnvelopeHeader{}, ErrPlaintextTooLarge
	}
	return plaintext, hdr, nil
}

// EncryptEnvelope creates a valid BSYNC01 envelope (used by tests to exercise
// all KDF/cipher combinations; the CLI itself is strictly read-only).
func EncryptEnvelope(plaintext, passphrase []byte, opts EncryptOptions, contextAAD string) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	if len(passphrase) > MaxPassphraseBytes {
		return nil, ErrPassphraseTooLong
	}
	if len(plaintext) > MaxSnapshotPlaintextBytes {
		return nil, ErrPlaintextTooLarge
	}

	if opts.KDF == 0 {
		opts.KDF = KDFPBKDF2HMACSHA256
	}
	if opts.Cipher == 0 {
		opts.Cipher = AEADAES256GCM
	}
	if opts.PBKDF2Iterations == 0 {
		opts.PBKDF2Iterations = DefaultPBKDF2Iterations
	}
	if opts.ScryptLog2N == 0 {
		opts.ScryptLog2N = DefaultScryptLog2N
	}
	if opts.ScryptR == 0 {
		opts.ScryptR = DefaultScryptR
	}
	if opts.ScryptP == 0 {
		opts.ScryptP = DefaultScryptP
	}

	hdr := EnvelopeHeader{
		Version: EnvelopeFormatVersion,
		KDF:     opts.KDF,
		Cipher:  opts.Cipher,
		Flags:   0,
	}
	switch opts.KDF {
	case KDFPBKDF2HMACSHA256:
		hdr.KDFParam1 = opts.PBKDF2Iterations
		hdr.KDFParam2 = 0
	case KDFScrypt:
		hdr.KDFParam1 = opts.ScryptLog2N
		hdr.KDFParam2 = (uint32(opts.ScryptR) << 16) | uint32(opts.ScryptP)
	default:
		return nil, ErrUnsupportedAlgorithm
	}
	if err := validateKDFHeader(hdr); err != nil {
		return nil, ErrInvalidParameters
	}
	if _, err := io.ReadFull(rand.Reader, hdr.Salt[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, hdr.Nonce[:]); err != nil {
		return nil, err
	}

	key, err := deriveEnvelopeKey(hdr, passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	aead, err := newEnvelopeAEAD(hdr.Cipher, key)
	if err != nil {
		return nil, err
	}

	rawHdr := serializeHeader(hdr)
	aad := buildAAD(rawHdr[:], contextAAD)
	out := make([]byte, EnvelopeHeaderSize, EnvelopeHeaderSize+len(plaintext)+EnvelopeTagSize)
	copy(out, rawHdr[:])
	return aead.Seal(out, hdr.Nonce[:], plaintext, aad), nil
}

// readRegularFileBounded reads at most maxBytes from a regular, non-symlink
// file path, refusing symlinks, directories, devices, and oversized files.
func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: empty path", ErrUnsafeInputPath)
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s is a symlink", ErrUnsafeInputPath, path)
	}
	if linfo.IsDir() {
		return nil, fmt.Errorf("%w: %s is a directory", ErrUnsafeInputPath, path)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafeInputPath, path)
	}
	if linfo.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds limit of %d bytes", ErrTooLarge, linfo.Size(), maxBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s changed during open", ErrUnsafeInputPath, path)
	}
	if finfo.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds limit of %d bytes", ErrTooLarge, finfo.Size(), maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		clear(data)
		return nil, fmt.Errorf("%w: file exceeds limit of %d bytes", ErrTooLarge, maxBytes)
	}
	return data, nil
}

// DecodeSnapshot parses and validates a decrypted Boring Browser sync snapshot.
func DecodeSnapshot(plaintext []byte) (*SyncSnapshot, error) {
	if len(plaintext) == 0 {
		return nil, fmt.Errorf("%w: empty snapshot", ErrCorruptSnapshot)
	}
	if len(plaintext) > MaxSnapshotPlaintextBytes {
		return nil, ErrPlaintextTooLarge
	}

	var snap SyncSnapshot
	dec := json.NewDecoder(bytes.NewReader(plaintext))
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptSnapshot, err)
	}
	// Reject trailing garbage after the root JSON object.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing data after JSON root", ErrCorruptSnapshot)
	}
	if snap.SchemaVersion != SyncSchemaVersion {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedSchema, snap.SchemaVersion)
	}
	return &snap, nil
}

func hasASCIIControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// isAllowedHTTPURL strictly allows http:// and https:// URLs with a non-empty
// host and zero control characters, rejecting javascript:, data:, file:, etc.
func isAllowedHTTPURL(raw string) bool {
	if raw == "" || len(raw) > 4096 || hasASCIIControlChars(raw) {
		return false
	}
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return false
	}
	return true
}

func cleanSingleLineText(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	prevSpace := true
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}

// LiveBookmarks returns all non-deleted bookmarks with valid HTTP/HTTPS URLs.
func (s *SyncSnapshot) LiveBookmarks() []SyncBookmark {
	out := make([]SyncBookmark, 0, len(s.Bookmarks))
	for _, b := range s.Bookmarks {
		if b.Deleted || !isAllowedHTTPURL(b.URL) {
			continue
		}
		out = append(out, b)
	}
	return out
}

// LiveDeviceTabSets returns all non-deleted device tab sets with OTR and
// non-HTTP(S) tabs stripped.
func (s *SyncSnapshot) LiveDeviceTabSets() []DeviceTabSet {
	out := make([]DeviceTabSet, 0, len(s.DeviceTabs))
	for _, d := range s.DeviceTabs {
		if d.Deleted || d.DeviceID == "" {
			continue
		}
		clean := d
		clean.DeviceLabel = cleanSingleLineText(d.DeviceLabel)
		clean.Tabs = make([]SyncOpenTab, 0, len(d.Tabs))
		for _, tab := range d.Tabs {
			if tab.OffTheRecord || tab.Incognito || tab.OTR {
				continue
			}
			if !isAllowedHTTPURL(tab.URL) {
				continue
			}
			cleanTab := tab
			cleanTab.Title = cleanSingleLineText(tab.Title)
			cleanTab.WorkspaceName = cleanSingleLineText(tab.WorkspaceName)
			cleanTab.OffTheRecord = false
			cleanTab.Incognito = false
			cleanTab.OTR = false
			clean.Tabs = append(clean.Tabs, cleanTab)
		}
		out = append(out, clean)
	}
	return out
}
