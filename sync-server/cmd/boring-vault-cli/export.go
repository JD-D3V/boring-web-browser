package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"sort"
	"strings"
)

type inspectReport struct {
	Magic              string `json:"magic"`
	FormatVersion      uint16 `json:"format_version"`
	KDF                string `json:"kdf"`
	KDFID              uint8  `json:"kdf_id"`
	PBKDF2Iterations   uint32 `json:"pbkdf2_iterations,omitempty"`
	ScryptN            int    `json:"scrypt_n,omitempty"`
	ScryptR            int    `json:"scrypt_r,omitempty"`
	ScryptP            int    `json:"scrypt_p,omitempty"`
	Cipher             string `json:"cipher"`
	CipherID           uint8  `json:"cipher_id"`
	Flags              uint32 `json:"flags"`
	SaltHex            string `json:"salt_hex"`
	NonceHex           string `json:"nonce_hex"`
	EnvelopeSizeBytes  int    `json:"envelope_size_bytes"`
	PayloadSizeBytes   int    `json:"payload_size_bytes"`
	AuthTagSizeBytes   int    `json:"auth_tag_size_bytes"`
	HeaderSizeBytes    int    `json:"header_size_bytes"`
	HasCompleteAuthTag bool   `json:"has_complete_auth_tag"`
}

func buildInspectReport(hdr EnvelopeHeader, envelopeLen int) inspectReport {
	hasTag := envelopeLen >= MinEnvelopeSize
	payloadBytes := 0
	if hasTag {
		payloadBytes = envelopeLen - EnvelopeHeaderSize - EnvelopeTagSize
	}
	rep := inspectReport{
		Magic:              "BSYNC01",
		FormatVersion:      hdr.Version,
		KDF:                hdr.KDF.String(),
		KDFID:              uint8(hdr.KDF),
		Cipher:             hdr.Cipher.String(),
		CipherID:           uint8(hdr.Cipher),
		Flags:              hdr.Flags,
		SaltHex:            hex.EncodeToString(hdr.Salt[:]),
		NonceHex:           hex.EncodeToString(hdr.Nonce[:]),
		EnvelopeSizeBytes:  envelopeLen,
		PayloadSizeBytes:   payloadBytes,
		AuthTagSizeBytes:   EnvelopeTagSize,
		HeaderSizeBytes:    EnvelopeHeaderSize,
		HasCompleteAuthTag: hasTag,
	}
	switch hdr.KDF {
	case KDFPBKDF2HMACSHA256:
		rep.PBKDF2Iterations = hdr.KDFParam1
	case KDFScrypt:
		rep.ScryptN, rep.ScryptR, rep.ScryptP = hdr.ScryptParams()
	}
	return rep
}

func writeInspect(w io.Writer, hdr EnvelopeHeader, envelopeLen int, asJSON bool) error {
	rep := buildInspectReport(hdr, envelopeLen)
	if asJSON {
		return writePrettyJSON(w, rep)
	}
	var kdfDetail string
	switch hdr.KDF {
	case KDFPBKDF2HMACSHA256:
		kdfDetail = fmt.Sprintf("%s (iterations=%d)", rep.KDF, rep.PBKDF2Iterations)
	case KDFScrypt:
		kdfDetail = fmt.Sprintf("%s (N=%d, r=%d, p=%d)", rep.KDF, rep.ScryptN, rep.ScryptR, rep.ScryptP)
	default:
		kdfDetail = rep.KDF
	}
	_, err := fmt.Fprintf(
		w,
		"Magic:        %s\n"+
			"Version:      %d\n"+
			"KDF:          %s\n"+
			"Cipher:       %s\n"+
			"Flags:        0x%08x\n"+
			"Salt:         %s\n"+
			"Nonce:        %s\n"+
			"File size:    %d bytes\n"+
			"Payload size: %d bytes\n",
		rep.Magic,
		rep.FormatVersion,
		kdfDetail,
		rep.Cipher,
		rep.Flags,
		rep.SaltHex,
		rep.NonceHex,
		rep.EnvelopeSizeBytes,
		rep.PayloadSizeBytes,
	)
	return err
}

type verifyReport struct {
	Valid             bool   `json:"valid"`
	FormatVersion     uint16 `json:"format_version"`
	KDF               string `json:"kdf"`
	Cipher            string `json:"cipher"`
	SchemaVersion     uint32 `json:"schema_version"`
	OriginDeviceID    string `json:"origin_device_id"`
	SnapshotRevision  uint64 `json:"snapshot_revision"`
	UpdatedAtMs       int64  `json:"updated_at_ms"`
	LiveBookmarks     int    `json:"live_bookmarks"`
	DeletedBookmarks  int    `json:"deleted_bookmarks"`
	LiveSettings      int    `json:"live_settings"`
	LiveCustomRules   int    `json:"live_custom_rules"`
	LiveDeviceTabSets int    `json:"live_device_tab_sets"`
	LiveOpenTabs      int    `json:"live_open_tabs"`
}

func writeVerify(w io.Writer, hdr EnvelopeHeader, snap *SyncSnapshot, asJSON bool) error {
	liveBM := snap.LiveBookmarks()
	deletedBM := 0
	for _, b := range snap.Bookmarks {
		if b.Deleted {
			deletedBM++
		}
	}
	liveSettings := 0
	for _, s := range snap.Settings {
		if !s.Deleted {
			liveSettings++
		}
	}
	liveRules := 0
	for _, r := range snap.CustomRules {
		if !r.Deleted {
			liveRules++
		}
	}
	liveDevices := snap.LiveDeviceTabSets()
	liveTabs := 0
	for _, d := range liveDevices {
		liveTabs += len(d.Tabs)
	}

	rep := verifyReport{
		Valid:             true,
		FormatVersion:     hdr.Version,
		KDF:               hdr.KDF.String(),
		Cipher:            hdr.Cipher.String(),
		SchemaVersion:     snap.SchemaVersion,
		OriginDeviceID:    snap.OriginDeviceID,
		SnapshotRevision:  snap.SnapshotRevision,
		UpdatedAtMs:       snap.UpdatedAtMs,
		LiveBookmarks:     len(liveBM),
		DeletedBookmarks:  deletedBM,
		LiveSettings:      liveSettings,
		LiveCustomRules:   liveRules,
		LiveDeviceTabSets: len(liveDevices),
		LiveOpenTabs:      liveTabs,
	}
	if asJSON {
		return writePrettyJSON(w, rep)
	}
	_, err := fmt.Fprintf(
		w,
		"Status:          OK (AEAD authenticated)\n"+
			"Envelope:        BSYNC01 v%d (%s / %s)\n"+
			"Schema version:  %d\n"+
			"Origin device:   %s\n"+
			"Revision:        %d\n"+
			"Updated at (ms): %d\n"+
			"Bookmarks:       %d live (%d deleted)\n"+
			"Settings:        %d live\n"+
			"Custom rules:    %d live\n"+
			"Synced tabs:     %d tabs across %d device(s)\n",
		rep.FormatVersion,
		rep.KDF,
		rep.Cipher,
		rep.SchemaVersion,
		rep.OriginDeviceID,
		rep.SnapshotRevision,
		rep.UpdatedAtMs,
		rep.LiveBookmarks,
		rep.DeletedBookmarks,
		rep.LiveSettings,
		rep.LiveCustomRules,
		rep.LiveOpenTabs,
		rep.LiveDeviceTabSets,
	)
	return err
}

func sortBookmarks(bookmarks []SyncBookmark) []SyncBookmark {
	sorted := make([]SyncBookmark, len(bookmarks))
	copy(sorted, bookmarks)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].FolderPath != sorted[j].FolderPath {
			return sorted[i].FolderPath < sorted[j].FolderPath
		}
		if sorted[i].Position != sorted[j].Position {
			return sorted[i].Position < sorted[j].Position
		}
		if sorted[i].Title != sorted[j].Title {
			return sorted[i].Title < sorted[j].Title
		}
		if sorted[i].URL != sorted[j].URL {
			return sorted[i].URL < sorted[j].URL
		}
		return sorted[i].ID < sorted[j].ID
	})
	return sorted
}

func sortDeviceTabSets(sets []DeviceTabSet) []DeviceTabSet {
	sorted := make([]DeviceTabSet, len(sets))
	copy(sorted, sets)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].UpdatedAtMs != sorted[j].UpdatedAtMs {
			return sorted[i].UpdatedAtMs > sorted[j].UpdatedAtMs
		}
		return sorted[i].DeviceID < sorted[j].DeviceID
	})
	return sorted
}

func writeListBookmarks(w io.Writer, snap *SyncSnapshot) error {
	bms := sortBookmarks(snap.LiveBookmarks())
	if len(bms) == 0 {
		_, err := fmt.Fprintln(w, "(no live bookmarks)")
		return err
	}
	for _, b := range bms {
		folder := cleanSingleLineText(b.FolderPath)
		if folder == "" {
			folder = "other"
		}
		title := cleanSingleLineText(b.Title)
		if title == "" {
			title = b.URL
		}
		if _, err := fmt.Fprintf(w, "[%s] %s\t%s\n", folder, title, b.URL); err != nil {
			return err
		}
	}
	return nil
}

func writeListTabs(w io.Writer, snap *SyncSnapshot) error {
	devices := sortDeviceTabSets(snap.LiveDeviceTabSets())
	if len(devices) == 0 {
		_, err := fmt.Fprintln(w, "(no synced device tabs)")
		return err
	}
	for idx, dev := range devices {
		if idx > 0 {
			if _, err := fmt.Fprintln(w); err != nil {
				return err
			}
		}
		label := dev.DeviceLabel
		if label == "" {
			label = dev.DeviceID
		}
		if _, err := fmt.Fprintf(w, "Device: %s (%s) - %d tab(s)\n", label, dev.DeviceID, len(dev.Tabs)); err != nil {
			return err
		}
		for _, tab := range dev.Tabs {
			title := tab.Title
			if title == "" {
				title = tab.URL
			}
			var tags []string
			if tab.Pinned {
				tags = append(tags, "pinned")
			}
			if tab.WorkspaceName != "" {
				tags = append(tags, "workspace="+tab.WorkspaceName)
			}
			prefix := ""
			if len(tags) > 0 {
				prefix = "[" + strings.Join(tags, ", ") + "] "
			}
			if _, err := fmt.Fprintf(w, "  - %s%s\t%s\n", prefix, title, tab.URL); err != nil {
				return err
			}
		}
	}
	return nil
}

type bookmarkFolderNode struct {
	name      string
	isToolbar bool
	children  map[string]*bookmarkFolderNode
	bookmarks []SyncBookmark
}

func newBookmarkFolderNode(name string, isToolbar bool) *bookmarkFolderNode {
	return &bookmarkFolderNode{
		name:      name,
		isToolbar: isToolbar,
		children:  make(map[string]*bookmarkFolderNode),
	}
}

func normalizeFolderSegments(folderPath string) ([]string, bool) {
	raw := strings.Split(folderPath, "/")
	segs := make([]string, 0, len(raw))
	for _, s := range raw {
		cleaned := cleanSingleLineText(s)
		if cleaned != "" {
			segs = append(segs, cleaned)
		}
	}
	if len(segs) == 0 {
		return []string{"Other bookmarks"}, false
	}
	switch strings.ToLower(segs[0]) {
	case "bar", "bookmarks bar":
		segs[0] = "Bookmarks bar"
		return segs, true
	case "other", "other bookmarks":
		segs[0] = "Other bookmarks"
		return segs, false
	case "mobile", "mobile bookmarks":
		segs[0] = "Mobile bookmarks"
		return segs, false
	default:
		return segs, false
	}
}

// ExportBookmarksHTML writes a standard Netscape Bookmark HTML file importable
// into Chrome, Firefox, Edge, and Safari. Every title, folder name, and href
// attribute is strictly HTML-escaped and restricted to HTTP/HTTPS URLs.
func ExportBookmarksHTML(w io.Writer, snap *SyncSnapshot) error {
	root := newBookmarkFolderNode("", false)
	for _, b := range snap.LiveBookmarks() {
		segs, isBar := normalizeFolderSegments(b.FolderPath)
		cur := root
		for idx, seg := range segs {
			child, ok := cur.children[seg]
			if !ok {
				child = newBookmarkFolderNode(seg, idx == 0 && isBar)
				cur.children[seg] = child
			}
			cur = child
		}
		cur.bookmarks = append(cur.bookmarks, b)
	}

	header := "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n" +
		"<!-- This is an automatically generated file.\n" +
		"     It will be read and overwritten.\n" +
		"     DO NOT EDIT! -->\n" +
		"<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n" +
		"<TITLE>Bookmarks</TITLE>\n" +
		"<H1>Bookmarks</H1>\n" +
		"<DL><p>\n"
	if _, err := io.WriteString(w, header); err != nil {
		return err
	}

	if err := writeBookmarkFolderChildren(w, root, 1); err != nil {
		return err
	}
	_, err := io.WriteString(w, "</DL><p>\n")
	return err
}

func writeBookmarkFolderChildren(w io.Writer, node *bookmarkFolderNode, depth int) error {
	indent := strings.Repeat("    ", depth)

	// Sort child folders deterministically with Bookmarks bar first at top level.
	names := make([]string, 0, len(node.children))
	for name := range node.children {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		ci := node.children[names[i]]
		cj := node.children[names[j]]
		if ci.isToolbar != cj.isToolbar {
			return ci.isToolbar
		}
		return names[i] < names[j]
	})

	for _, name := range names {
		child := node.children[name]
		attrs := ""
		if child.isToolbar {
			attrs = " PERSONAL_TOOLBAR_FOLDER=\"true\""
		}
		if _, err := fmt.Fprintf(w, "%s<DT><H3%s>%s</H3>\n%s<DL><p>\n",
			indent, attrs, html.EscapeString(child.name), indent); err != nil {
			return err
		}
		if err := writeBookmarkFolderChildren(w, child, depth+1); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "%s</DL><p>\n", indent); err != nil {
			return err
		}
	}

	bms := sortBookmarks(node.bookmarks)
	for _, b := range bms {
		if !isAllowedHTTPURL(b.URL) {
			continue
		}
		title := cleanSingleLineText(b.Title)
		if title == "" {
			title = b.URL
		}
		addDateAttr := ""
		if b.Rev.TimestampMs > 0 {
			addDateAttr = fmt.Sprintf(" ADD_DATE=\"%d\"", b.Rev.TimestampMs/1000)
		}
		if _, err := fmt.Fprintf(w, "%s<DT><A HREF=\"%s\"%s>%s</A>\n",
			indent, html.EscapeString(b.URL), addDateAttr, html.EscapeString(title)); err != nil {
			return err
		}
	}
	return nil
}

type exportedBookmark struct {
	ID         string `json:"id"`
	URL        string `json:"url"`
	Title      string `json:"title"`
	FolderPath string `json:"folder"`
	Position   int64  `json:"pos"`
	UpdatedMs  int64  `json:"updated_at_ms"`
}

type exportedBookmarksPayload struct {
	SchemaVersion    uint32             `json:"schema_version"`
	OriginDeviceID   string             `json:"origin_device_id"`
	SnapshotRevision uint64             `json:"snapshot_revision"`
	UpdatedAtMs      int64              `json:"updated_at_ms"`
	Bookmarks        []exportedBookmark `json:"bookmarks"`
}

// ExportBookmarksJSON writes live bookmarks as deterministic JSON.
func ExportBookmarksJSON(w io.Writer, snap *SyncSnapshot) error {
	bms := sortBookmarks(snap.LiveBookmarks())
	items := make([]exportedBookmark, 0, len(bms))
	for _, b := range bms {
		items = append(items, exportedBookmark{
			ID:         b.ID,
			URL:        b.URL,
			Title:      cleanSingleLineText(b.Title),
			FolderPath: cleanSingleLineText(b.FolderPath),
			Position:   b.Position,
			UpdatedMs:  b.Rev.TimestampMs,
		})
	}
	return writePrettyJSON(w, exportedBookmarksPayload{
		SchemaVersion:    snap.SchemaVersion,
		OriginDeviceID:   snap.OriginDeviceID,
		SnapshotRevision: snap.SnapshotRevision,
		UpdatedAtMs:      snap.UpdatedAtMs,
		Bookmarks:        items,
	})
}

func escapeMarkdownText(s string) string {
	cleaned := cleanSingleLineText(s)
	replacer := strings.NewReplacer(
		"\\", "\\\\",
		"[", "\\[",
		"]", "\\]",
		"(", "\\(",
		")", "\\)",
		"<", "&lt;",
		">", "&gt;",
		"`", "\\`",
	)
	return replacer.Replace(cleaned)
}

func escapeMarkdownURL(rawURL string) string {
	// Percent-encode characters that can break Markdown link destinations.
	replacer := strings.NewReplacer(
		" ", "%20",
		"(", "%28",
		")", "%29",
		"<", "%3C",
		">", "%3E",
	)
	return replacer.Replace(rawURL)
}

// ExportTabsMarkdown writes synced per-device open tabs as escaped Markdown.
func ExportTabsMarkdown(w io.Writer, snap *SyncSnapshot) error {
	devices := sortDeviceTabSets(snap.LiveDeviceTabSets())
	if _, err := io.WriteString(w, "# Synced Open Tabs\n"); err != nil {
		return err
	}
	if len(devices) == 0 {
		_, err := io.WriteString(w, "\nNo synced device tabs.\n")
		return err
	}
	for _, dev := range devices {
		label := dev.DeviceLabel
		if label == "" {
			label = dev.DeviceID
		}
		if _, err := fmt.Fprintf(w, "\n## %s (%s)\n\n",
			escapeMarkdownText(label), escapeMarkdownText(dev.DeviceID)); err != nil {
			return err
		}
		if len(dev.Tabs) == 0 {
			if _, err := io.WriteString(w, "- *(no open tabs)*\n"); err != nil {
				return err
			}
			continue
		}
		for _, tab := range dev.Tabs {
			if !isAllowedHTTPURL(tab.URL) {
				continue
			}
			title := tab.Title
			if title == "" {
				title = tab.URL
			}
			var meta []string
			if tab.Pinned {
				meta = append(meta, "pinned")
			}
			if tab.WorkspaceName != "" {
				meta = append(meta, "workspace: "+escapeMarkdownText(tab.WorkspaceName))
			}
			suffix := ""
			if len(meta) > 0 {
				suffix = " (" + strings.Join(meta, ", ") + ")"
			}
			if _, err := fmt.Fprintf(w, "- [%s](%s)%s\n",
				escapeMarkdownText(title), escapeMarkdownURL(tab.URL), suffix); err != nil {
				return err
			}
		}
	}
	return nil
}

type exportedTabsPayload struct {
	SchemaVersion    uint32         `json:"schema_version"`
	OriginDeviceID   string         `json:"origin_device_id"`
	SnapshotRevision uint64         `json:"snapshot_revision"`
	UpdatedAtMs      int64          `json:"updated_at_ms"`
	DeviceTabs       []DeviceTabSet `json:"device_tabs"`
}

// ExportTabsJSON writes synced per-device open tabs as deterministic JSON.
func ExportTabsJSON(w io.Writer, snap *SyncSnapshot) error {
	devices := sortDeviceTabSets(snap.LiveDeviceTabSets())
	return writePrettyJSON(w, exportedTabsPayload{
		SchemaVersion:    snap.SchemaVersion,
		OriginDeviceID:   snap.OriginDeviceID,
		SnapshotRevision: snap.SnapshotRevision,
		UpdatedAtMs:      snap.UpdatedAtMs,
		DeviceTabs:       devices,
	})
}

func writePrettyJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
