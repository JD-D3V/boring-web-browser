// Command boring-vault-cli is a strictly read-only, zero-lock-in companion CLI
// for inspecting, verifying, and exporting Boring Browser BSYNC01 encrypted
// folder-sync vaults without running the browser.
//
// Passphrases are accepted ONLY via interactive prompt, --passphrase-env, or
// --passphrase-file (never via a CLI argv flag, which leaks in process lists).
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type cliIO struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	getenv func(string) string
}

type commonAuthFlags struct {
	passphraseEnv  string
	passphraseFile string
	contextAAD     string
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `boring-vault-cli: read-only inspector & exporter for Boring Browser BSYNC01 vaults

Usage:
  boring-vault-cli inspect [--json] <vault-file>
  boring-vault-cli verify [--json] [auth-flags] <vault-file>
  boring-vault-cli list-bookmarks [auth-flags] <vault-file>
  boring-vault-cli list-tabs [auth-flags] <vault-file>
  boring-vault-cli export-bookmarks <vault-file> [--format html|json] [--out FILE] [auth-flags]
  boring-vault-cli export-tabs <vault-file> [--format md|json] [--out FILE] [auth-flags]

Auth flags (passphrase is NEVER accepted as a CLI argument):
  --passphrase-env VAR     Read vault passphrase from environment variable VAR
  --passphrase-file PATH   Read vault passphrase from a regular file (<= 4096 bytes)
  --context-aad STRING     AEAD domain separation string (default: boring-folder-sync-vault-v1)
                           If neither --passphrase-env nor --passphrase-file is set,
                           prompts interactively on stdin.
`)
}

// reorderFlags allows flags to appear either before or after positional
// arguments (for example: "export-bookmarks vault.bsync --format html").
// It explicitly rejects --passphrase / -passphrase argv flags.
func reorderFlags(args []string, valueFlags map[string]bool) ([]string, error) {
	var flags []string
	var positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			trimmed := strings.TrimLeft(arg, "-")
			name, _, hasEq := strings.Cut(trimmed, "=")
			if name == "passphrase" || name == "password" {
				return nil, errors.New("refusing --passphrase CLI flag (command-line arguments leak in process listings); use interactive prompt, --passphrase-env, or --passphrase-file")
			}
			flags = append(flags, arg)
			if !hasEq && valueFlags[name] {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("flag %s requires a value", arg)
				}
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positionals = append(positionals, arg)
	}
	return append(flags, positionals...), nil
}

func registerAuthFlags(fs *flag.FlagSet, auth *commonAuthFlags) {
	fs.StringVar(&auth.passphraseEnv, "passphrase-env", "", "environment variable containing the vault passphrase")
	fs.StringVar(&auth.passphraseFile, "passphrase-file", "", "regular file containing the vault passphrase")
	fs.StringVar(&auth.contextAAD, "context-aad", DefaultVaultContextAAD, "AEAD domain-separation context string")
}

func readPassphrase(auth commonAuthFlags, ioCfg cliIO) ([]byte, error) {
	if auth.passphraseEnv != "" && auth.passphraseFile != "" {
		return nil, errors.New("specify at most one of --passphrase-env or --passphrase-file")
	}

	if auth.passphraseEnv != "" {
		val := ioCfg.getenv(auth.passphraseEnv)
		if val == "" {
			return nil, fmt.Errorf("environment variable %q is empty or unset", auth.passphraseEnv)
		}
		if len(val) > MaxPassphraseBytes {
			return nil, ErrPassphraseTooLong
		}
		return []byte(val), nil
	}

	if auth.passphraseFile != "" {
		// Allow room for one trailing CRLF in the file before trimming.
		raw, err := readRegularFileBounded(auth.passphraseFile, MaxPassphraseBytes+2)
		if err != nil {
			return nil, fmt.Errorf("could not read passphrase file: %w", err)
		}
		raw = trimSingleTrailingNewline(raw)
		if len(raw) == 0 {
			clear(raw)
			return nil, ErrEmptyPassphrase
		}
		if len(raw) > MaxPassphraseBytes {
			clear(raw)
			return nil, ErrPassphraseTooLong
		}
		return raw, nil
	}

	// Interactive prompt fallback when neither env nor file was provided.
	if _, err := fmt.Fprint(ioCfg.stderr, "Vault passphrase: "); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(io.LimitReader(ioCfg.stdin, MaxPassphraseBytes+2))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		clear(line)
		return nil, fmt.Errorf("failed reading passphrase: %w", err)
	}
	line = trimSingleTrailingNewline(line)
	if len(line) == 0 {
		clear(line)
		return nil, ErrEmptyPassphrase
	}
	if len(line) > MaxPassphraseBytes {
		clear(line)
		return nil, ErrPassphraseTooLong
	}
	return line, nil
}

func trimSingleTrailingNewline(b []byte) []byte {
	if bytes.HasSuffix(b, []byte("\r\n")) {
		b[len(b)-2] = 0
		b[len(b)-1] = 0
		return b[:len(b)-2]
	}
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b[len(b)-1] = 0
		return b[:len(b)-1]
	}
	return b
}

func openAndDecryptVault(vaultPath string, auth commonAuthFlags, ioCfg cliIO) (*SyncSnapshot, EnvelopeHeader, error) {
	envelope, err := readRegularFileBounded(vaultPath, MaxEnvelopeBytes)
	if err != nil {
		return nil, EnvelopeHeader{}, err
	}
	// Fail fast on malformed/unsupported headers before prompting for passphrase.
	if _, err := ParseEnvelopeHeader(envelope); err != nil {
		return nil, EnvelopeHeader{}, err
	}

	passphrase, err := readPassphrase(auth, ioCfg)
	if err != nil {
		return nil, EnvelopeHeader{}, err
	}
	defer clear(passphrase)

	plaintext, hdr, err := DecryptEnvelope(envelope, passphrase, auth.contextAAD)
	if err != nil {
		return nil, EnvelopeHeader{}, err
	}
	defer clear(plaintext)

	snap, err := DecodeSnapshot(plaintext)
	if err != nil {
		return nil, EnvelopeHeader{}, err
	}
	return snap, hdr, nil
}

func writeExportOutput(outPath, vaultPath string, stdout io.Writer, writeFn func(io.Writer) error) error {
	if outPath == "" {
		return writeFn(stdout)
	}

	absOut, errOut := filepath.Abs(outPath)
	absVault, errVault := filepath.Abs(vaultPath)
	if errOut == nil && errVault == nil && strings.EqualFold(absOut, absVault) {
		return errors.New("refusing to write export over the input vault file")
	}

	if linfo, err := os.Lstat(outPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() {
			return fmt.Errorf("%w: cannot write to symlink or directory %s", ErrUnsafeInputPath, outPath)
		}
		if vinfo, verr := os.Stat(vaultPath); verr == nil && os.SameFile(linfo, vinfo) {
			return errors.New("refusing to write export over the input vault file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	var buf bytes.Buffer
	if err := writeFn(&buf); err != nil {
		return err
	}
	return os.WriteFile(outPath, buf.Bytes(), 0o600)
}

func runCLI(args []string, ioCfg cliIO) int {
	if ioCfg.stdin == nil {
		ioCfg.stdin = os.Stdin
	}
	if ioCfg.stdout == nil {
		ioCfg.stdout = os.Stdout
	}
	if ioCfg.stderr == nil {
		ioCfg.stderr = os.Stderr
	}
	if ioCfg.getenv == nil {
		ioCfg.getenv = os.Getenv
	}

	if len(args) == 0 {
		printUsage(ioCfg.stderr)
		return 2
	}

	cmd := args[0]
	rest := args[1:]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		printUsage(ioCfg.stdout)
		return 0
	}

	var err error
	switch cmd {
	case "inspect":
		err = cmdInspect(rest, ioCfg)
	case "verify":
		err = cmdVerify(rest, ioCfg)
	case "list-bookmarks":
		err = cmdListBookmarks(rest, ioCfg)
	case "list-tabs":
		err = cmdListTabs(rest, ioCfg)
	case "export-bookmarks":
		err = cmdExportBookmarks(rest, ioCfg)
	case "export-tabs":
		err = cmdExportTabs(rest, ioCfg)
	default:
		_, _ = fmt.Fprintf(ioCfg.stderr, "unknown command %q\n\n", cmd)
		printUsage(ioCfg.stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		_, _ = fmt.Fprintf(ioCfg.stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func cmdInspect(args []string, ioCfg cliIO) error {
	reordered, err := reorderFlags(args, map[string]bool{})
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	asJSON := fs.Bool("json", false, "output header metadata as JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: boring-vault-cli inspect [--json] <vault-file>")
	}
	data, err := readRegularFileBounded(fs.Arg(0), MaxEnvelopeBytes)
	if err != nil {
		return err
	}
	hdr, err := ParseEnvelopeHeader(data)
	if err != nil {
		return err
	}
	return writeInspect(ioCfg.stdout, hdr, len(data), *asJSON)
}

func cmdVerify(args []string, ioCfg cliIO) error {
	reordered, err := reorderFlags(args, map[string]bool{
		"passphrase-env":  true,
		"passphrase-file": true,
		"context-aad":     true,
	})
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	asJSON := fs.Bool("json", false, "output verification result as JSON")
	var auth commonAuthFlags
	registerAuthFlags(fs, &auth)
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: boring-vault-cli verify [--json] [auth-flags] <vault-file>")
	}
	snap, hdr, err := openAndDecryptVault(fs.Arg(0), auth, ioCfg)
	if err != nil {
		return err
	}
	return writeVerify(ioCfg.stdout, hdr, snap, *asJSON)
}

func cmdListBookmarks(args []string, ioCfg cliIO) error {
	reordered, err := reorderFlags(args, map[string]bool{
		"passphrase-env":  true,
		"passphrase-file": true,
		"context-aad":     true,
	})
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("list-bookmarks", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	var auth commonAuthFlags
	registerAuthFlags(fs, &auth)
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: boring-vault-cli list-bookmarks [auth-flags] <vault-file>")
	}
	snap, _, err := openAndDecryptVault(fs.Arg(0), auth, ioCfg)
	if err != nil {
		return err
	}
	return writeListBookmarks(ioCfg.stdout, snap)
}

func cmdListTabs(args []string, ioCfg cliIO) error {
	reordered, err := reorderFlags(args, map[string]bool{
		"passphrase-env":  true,
		"passphrase-file": true,
		"context-aad":     true,
	})
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("list-tabs", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	var auth commonAuthFlags
	registerAuthFlags(fs, &auth)
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: boring-vault-cli list-tabs [auth-flags] <vault-file>")
	}
	snap, _, err := openAndDecryptVault(fs.Arg(0), auth, ioCfg)
	if err != nil {
		return err
	}
	return writeListTabs(ioCfg.stdout, snap)
}

func cmdExportBookmarks(args []string, ioCfg cliIO) error {
	reordered, err := reorderFlags(args, map[string]bool{
		"format":          true,
		"out":             true,
		"passphrase-env":  true,
		"passphrase-file": true,
		"context-aad":     true,
	})
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("export-bookmarks", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	format := fs.String("format", "html", "output format: html or json")
	outPath := fs.String("out", "", "optional output file path (defaults to stdout)")
	var auth commonAuthFlags
	registerAuthFlags(fs, &auth)
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: boring-vault-cli export-bookmarks <vault-file> [--format html|json] [--out FILE] [auth-flags]")
	}
	fmtLower := strings.ToLower(strings.TrimSpace(*format))
	if fmtLower != "html" && fmtLower != "json" {
		return fmt.Errorf("unsupported bookmark export format %q (expected html or json)", *format)
	}
	vaultPath := fs.Arg(0)
	snap, _, err := openAndDecryptVault(vaultPath, auth, ioCfg)
	if err != nil {
		return err
	}
	return writeExportOutput(*outPath, vaultPath, ioCfg.stdout, func(w io.Writer) error {
		if fmtLower == "json" {
			return ExportBookmarksJSON(w, snap)
		}
		return ExportBookmarksHTML(w, snap)
	})
}

func cmdExportTabs(args []string, ioCfg cliIO) error {
	reordered, err := reorderFlags(args, map[string]bool{
		"format":          true,
		"out":             true,
		"passphrase-env":  true,
		"passphrase-file": true,
		"context-aad":     true,
	})
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("export-tabs", flag.ContinueOnError)
	fs.SetOutput(ioCfg.stderr)
	format := fs.String("format", "md", "output format: md or json")
	outPath := fs.String("out", "", "optional output file path (defaults to stdout)")
	var auth commonAuthFlags
	registerAuthFlags(fs, &auth)
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: boring-vault-cli export-tabs <vault-file> [--format md|json] [--out FILE] [auth-flags]")
	}
	fmtLower := strings.ToLower(strings.TrimSpace(*format))
	if fmtLower != "md" && fmtLower != "json" {
		return fmt.Errorf("unsupported tab export format %q (expected md or json)", *format)
	}
	vaultPath := fs.Arg(0)
	snap, _, err := openAndDecryptVault(vaultPath, auth, ioCfg)
	if err != nil {
		return err
	}
	return writeExportOutput(*outPath, vaultPath, ioCfg.stdout, func(w io.Writer) error {
		if fmtLower == "json" {
			return ExportTabsJSON(w, snap)
		}
		return ExportTabsMarkdown(w, snap)
	})
}

func main() {
	os.Exit(runCLI(os.Args[1:], cliIO{}))
}
