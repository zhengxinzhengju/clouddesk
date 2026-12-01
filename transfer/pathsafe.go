// Package transfer implements bidirectional file transfer over the reliable
// data stream: sender and receiver state machines, resumable chunking,
// CRC-32 + SHA-256 verification and destination path safety.
package transfer

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Windows reserved device names (case-insensitive, with or without
// extension).
var windowsReservedNames = []string{
	"CON", "PRN", "AUX", "NUL",
	"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
	"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}

// DefaultDeniedRoots returns the OS-protected directories a receive path may
// never fall into.
func DefaultDeniedRoots() []string {
	if runtime.GOOS == "windows" {
		roots := []string{
			`C:\Windows`,
			`C:\Program Files`,
			`C:\Program Files (x86)`,
			`C:\ProgramData`,
		}
		if systemRoot := os.Getenv("SystemRoot"); systemRoot != "" {
			roots = append(roots, systemRoot)
		}
		return roots
	}
	return []string{
		"/etc", "/boot", "/bin", "/sbin", "/usr", "/lib", "/lib64",
		"/proc", "/sys", "/dev", "/root",
	}
}

// SafeDestination validates fileName and resolves it under destDir. It
// enforces four layers of protection (FR-20):
//
//  1. the name must be a plain file name (no separators, no "..", not
//     absolute, no control bytes or embedded NUL; on Windows no ':' either,
//     which blocks NTFS alternate data streams);
//  2. destDir must live inside one of allowedRoots (the receive whitelist);
//  3. the resolved path must not fall into deniedRoots (system directories);
//  4. Windows-reserved device names are refused on the stem before the first
//     dot, so "NUL.tar.gz" is rejected as well.
func SafeDestination(destDir, fileName string, allowedRoots, deniedRoots []string) (string, error) {
	// Surrounding whitespace is trimmed: the resolved path is what gets stored,
	// so "  report.pdf  " and "report.pdf" stay the same single file. Any other
	// renormalisation (separators, dot segments) is refused further down rather
	// than silently rewritten.
	name := strings.TrimSpace(fileName)
	if name == "" {
		return "", fmt.Errorf("transfer: file name must not be empty")
	}
	clean := filepath.Clean(name)
	if clean == "." || clean == ".." {
		return "", fmt.Errorf("transfer: illegal file name %q", fileName)
	}
	if filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" {
		return "", fmt.Errorf("transfer: absolute path %q is not allowed", fileName)
	}
	if strings.ContainsAny(clean, `/\`) || strings.ContainsAny(clean, string(filepath.Separator)) {
		return "", fmt.Errorf("transfer: path separators are not allowed in %q", fileName)
	}
	if clean != name {
		return "", fmt.Errorf("transfer: file name %q is not normalised", fileName)
	}
	if err := validateNameChars(clean); err != nil {
		return "", err
	}
	// Reserved device names are matched on the stem before the FIRST dot so
	// that "NUL.tar.gz" cannot slip past the check.
	stem := strings.ToUpper(clean)
	if idx := strings.IndexByte(stem, '.'); idx >= 0 {
		stem = stem[:idx]
	}
	for _, reserved := range windowsReservedNames {
		if stem == reserved {
			return "", fmt.Errorf("transfer: %q is a reserved device name", fileName)
		}
	}
	if destDir == "" {
		return "", fmt.Errorf("transfer: destination directory must not be empty")
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", fmt.Errorf("transfer: resolve destination directory: %w", err)
	}
	if len(allowedRoots) == 0 {
		return "", fmt.Errorf("transfer: no allowed receive roots configured")
	}
	allowed := false
	for _, root := range allowedRoots {
		absRoot, err := filepath.Abs(root)
		if err != nil {
			return "", fmt.Errorf("transfer: resolve allowed root %q: %w", root, err)
		}
		if pathWithin(absDest, absRoot) {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", fmt.Errorf("transfer: destination %q is outside the receive whitelist", absDest)
	}
	full := filepath.Join(absDest, clean)
	for _, denied := range deniedRoots {
		absDenied, err := filepath.Abs(denied)
		if err != nil {
			continue
		}
		if pathWithin(full, absDenied) {
			return "", fmt.Errorf("transfer: destination %q is a protected system location", full)
		}
	}
	return full, nil
}

// validateNameChars rejects characters that are unsafe on the target platform:
// control bytes (an embedded NUL would otherwise surface later as a raw OS
// error), and — on Windows — ':' (NTFS alternate data streams such as
// "report.pdf:hidden.exe" that hide the received file from directory
// listings), the reserved punctuation, and the trailing dot/space that the
// filesystem silently strips (which would alias two different names).
//
// ':' is a legal file-name character on POSIX systems, so the ADS rule is
// applied only when runtime.GOOS == "windows".
func validateNameChars(name string) error {
	for _, r := range name {
		if r == 0 {
			return fmt.Errorf("transfer: file name %q contains an embedded NUL byte", name)
		}
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("transfer: file name %q contains control characters", name)
		}
	}
	if runtime.GOOS != "windows" {
		return nil
	}
	if strings.ContainsRune(name, ':') {
		return fmt.Errorf("transfer: file name %q contains ':' (NTFS alternate data streams are not allowed)", name)
	}
	if strings.ContainsAny(name, `<>"|?*`) {
		return fmt.Errorf("transfer: file name %q contains characters reserved on Windows", name)
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return fmt.Errorf("transfer: file name %q must not end with a dot or space", name)
	}
	return nil
}

// pathWithin reports whether path is root or lies inside root.
func pathWithin(path, root string) bool {
	cleanPath := normalisePath(path)
	cleanRoot := normalisePath(root)
	if cleanPath == cleanRoot {
		return true
	}
	return strings.HasPrefix(cleanPath, cleanRoot+string(filepath.Separator))
}

// normalisePath canonicalises a path for comparison (case-insensitive on
// Windows).
func normalisePath(path string) string {
	clean := filepath.Clean(path)
	if runtime.GOOS == "windows" {
		clean = strings.ToLower(clean)
	}
	return clean
}
