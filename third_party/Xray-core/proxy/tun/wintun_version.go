package tun

import (
	"strconv"
	"strings"
)

// isCompatibleWintunVersion reports whether a Wintun DLL version string (e.g. "0.14", "0.14.1")
// uses the 3-argument Wintun >= 0.14 logger callback ABI (Level, Timestamp, Message).
// Legacy Wintun <= 0.13 used a 2-argument callback (Level, Message), causing a nil/0x20 pointer
// dereference in UTF16PtrToString when loaded from System32 by golang.zx2c4.com/wintun.
// An empty or "unknown" version string returns true so missing-DLL errors surface from OpenAdapter/CreateAdapter.
func isCompatibleWintunVersion(ver string) bool {
	if ver == "" || ver == "unknown" {
		return true
	}
	parts := strings.Split(ver, ".")
	if len(parts) < 2 {
		return true
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return true
	}
	return major > 0 || minor >= 14
}
