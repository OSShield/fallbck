//go:build windows

package backup

import (
	"log/slog"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procAdjustTokenPrivileges = windows.NewLazySystemDLL("advapi32.dll").NewProc("AdjustTokenPrivileges")

// enableBackupPrivilege switches on SeBackupPrivilege, which SYSTEM and
// administrators hold but Windows keeps disabled. With it on, opens with
// FILE_FLAG_BACKUP_SEMANTICS (gopbs's lstat, and every os.Open in Go) skip the
// ACL check, so folders locked to one user (PyInstaller's _MEI* temp dirs,
// for example) can still be scanned and read.
var enableBackupPrivilege = sync.OnceFunc(func() {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		slog.Warn("Cannot open the process token to enable SeBackupPrivilege", "error", err)
		return
	}
	defer token.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeBackupPrivilege"), &luid); err != nil {
		slog.Warn("Cannot look up SeBackupPrivilege", "error", err)
		return
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	// Called directly: the x/sys wrapper drops ERROR_NOT_ALL_ASSIGNED, the only
	// sign that the token does not hold the privilege
	r, _, errno := procAdjustTokenPrivileges.Call(uintptr(token), 0, uintptr(unsafe.Pointer(&tp)), uintptr(unsafe.Sizeof(tp)), 0, 0)
	if r == 0 || errno != windows.Errno(0) {
		slog.Warn("SeBackupPrivilege is not available; files this account cannot read will fail the backup", "error", errno)
	}
})
