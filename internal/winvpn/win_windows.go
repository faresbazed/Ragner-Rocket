package winvpn

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var kernel = syscall.NewLazyDLL("kernel32.dll")
var consoleLock sync.Mutex

func available() error {
	admin, _, _ := syscall.NewLazyDLL("shell32.dll").NewProc("IsUserAnAdmin").Call()
	if admin == 0 {
		return errors.New("Ragnar-Rocket needs administrator access for the Windows VPN. Right-click the app and choose Run as administrator.")
	}
	return nil
}

func setupConsole(cmd *exec.Cmd) {
	// A hidden, dedicated console lets a GUI process signal sing-box to
	// release Wintun, DNS and route state before we reap it.
	const createNewConsole = 0x10
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewConsole, HideWindow: true}
}

func interrupt(pid int) bool {
	consoleLock.Lock()
	defer consoleLock.Unlock()
	attached, _, _ := kernel.NewProc("AttachConsole").Call(uintptr(pid))
	if attached == 0 {
		return false
	}
	defer kernel.NewProc("FreeConsole").Call()
	// Ignore Ctrl+C in this GUI process while attached to the child's console.
	ignored, _, _ := kernel.NewProc("SetConsoleCtrlHandler").Call(0, 1)
	if ignored == 0 {
		return false
	}
	// The handler is process-wide: restore Ctrl+C handling before detaching.
	defer kernel.NewProc("SetConsoleCtrlHandler").Call(0, 0)
	sent, _, _ := kernel.NewProc("GenerateConsoleCtrlEvent").Call(0, 0)
	return sent != 0
}

type processEntry struct {
	pid, parent uint32
	name        string
}

func processSnapshot() []processEntry {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snapshot)
	var raw windows.ProcessEntry32
	raw.Size = uint32(unsafe.Sizeof(raw))
	var list []processEntry
	for err = windows.Process32First(snapshot, &raw); err == nil; err = windows.Process32Next(snapshot, &raw) {
		list = append(list, processEntry{
			pid:    raw.ProcessID,
			parent: raw.ParentProcessID,
			name:   windows.UTF16ToString(raw.ExeFile[:]),
		})
	}
	return list
}

func imagePath(pid uint32) string {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)
	buf := make([]uint16, windows.MAX_PATH)
	size := uint32(len(buf))
	if windows.QueryFullProcessImageName(handle, 0, &buf[0], &size) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

// prepare removes leftovers of an interrupted earlier session that would make
// the next sing-box start fail with "Cannot create a file when that file
// already exists": an orphaned sing-box.exe from this app's folders and a
// stale "Ragnar-Rocket" Wintun adapter. Only our own process path and our
// adapter's deterministic device ID are touched; other VPNs are left alone.
func prepare(dir string) {
	cache, err := os.UserCacheDir()
	cachePrefix := ""
	if err == nil && cache != "" {
		cachePrefix = strings.ToLower(filepath.Clean(cache)) + `\ragnar-rocket-`
	}
	self := uint32(os.Getpid())
	processes := processSnapshot()
	names := make(map[uint32]string, len(processes))
	for _, p := range processes {
		names[p.pid] = p.name
	}
	liveSibling := false
	for _, p := range processes {
		if !strings.EqualFold(filepath.Base(p.name), "sing-box.exe") {
			continue
		}
		if !ownEnginePath(imagePath(p.pid), dir, cachePrefix) {
			continue
		}
		// Never stop an engine that belongs to another running Ragnar-Rocket
		// window; only clean up after processes that are already gone.
		if p.parent != 0 && p.parent != self && strings.EqualFold(filepath.Base(names[p.parent]), "Ragnar-Rocket.exe") {
			liveSibling = true
			continue
		}
		terminate(p.pid)
	}
	if liveSibling {
		return
	}
	removeStaleAdapter()
}

func terminate(pid uint32) {
	handle, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(handle)
	_ = windows.TerminateProcess(handle, 1)
	_, _ = windows.WaitForSingleObject(handle, 2000)
}

// removeStaleAdapter asks Windows to remove our Wintun device node if one is
// left behind. pnputil only matches the exact instance ID, and an absent
// device is reported as an error we ignore.
func removeStaleAdapter() {
	pnputil := "pnputil.exe"
	if root := os.Getenv("SystemRoot"); root != "" {
		if path := filepath.Join(root, "System32", "pnputil.exe"); fileExists(path) {
			pnputil = path
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, pnputil, "/remove-device", adapterInstanceID(adapterName))
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000, HideWindow: true} // CREATE_NO_WINDOW
	_ = cmd.Run()
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
