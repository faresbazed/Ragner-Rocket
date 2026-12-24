package winvpn

import (
	"errors"
	"os/exec"
	"sync"
	"syscall"
)

var kernel = syscall.NewLazyDLL("kernel32.dll")
var consoleLock sync.Mutex

func available() error {
	admin, _, _ := syscall.NewLazyDLL("shell32.dll").NewProc("IsUserAnAdmin").Call()
	if admin == 0 {
		return errors.New("Windows VPN needs administrator access. Right-click Ragnar-Rocket and choose Run as administrator, or use Local proxy")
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
	sent, _, _ := kernel.NewProc("GenerateConsoleCtrlEvent").Call(0, 0)
	return sent != 0
}
