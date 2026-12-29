package desktop

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Use the native picker: the web dashboard cannot submit a filesystem path
// or CLI options to the elevated Windows process.
func pickOpenVPN() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	buf := make([]uint16, 32768)
	filter := append(syscall.StringToUTF16("OpenVPN profiles (*.ovpn)"), syscall.StringToUTF16("*.ovpn")...)
	filter = append(filter, 0)
	// OPENFILENAMEW, including the post-Windows 2000 reserved fields.
	var ofn struct {
		size                               uint32
		owner, instance                    uintptr
		filter, customFilter               *uint16
		maxCustomFilter, filterIndex       uint32
		file                               *uint16
		maxFile                            uint32
		fileTitle                          *uint16
		maxFileTitle                       uint32
		initialDir, title                  *uint16
		flags                              uint32
		offset, extension                  uint16
		defaultExtension                   *uint16
		userData, hook, template, reserved uintptr
		reserved32, flagsEx                uint32
	}
	ofn.size = uint32(unsafe.Sizeof(ofn))
	ofn.filter, ofn.filterIndex = &filter[0], 1
	ofn.file, ofn.maxFile = &buf[0], uint32(len(buf))
	ofn.title = wstr("Import into OpenVPN Connect")
	ofn.flags = 0x80000 | 0x1000 | 0x800 | 8 | 4 // Explorer, existing file/path, keep cwd, hide read-only
	dialog := windows.NewLazySystemDLL("comdlg32.dll")
	ok, _, _ := dialog.NewProc("GetOpenFileNameW").Call(uintptr(unsafe.Pointer(&ofn)))
	if ok == 0 {
		code, _, _ := dialog.NewProc("CommDlgExtendedError").Call()
		if code != 0 {
			return "", errors.New("Could not open the OpenVPN file picker.")
		}
		return "", nil
	}
	path := syscall.UTF16ToString(buf)
	if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Ext(path), ".ovpn") {
		return "", errors.New("Choose an .ovpn file.")
	}
	return path, nil
}

func openVPN(importFile bool) error {
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return errors.New("Cannot find Program Files.")
	}
	exe := filepath.Join(root, "OpenVPN Connect", "OpenVPNConnect.exe")
	if _, err := os.Stat(exe); err != nil {
		return errors.New("Install OpenVPN Connect in Program Files first.")
	}
	var args []string
	if importFile {
		path, err := pickOpenVPN()
		if err != nil || path == "" {
			return err
		}
		args = []string{"--import-profile=" + path}
	}
	cmd := exec.Command(exe, args...)
	if err := cmd.Start(); err != nil {
		return errors.New("Could not open OpenVPN Connect.")
	}
	return cmd.Process.Release()
}
