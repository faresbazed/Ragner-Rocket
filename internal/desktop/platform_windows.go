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
)

var kernel = syscall.NewLazyDLL("kernel32.dll")
var shell = syscall.NewLazyDLL("shell32.dll")

func wstr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	return p
}
func ShowError(s string) {
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(wstr(s))), uintptr(unsafe.Pointer(wstr("Ragnar-Rocket"))), 16)
}
func admin() bool { v, _, _ := shell.NewProc("IsUserAnAdmin").Call(); return v != 0 }
func launch(url string) error {
	for _, root := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles")} {
		if !filepath.IsAbs(root) {
			continue
		}
		browser := filepath.Join(root, "Microsoft", "Edge", "Application", "msedge.exe")
		if _, err := os.Stat(browser); err != nil {
			continue
		}
		c := exec.Command(browser, "--app="+url, "--window-size=1150,835", "--no-first-run")
		if err := c.Start(); err == nil {
			c.Process.Release()
			return nil
		}
	}
	v, _, _ := shell.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(wstr("open"))), uintptr(unsafe.Pointer(wstr(url))), 0, 0, 1)
	if v <= 32 {
		return errors.New("Could not open the dashboard. Check your default browser.")
	}
	return nil
}

// Assign the process after opening the UI. New engine children inherit the job.
func lockChildren() error {
	job, _, e := kernel.NewProc("CreateJobObjectW").Call(0, 0)
	if job == 0 {
		return e
	}
	// JOBOBJECT_EXTENDED_LIMIT_INFORMATION with native x64 alignment.
	var info struct {
		processTime, jobTime int64
		flags                uint32
		min, max             uintptr
		active               uint32
		affinity             uintptr
		priority, scheduling uint32
		ioCounters           [6]uint64
		memory               [4]uintptr
	}
	info.flags = 0x2000 // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	ok, _, e := kernel.NewProc("SetInformationJobObject").Call(job, 9, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if ok == 0 {
		syscall.CloseHandle(syscall.Handle(job))
		return e
	}
	self, _, _ := kernel.NewProc("GetCurrentProcess").Call()
	ok, _, e = kernel.NewProc("AssignProcessToJobObject").Call(job, self)
	if ok == 0 {
		syscall.CloseHandle(syscall.Handle(job))
		return e
	}
	return nil // The OS closes the non-inheritable handle on exit.
}

// Protect all profile fields with user-scoped Windows DPAPI.
func seal(data []byte, protect bool) ([]byte, error) {
	type blob struct {
		size uint32
		data *byte
	}
	if len(data) == 0 {
		return nil, errors.New("Empty profile file")
	}
	name := "CryptUnprotectData"
	if protect {
		name = "CryptProtectData"
	}
	in := blob{uint32(len(data)), &data[0]}
	var out blob
	ok, _, e := syscall.NewLazyDLL("crypt32.dll").NewProc(name).Call(uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(data)
	if ok == 0 {
		return nil, e
	}
	defer kernel.NewProc("LocalFree").Call(uintptr(unsafe.Pointer(out.data)))
	return append([]byte(nil), unsafe.Slice(out.data, out.size)...), nil
}
