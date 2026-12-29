package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")
	msgBox   = user32.NewProc("MessageBoxW")
	fgWindow = user32.NewProc("GetForegroundWindow")
	coInit   = ole32.NewProc("CoInitializeEx")
	coUninit = ole32.NewProc("CoUninitialize")
	coCreate = ole32.NewProc("CoCreateInstance")
	coFree   = ole32.NewProc("CoTaskMemFree")
)

func w(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func alert(s string) {
	msgBox.Call(0, uintptr(unsafe.Pointer(w(s))), uintptr(unsafe.Pointer(w("SiteDrop"))), 0x10)
}

func openBrowser(u string) {
	exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "rundll32.exe"), "url.dll,FileProtocolHandler", u).Start()
}

// openWindow shows the interface in an app window of Edge, which is part of
// Windows 10 and 11, or Chrome. Otherwise it uses the default browser.
func openWindow(u string) error {
	for _, rel := range []string{`Microsoft\Edge\Application\msedge.exe`, `Google\Chrome\Application\chrome.exe`} {
		for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LocalAppData"} {
			root := os.Getenv(env)
			if root == "" {
				continue
			}
			exe := filepath.Join(root, rel)
			if _, err := os.Stat(exe); err != nil {
				continue
			}
			err := exec.Command(exe, "--app="+u, "--user-data-dir="+filepath.Join(dataDir(), "window"),
				"--window-size=580,800", "--no-first-run", "--no-default-browser-check", "--disable-sync",
				"--disable-extensions", "--disable-background-mode").Start()
			if err == nil {
				return nil
			}
		}
	}
	openBrowser(u)
	return nil
}

type guid struct {
	a    uint32
	b, c uint16
	d    [8]byte
}

var clsidOpen = guid{0xDC1C5A9C, 0xE88A, 0x4dde, [8]byte{0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7}}
var iidOpen = guid{0xd57c7288, 0xd4ad, 0x4768, [8]byte{0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60}}

type comObj struct{ vt *[32]uintptr }

func (o *comObj) call(i int, args ...uintptr) uint32 {
	r, _, _ := syscall.SyscallN(o.vt[i], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	return uint32(r)
}

// pickFolder shows the standard Windows folder dialog. It returns "" on cancel.
func pickFolder() (string, error) {
	owner, _, _ := fgWindow.Call()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if hr, _, _ := coInit.Call(0, 2|4); int32(hr) >= 0 {
		defer coUninit.Call()
	}
	failed := errors.New("The folder window couldn't open. Paste the folder's path instead.")
	var dlg *comObj
	if hr, _, _ := coCreate.Call(uintptr(unsafe.Pointer(&clsidOpen)), 0, 1, uintptr(unsafe.Pointer(&iidOpen)), uintptr(unsafe.Pointer(&dlg))); int32(hr) < 0 || dlg == nil {
		return "", failed
	}
	defer dlg.call(2)
	var opts uint32
	dlg.call(10, uintptr(unsafe.Pointer(&opts)))
	dlg.call(9, uintptr(opts|0x20|0x40)) // folders only, real paths only
	dlg.call(17, uintptr(unsafe.Pointer(w("Choose your website folder"))))
	if hr := dlg.call(3, owner); hr == 0x800704C7 { // cancelled
		return "", nil
	} else if int32(hr) < 0 {
		return "", failed
	}
	var item *comObj
	if hr := dlg.call(20, uintptr(unsafe.Pointer(&item))); int32(hr) < 0 || item == nil {
		return "", failed
	}
	defer item.call(2)
	var p *uint16
	if hr := item.call(5, 0x80058000, uintptr(unsafe.Pointer(&p))); int32(hr) < 0 || p == nil {
		return "", failed
	}
	defer coFree.Call(uintptr(unsafe.Pointer(p)))
	return syscall.UTF16ToString(unsafe.Slice(p, 32768)[:wlen(p)]), nil
}

func wlen(p *uint16) int {
	n := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(p), n*2)) != 0 {
		n++
	}
	return n
}
