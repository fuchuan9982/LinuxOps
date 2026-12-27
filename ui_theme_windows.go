//go:build windows

package main

import (
	"syscall"
	"unsafe"

	"github.com/lxn/walk"
	"github.com/lxn/win"
)

// applyDarkTheme enables the Windows dark title bar and requests dark common-control
// rendering on supported Windows 10/11 builds. Unsupported controls retain their
// system rendering rather than being forced into unreadable custom colors.
func applyDarkTheme(mw *walk.MainWindow, lineEdits []*walk.LineEdit, textEdits []*walk.TextEdit, tables []*walk.TableView, checks []*walk.CheckBox) {
	if mw == nil {
		return
	}
	// Request immersive dark mode before applying control themes so native
	// scrollbars/menus pick it up where the OS supports it.
	dwm := syscall.NewLazyDLL("dwmapi.dll")
	proc := dwm.NewProc("DwmSetWindowAttribute")
	if proc.Find() == nil {
		dark := int32(1)
		_, _, _ = proc.Call(uintptr(mw.Handle()), 20, uintptr(unsafe.Pointer(&dark)), uintptr(unsafe.Sizeof(dark)))
		_, _, _ = proc.Call(uintptr(mw.Handle()), 19, uintptr(unsafe.Pointer(&dark)), uintptr(unsafe.Sizeof(dark)))
	}
	background, err := walk.NewSolidColorBrush(walk.RGB(25, 28, 34))
	if err == nil {
		mw.SetBackground(background)
	}
	theme, _ := syscall.UTF16PtrFromString("DarkMode_Explorer")
	if theme != nil {
		_ = win.SetWindowTheme(mw.Handle(), theme, nil)
		callback := syscall.NewCallback(func(hwnd win.HWND, _ uintptr) uintptr {
			_ = win.SetWindowTheme(hwnd, theme, nil)
			return 1
		})
		win.EnumChildWindows(mw.Handle(), callback, 0)
	}
	controlBackground, controlErr := walk.NewSolidColorBrush(walk.RGB(34, 39, 48))
	if controlErr == nil {
		for _, edit := range lineEdits {
			if edit != nil {
				edit.SetBackground(controlBackground)
				edit.SetTextColor(walk.RGB(235, 238, 242))
			}
		}
		for _, edit := range textEdits {
			if edit != nil {
				edit.SetBackground(controlBackground)
				edit.SetTextColor(walk.RGB(235, 238, 242))
			}
		}
		for _, table := range tables {
			if table != nil {
				table.SetBackground(controlBackground)
				// Native ListView honors the dark theme, but its client background
				// can still paint white on older builds; StyleCell covers cells.
				_ = win.SetWindowTheme(table.Handle(), theme, nil)
			}
		}
		for _, cb := range checks {
			if cb != nil {
				_ = win.SetWindowTheme(cb.Handle(), theme, nil)
			}
		}
	}
}

// setResizableWindow enables standard Windows sizing behavior on the main window.
func setResizableWindow(hwnd win.HWND) {
	user32 := syscall.NewLazyDLL("user32.dll")
	getStyle := user32.NewProc("GetWindowLongPtrW")
	setStyle := user32.NewProc("SetWindowLongPtrW")
	setPos := user32.NewProc("SetWindowPos")

	const (
		gwlStyle        = ^uintptr(15) // -16 (GWL_STYLE)
		wsThickFrame    = uintptr(0x00040000)
		wsMaximizeBox   = uintptr(0x00010000)
		wsMinimizeBox   = uintptr(0x00020000)
		swpNoSize       = uintptr(0x0001)
		swpNoMove       = uintptr(0x0002)
		swpNoZOrder     = uintptr(0x0004)
		swpFrameChanged = uintptr(0x0020)
	)
	style, _, _ := getStyle.Call(uintptr(hwnd), gwlStyle)
	style |= wsThickFrame | wsMaximizeBox | wsMinimizeBox
	setStyle.Call(uintptr(hwnd), gwlStyle, style)
	setPos.Call(uintptr(hwnd), 0, 0, 0, 0, 0, swpNoSize|swpNoMove|swpNoZOrder|swpFrameChanged)
}
