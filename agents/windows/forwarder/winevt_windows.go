//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1
	errInsufficientBuffer    = 122
	errNoMoreItems           = 259
)

var (
	wevtapi       = syscall.NewLazyDLL("wevtapi.dll")
	procEvtQuery  = wevtapi.NewProc("EvtQuery")
	procEvtNext   = wevtapi.NewProc("EvtNext")
	procEvtRender = wevtapi.NewProc("EvtRender")
	procEvtClose  = wevtapi.NewProc("EvtClose")
)

func evtClose(handle uintptr) {
	if handle != 0 {
		_, _, _ = procEvtClose.Call(handle)
	}
}

func evtRenderXML(eventHandle uintptr) (string, error) {
	var used uint32
	var propCount uint32
	r1, _, err := procEvtRender.Call(
		0,
		eventHandle,
		evtRenderEventXML,
		0,
		0,
		uintptr(unsafe.Pointer(&used)),
		uintptr(unsafe.Pointer(&propCount)),
	)
	if r1 != 0 {
		return "", nil
	}
	if errno, ok := err.(syscall.Errno); !ok || errno != errInsufficientBuffer || used == 0 {
		return "", fmt.Errorf("EvtRender probe failed: %w", err)
	}

	buf := make([]uint16, (used/2)+2)
	r1, _, err = procEvtRender.Call(
		0,
		eventHandle,
		evtRenderEventXML,
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&used)),
		uintptr(unsafe.Pointer(&propCount)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("EvtRender failed: %w", err)
	}
	return syscall.UTF16ToString(buf), nil
}

// latestChannelRecordID returns the current newest EventRecordID for start_at_end initialization.
func latestChannelRecordID(channel string) (uint64, error) {
	chPtr, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	qPtr, err := syscall.UTF16PtrFromString("*")
	if err != nil {
		return 0, err
	}
	hQuery, _, callErr := procEvtQuery.Call(
		0,
		uintptr(unsafe.Pointer(chPtr)),
		uintptr(unsafe.Pointer(qPtr)),
		evtQueryChannelPath|evtQueryReverseDirection,
	)
	if hQuery == 0 {
		return 0, fmt.Errorf("EvtQuery(%s): %w", channel, callErr)
	}
	defer evtClose(hQuery)

	var evHandle uintptr
	var returned uint32
	r1, _, nextErr := procEvtNext.Call(
		hQuery,
		1,
		uintptr(unsafe.Pointer(&evHandle)),
		1000,
		0,
		uintptr(unsafe.Pointer(&returned)),
	)
	if r1 == 0 {
		if errno, ok := nextErr.(syscall.Errno); ok && errno == errNoMoreItems {
			return 0, nil
		}
		return 0, fmt.Errorf("EvtNext(%s): %w", channel, nextErr)
	}
	defer evtClose(evHandle)
	xmlStr, err := evtRenderXML(evHandle)
	if err != nil {
		return 0, err
	}
	rec, err := parseWindowsEventXML(xmlStr, channel)
	if err != nil {
		return 0, err
	}
	return rec.System.EventRecordID, nil
}

// pollWindowsChannel reads up to maxEvents new records strictly after afterRecordID.
func pollWindowsChannel(channel string, afterRecordID uint64, maxEvents int) ([]WindowsEventRecord, error) {
	chPtr, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		return nil, err
	}
	xpath := "*"
	if afterRecordID > 0 {
		xpath = fmt.Sprintf("*[System[(EventRecordID > %d)]]", afterRecordID)
	}
	qPtr, err := syscall.UTF16PtrFromString(xpath)
	if err != nil {
		return nil, err
	}

	hQuery, _, callErr := procEvtQuery.Call(
		0,
		uintptr(unsafe.Pointer(chPtr)),
		uintptr(unsafe.Pointer(qPtr)),
		evtQueryChannelPath,
	)
	if hQuery == 0 {
		return nil, fmt.Errorf("EvtQuery(%s): %w", channel, callErr)
	}
	defer evtClose(hQuery)

	var out []WindowsEventRecord
	batch := make([]uintptr, 32)
	for len(out) < maxEvents {
		want := len(batch)
		if rem := maxEvents - len(out); rem < want {
			want = rem
		}
		var returned uint32
		r1, _, nextErr := procEvtNext.Call(
			hQuery,
			uintptr(want),
			uintptr(unsafe.Pointer(&batch[0])),
			1000,
			0,
			uintptr(unsafe.Pointer(&returned)),
		)
		if returned == 0 {
			if r1 == 0 {
				if errno, ok := nextErr.(syscall.Errno); ok && errno == errNoMoreItems {
					break
				}
				return out, fmt.Errorf("EvtNext(%s): %w", channel, nextErr)
			}
			break
		}
		for i := uint32(0); i < returned; i++ {
			hEv := batch[i]
			xmlStr, renderErr := evtRenderXML(hEv)
			evtClose(hEv)
			if renderErr != nil {
				continue
			}
			rec, parseErr := parseWindowsEventXML(xmlStr, channel)
			if parseErr != nil {
				continue
			}
			out = append(out, rec)
		}
	}
	return out, nil
}
