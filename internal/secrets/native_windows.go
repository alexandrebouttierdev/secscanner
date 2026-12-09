//go:build windows

package secrets

import (
	"context"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// credStore uses Windows Credential Manager through advapi32.
// golang.org/x/sys v0.28 does not wrap CredRead/CredWrite, so the calls
// are declared here. The secret is a credential blob, never a command argument.
type credStore struct{}

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2
)

var (
	modadvapi32   = windows.NewLazySystemDLL("advapi32.dll")
	procCredRead  = modadvapi32.NewProc("CredReadW")
	procCredWrite = modadvapi32.NewProc("CredWriteW")
	procCredFree  = modadvapi32.NewProc("CredFree")
	procCredDel   = modadvapi32.NewProc("CredDeleteW")
)

type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

func openNative() (Store, error) {
	return credStore{}, nil
}

func target(account string) string {
	return "secscanner:" + account
}

func (credStore) Get(_ context.Context, account string) (string, error) {
	name, err := windows.UTF16PtrFromString(target(account))
	if err != nil {
		return "", err
	}
	var cred *credential
	r, _, callErr := procCredRead.Call(
		uintptr(unsafe.Pointer(name)),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&cred)),
	)
	if r == 0 {
		return "", fmt.Errorf("lecture Credential Manager: %w", callErr)
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))
	if cred == nil || cred.CredentialBlobSize == 0 || cred.CredentialBlob == nil {
		return "", fmt.Errorf("secret vide")
	}
	n := cred.CredentialBlobSize
	buf := unsafe.Slice(cred.CredentialBlob, n)
	out := make([]byte, n)
	copy(out, buf)
	return string(out), nil
}

func (credStore) Put(_ context.Context, account, secret string) error {
	targetName, err := windows.UTF16PtrFromString(target(account))
	if err != nil {
		return err
	}
	user, err := windows.UTF16PtrFromString(account)
	if err != nil {
		return err
	}
	comment, err := windows.UTF16PtrFromString("secscanner")
	if err != nil {
		return err
	}
	blob := []byte(secret)
	cred := &credential{
		Type:               credTypeGeneric,
		TargetName:         targetName,
		Comment:            comment,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     &blob[0],
		Persist:            credPersistLocalMachine,
		UserName:           user,
	}
	r, _, callErr := procCredWrite.Call(uintptr(unsafe.Pointer(cred)), 0)
	if r == 0 {
		return fmt.Errorf("écriture Credential Manager: %w", callErr)
	}
	return nil
}

func (credStore) Delete(_ context.Context, account string) error {
	name, err := windows.UTF16PtrFromString(target(account))
	if err != nil {
		return err
	}
	r, _, callErr := procCredDel.Call(uintptr(unsafe.Pointer(name)), uintptr(credTypeGeneric), 0)
	if r == 0 {
		return fmt.Errorf("suppression Credential Manager: %w", callErr)
	}
	return nil
}
