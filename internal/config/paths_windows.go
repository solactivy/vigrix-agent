//go:build windows

package config

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" && filepath.IsAbs(p) {
		return p
	}
	return `C:\ProgramData`
}

var (
	DefaultPath     = filepath.Join(programData(), "Vigrix", "agent.json")
	DefaultStateDir = filepath.Join(programData(), "Vigrix")
)

// Owner Administrators; full control for SYSTEM and Administrators, inherited
// by everything inside; nothing inherited from ProgramData (where every user
// may read, and may create folders). Setting the owner too matters: a user who
// created the folder first would otherwise still own it and could change the
// ACL back.
const agentDirSDDL = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// protectDir locks the agent's own directory (where the device secret lives).
// Other directories (--config elsewhere, tests) are left as they are.
func protectDir(dir string) error {
	if !strings.EqualFold(filepath.Clean(dir), filepath.Clean(DefaultStateDir)) {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString(agentDirSDDL)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
}
