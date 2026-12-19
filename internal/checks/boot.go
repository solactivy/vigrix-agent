package checks

import (
	"context"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// SecureBoot: read from the UEFI variable SecureBoot (4 bytes of attributes,
// then 1 = on). Without UEFI — usual for virtual servers — it doesn't apply.
func SecureBoot(_ context.Context, e *Env) protocol.CheckResult {
	if _, err := e.Host.Stat("/sys/firmware/efi"); err != nil {
		if e.Kind == "workstation" {
			return result(protocol.Warn, "The device boots in legacy BIOS mode, so Secure Boot is not possible.")
		}
		return result(protocol.Skipped, "The machine boots without UEFI (usual for virtual servers), so Secure Boot doesn't apply.")
	}
	vars, _ := e.Host.Glob("/sys/firmware/efi/efivars/SecureBoot-*")
	if len(vars) == 0 {
		return result(protocol.Skipped, "The UEFI firmware does not report Secure Boot.")
	}
	b, err := e.Host.ReadFile(vars[0])
	if err != nil || len(b) < 5 {
		return result(protocol.Skipped, "The Secure Boot setting could not be read.")
	}
	if b[4] == 1 {
		return result(protocol.Pass, "Secure Boot is on.")
	}
	if e.Kind == "workstation" {
		return result(protocol.Fail, "Secure Boot is off.")
	}
	return result(protocol.Warn, "Secure Boot is off.")
}
