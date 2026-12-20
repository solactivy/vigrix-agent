//go:build !linux && !darwin

package host

// statfs: on Windows the disk-space check asks PowerShell instead.
func statfs(string) (Space, error) { return Space{}, ErrNoTool }
