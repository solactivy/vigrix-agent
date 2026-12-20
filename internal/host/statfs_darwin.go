package host

import "syscall"

func statfs(p string) (Space, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(p, &s); err != nil {
		return Space{}, err
	}
	bs := uint64(s.Bsize)
	// APFS reports a huge, meaningless inode count that shrinks with free space: not a limit.
	return Space{Total: s.Blocks * bs, Free: s.Bfree * bs, Avail: s.Bavail * bs}, nil
}
