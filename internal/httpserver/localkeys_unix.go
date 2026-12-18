//go:build unix

package httpserver

import (
	"os"
	"syscall"
)

// statSig is the identity of the key store file: it changes on every atomic
// replace (new inode) and on any in-place write (size, mtime).
func statSig(path string) fileSig {
	fi, err := os.Stat(path)
	if err != nil {
		return fileSig{}
	}
	sig := fileSig{exists: true, size: fi.Size(), mtime: fi.ModTime().UnixNano()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		sig.ino = uint64(st.Ino) // #nosec G115 -- identity only
	}
	return sig
}

// lockFile takes an exclusive advisory lock so two `torque auth-key` commands
// (or a command and the admin API) cannot lose each other's write.
func lockFile(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { // #nosec G115
		_ = f.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil // #nosec G115
}
