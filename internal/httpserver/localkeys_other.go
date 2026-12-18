//go:build !unix

package httpserver

import "os"

func statSig(path string) fileSig {
	fi, err := os.Stat(path)
	if err != nil {
		return fileSig{}
	}
	return fileSig{exists: true, size: fi.Size(), mtime: fi.ModTime().UnixNano()}
}

// lockFile is a no-op where flock is unavailable; the key store is then
// single-writer by convention.
func lockFile(string) (func(), error) { return func() {}, nil }
