//go:build unix

package storage

import (
	"fmt"
	"os"
	"syscall"
)

func checkOwner(info os.FileInfo, path string) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(stat.Uid) != os.Getuid() {
		return fmt.Errorf("%w: you do not own %s", ErrUnauthorizedOwner, path)
	}
	return nil
}
