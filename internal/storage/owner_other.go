//go:build !unix

package storage

import "os"

func checkOwner(info os.FileInfo, path string) error {
	return nil
}
