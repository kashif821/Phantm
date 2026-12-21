package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	// DefaultModel is the NVIDIA NIM model used when config.toml has no override.
	DefaultModel = "nvidia_nim/meta/llama-3.1-8b-instruct"

	dirName    = ".phantm"
	envName    = ".env"
	configName = "config.toml"
	dbName     = "phantm.db"
)

var ErrSymlink = errors.New("security violation: symlink detected")

func Dir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, dirName), nil
}

func EnvFile() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, envName), nil
}

func ConfigFile() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, configName), nil
}

func DBFile() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, dbName), nil
}

// EnsureHome creates ~/.phantm and its private configuration files.
func EnsureHome() error {
	dir, err := Dir()
	if err != nil {
		return err
	}
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}

	envPath := filepath.Join(dir, envName)
	if err := ensurePrivateFile(envPath, nil); err != nil {
		return err
	}

	configPath := filepath.Join(dir, configName)
	initial := []byte(fmt.Sprintf("default_model = %q\n", DefaultModel))
	return ensurePrivateFile(configPath, initial)
}

func ensurePrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("config path is not a directory: %s", dir)
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	} else {
		return err
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	return nil
}

func ensurePrivateFile(path string, initial []byte) error {
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		if info.IsDir() {
			return fmt.Errorf("config file path is a directory: %s", path)
		}
		return os.Chmod(path, 0o600)
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ensurePrivateFile(path, initial)
		}
		return err
	}
	defer f.Close()

	if len(initial) > 0 {
		if _, err := f.Write(initial); err != nil {
			return err
		}
	}
	return f.Close()
}
