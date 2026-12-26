package cli

import (
	"errors"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/scan"
	"github.com/kashif821/phantm/internal/storage"
)

type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func classifyError(err error) int {
	switch {
	case err == nil:
		return scan.ExitClean
	case errors.Is(err, config.ErrSymlink),
		errors.Is(err, storage.ErrInsecurePermissions),
		errors.Is(err, storage.ErrUnauthorizedOwner):
		return scan.ExitSecurity
	case errors.Is(err, config.ErrDisallowedKey),
		errors.Is(err, storage.ErrScanNotFound):
		return scan.ExitInvalid
	default:
		return scan.ExitInvalid
	}
}

func configError(err error) error {
	return &ExitError{Code: classifyError(err), Err: err}
}
