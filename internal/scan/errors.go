package scan

import "errors"

var (
	ErrInvalidTarget = errors.New("invalid target")
	ErrSymlinkTarget = errors.New("security violation: symlink target")
	ErrPathEscape    = errors.New("security violation: target escapes workspace")
	ErrInvalidConfig = errors.New("invalid configuration")
)
