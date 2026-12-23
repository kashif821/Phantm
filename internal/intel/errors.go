package intel

import (
	"errors"
	"fmt"
)

var (
	ErrRateLimit = errors.New("rate limited")
	ErrAuth      = errors.New("authentication failed")
	ErrNetwork   = errors.New("network error")
)

type classifiedError struct {
	kind error
	msg  string
}

func (e *classifiedError) Error() string {
	return e.msg
}

func (e *classifiedError) Unwrap() error {
	return e.kind
}

func rateLimited(msg string) error {
	return &classifiedError{kind: ErrRateLimit, msg: msg}
}

func authFailed(msg string) error {
	return &classifiedError{kind: ErrAuth, msg: msg}
}

func networkError(msg string) error {
	return &classifiedError{kind: ErrNetwork, msg: msg}
}

func networkErrorf(format string, args ...any) error {
	return &classifiedError{kind: ErrNetwork, msg: fmt.Sprintf(format, args...)}
}
