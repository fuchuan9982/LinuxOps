//go:build !windows

package secure

import "errors"

func Protect([]byte) ([]byte, error)   { return nil, errors.New("凭据保护仅支持 Windows DPAPI") }
func Unprotect([]byte) ([]byte, error) { return nil, errors.New("凭据保护仅支持 Windows DPAPI") }
