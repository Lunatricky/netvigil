//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd

package oscontrols

import "errors"

func SuspendProcess(pid int) error {
	return errors.New("process suspend is not supported on this platform")
}
func ResumeProcess(pid int) error {
	return errors.New("process resume is not supported on this platform")
}
