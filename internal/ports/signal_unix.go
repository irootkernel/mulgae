//go:build unix

package ports

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// NewProcessSignalFromNumber builds a validated ProcessSignal from a positive
// operating-system signal number using the platform's canonical signal name.
func NewProcessSignalFromNumber(number int) (ProcessSignal, error) {
	name := ""
	if number > 0 {
		if sym := unix.SignalName(unix.Signal(number)); sym != "" {
			name = sym
		} else {
			name = fmt.Sprintf("SIG%d", number)
		}
	}
	return NewProcessSignal(number, name)
}
