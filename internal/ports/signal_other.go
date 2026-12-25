//go:build !unix

package ports

import "fmt"

// NewProcessSignalFromNumber builds a validated ProcessSignal from a positive
// signal number.
func NewProcessSignalFromNumber(number int) (ProcessSignal, error) {
	name := ""
	if number > 0 {
		name = fmt.Sprintf("SIG%d", number)
	}
	return NewProcessSignal(number, name)
}
