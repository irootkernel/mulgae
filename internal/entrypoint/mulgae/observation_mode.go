package mulgae

import "github.com/irootkernel/mulgae/internal/app"

// observationOutputToken is the --output value that selects observation
// output. Only the seven observation reads accept it; it renders through the
// JSON path, and the request echo keeps "json".
const observationOutputToken = "aquarium-json"

// observationReadNames maps each read's argv[0] to its command. runs stands for
// `runs list`: its own parser decides where list sits among the flags.
var observationReadNames = map[string]app.CommandName{
	"runs":         app.CommandRuns,
	"status":       app.CommandStatus,
	"inspect":      app.CommandInspect,
	"findings":     app.CommandFindings,
	"read-finding": app.CommandReadFinding,
	"read-report":  app.CommandReadReport,
	"context":      app.CommandContext,
}

// ObservationRequest scans argv without parsing it. selected reports that some
// --output token is directly followed by aquarium-json, and read reports that
// argv[0] names one of the seven observation reads. Every parser rejects a
// value that starts with --, so the scan cannot mistake another flag's value
// for the mode.
func ObservationRequest(arguments []string) (selected, read bool) {
	for index := 0; index+1 < len(arguments); index++ {
		if arguments[index] == "--output" && arguments[index+1] == observationOutputToken {
			selected = true
			break
		}
	}
	if len(arguments) != 0 {
		_, read = observationReadNames[arguments[0]]
	}
	return selected, read
}

func observationReadCommand(command app.CommandName) bool {
	for _, read := range observationReadNames {
		if read == command {
			return true
		}
	}
	return false
}

// readOutputFormat is optionOutputFormat for a command that may be an
// observation read. aquarium-json selects the JSON path plus observation
// conversion; every other value keeps its native meaning.
func readOutputFormat(command app.CommandName, options map[string]string) (OutputFormat, bool, error) {
	if value, present := options["--output"]; present && value == observationOutputToken && observationReadCommand(command) {
		return OutputFormatJSON, true, nil
	}
	format, err := optionOutputFormat(options)
	return format, false, err
}

// Observation reports whether the read renders an observation document.
func (invocation Invocation) Observation() bool { return invocation.observation }
