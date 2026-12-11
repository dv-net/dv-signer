package storage

import (
	"fmt"

	"github.com/cockroachdb/pebble/v2"
	"github.com/dv-net/mx/logger"
)

// pebbleLogger routes Pebble's own messages to the signer's logger instead of
// the standard library one. Info messages are internals (WAL replay etc.),
// hence debug.
type pebbleLogger struct{ log logger.Logger }

var _ pebble.Logger = pebbleLogger{}

func (l pebbleLogger) Infof(format string, args ...any) {
	l.log.Debugw(fmt.Sprintf(format, args...), "component", "pebble")
}

func (l pebbleLogger) Errorf(format string, args ...any) {
	l.log.Errorw(fmt.Sprintf(format, args...), "component", "pebble")
}

// Fatalf must not return: Pebble calls it when it can not continue safely
// (failed commit, corrupted data). The logger exits the process.
func (l pebbleLogger) Fatalf(format string, args ...any) {
	l.log.Fatalw(fmt.Sprintf(format, args...), "component", "pebble")
}
