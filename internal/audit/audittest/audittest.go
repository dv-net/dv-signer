// Package audittest captures log output in tests.
package audittest

import (
	"bytes"
	"sync"

	"github.com/dv-net/mx/logger"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// CaptureBuffer collects JSON log lines; for tests that inspect what the
// signer writes to its log.
type CaptureBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *CaptureBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *CaptureBuffer) Sync() error { return nil }

// Bytes returns a copy of everything written so far.
func (b *CaptureBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

// CaptureLogger returns a logger that also writes every line as JSON to the buffer.
func CaptureLogger(opts ...logger.Option) (logger.Logger, *CaptureBuffer) { //nolint:ireturn
	b := &CaptureBuffer{}
	enc := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	tee := func(c zapcore.Core) zapcore.Core {
		return zapcore.NewTee(c, zapcore.NewCore(enc, b, zapcore.DebugLevel))
	}
	opts = append(opts, logger.WithLogLevel(logger.LogLevelDebug), logger.WithCoreWrapper(tee))
	return logger.New(opts...), b
}
