// Package audit is the signer's audit trail, written to the regular log.
//
// Every RPC except Status produces one Entry (written by the server
// interceptor); services add details for the request through the context
// (Set). An entry is one structured log line with "audit": true and a
// sequence number. Storage, rotation, retention, tamper evidence (journald
// Forward Secure Sealing) and the off-host copy are journald's job; see
// artifacts/journald-dv-signer.conf.
//
// The sequence number is persisted in Pebble and never reused, so a missing
// line is visible as a gap (dv-signer audit-check), also after a restart.
//
// Secrets never go into an entry: request fields are taken by a fixed list
// of names, details only through Set, which drops keys that look secret.
package audit

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dv-net/mx/logger"

	"github.com/dv-net/dv-signer/internal/storage"
)

// Entry is one audit record.
type Entry struct {
	Seq        uint64            `json:"audit_seq"`
	Time       time.Time         `json:"time"`
	Method     string            `json:"method"`
	Client     string            `json:"client"`
	Transport  string            `json:"transport"`
	Role       string            `json:"role"`
	Code       string            `json:"code"`
	DurationMS int64             `json:"duration_ms"`
	KeyID      string            `json:"key_id,omitempty"`
	RequestID  string            `json:"request_id,omitempty"`
	Fields     map[string]string `json:"fields,omitempty"`
}

// maxValue limits a single detail value; longer values are cut.
const maxValue = 16 << 10

// Log assigns sequence numbers and writes entries to the logger.
type Log struct {
	db  *storage.DB
	log logger.Logger
	now func() time.Time
}

func New(db *storage.DB, log logger.Logger, now func() time.Time) *Log {
	if now == nil {
		now = time.Now
	}
	return &Log{db: db, log: log, now: now}
}

// Append assigns the next sequence number (persisted with fsync before the
// line is written) and writes the entry. An error means the entry was not
// written; the interceptor then refuses calls with side effects.
func (l *Log) Append(e Entry) (Entry, error) {
	err := l.db.Update(func(tx *storage.Txn) error {
		var seq uint64
		if raw, err := tx.Get(storage.KeyAuditSeq); err == nil {
			if seq, err = strconv.ParseUint(string(raw), 10, 64); err != nil {
				return err
			}
		} else if !errors.Is(err, storage.ErrNotFound) {
			return err
		}
		e.Seq = seq + 1
		return tx.Set(storage.KeyAuditSeq, []byte(strconv.FormatUint(e.Seq, 10)))
	})
	if err != nil {
		return Entry{}, fmt.Errorf("audit sequence: %w", err)
	}
	if e.Time.IsZero() {
		e.Time = l.now().UTC()
	}

	kv := []any{
		"audit", true, "audit_seq", e.Seq, "method", e.Method, "client", e.Client, "transport", e.Transport,
		"role", e.Role, "code", e.Code, "duration_ms", e.DurationMS,
	}
	if e.KeyID != "" {
		kv = append(kv, "key_id", e.KeyID)
	}
	if e.RequestID != "" {
		kv = append(kv, "request_id", e.RequestID)
	}
	for _, k := range sortedKeys(e.Fields) {
		kv = append(kv, k, e.Fields[k])
	}
	if e.Code == "ok" {
		l.log.Infow("audit", kv...)
	} else {
		l.log.Warnw("audit", kv...)
	}
	return e, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// ----- request details -----

type ctxKey struct{}

// Collector gathers details of one request.
type Collector struct {
	mu     sync.Mutex
	fields map[string]string
}

// WithCollector attaches a new collector to ctx.
func WithCollector(ctx context.Context) (context.Context, *Collector) {
	c := &Collector{fields: map[string]string{}}
	return context.WithValue(ctx, ctxKey{}, c), c
}

// Fields returns a copy of the collected details.
func (c *Collector) Fields() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.fields) == 0 {
		return nil
	}
	out := make(map[string]string, len(c.fields))
	for k, v := range c.fields {
		out[k] = v
	}
	return out
}

// forbidden key parts: never record anything named like a secret.
var forbidden = []string{"password", "mnemonic", "seed", "secret", "private", "totp_code", "otpauth", "blob", "sealed", "passphrase"}

// Set records details of the current request as key/value pairs. A no-op
// without a collector. Keys that look like secrets are dropped (and the
// drop itself is recorded), values are cut at 16 KiB.
func Set(ctx context.Context, kv ...string) {
	c, ok := ctx.Value(ctxKey{}).(*Collector)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := 0; i+1 < len(kv); i += 2 {
		k, v := kv[i], kv[i+1]
		if looksSecret(k) {
			c.fields["audit_dropped_field"] = k
			continue
		}
		if len(v) > maxValue {
			v = v[:maxValue] + "...(cut)"
		}
		c.fields[k] = v
	}
}

func looksSecret(k string) bool {
	k = strings.ToLower(k)
	for _, f := range forbidden {
		if strings.Contains(k, f) {
			return true
		}
	}
	return false
}
