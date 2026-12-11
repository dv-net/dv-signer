package audit_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dv-net/mx/logger"

	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/audit/audittest"
	"github.com/dv-net/dv-signer/internal/storage"
)

func openDB(t *testing.T, path string) *storage.DB {
	t.Helper()
	db, err := storage.Open(path, 8, logger.ForTests(t))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// auditLines returns the audit lines of the captured log as maps.
func auditLines(t *testing.T, b *audittest.CaptureBuffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(b.Bytes()))
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("not a JSON line: %s", sc.Text())
		}
		if m["audit"] == true {
			out = append(out, m)
		}
	}
	return out
}

func TestAppendWritesLineAndKeepsSequenceAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	log, buf := audittest.CaptureLogger()

	db := openDB(t, path)
	l := audit.New(db, log, nil)
	for range 3 {
		if _, err := l.Append(audit.Entry{
			Method: "/signer.v1.SignerService/SignEVM", Client: "processing", Code: "ok",
			KeyID: "k1", RequestID: "r1", Fields: map[string]string{"to": "0xabc", "amount": "5"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()

	db = openDB(t, path)
	t.Cleanup(func() { _ = db.Close() })
	e, err := audit.New(db, log, nil).Append(audit.Entry{Method: "/m", Code: "permission_denied"})
	if err != nil || e.Seq != 4 {
		t.Fatalf("after restart seq %d, %v", e.Seq, err)
	}

	lines := auditLines(t, buf)
	if len(lines) != 4 {
		t.Fatalf("%d audit lines", len(lines))
	}
	first := lines[0]
	if first["audit_seq"] != float64(1) || first["key_id"] != "k1" || first["request_id"] != "r1" ||
		first["to"] != "0xabc" || first["amount"] != "5" || first["msg"] != "audit" || first["level"] != "info" {
		t.Fatalf("line: %v", first)
	}
	if lines[3]["level"] != "warn" {
		t.Errorf("failed call must be logged as warn: %v", lines[3])
	}

	rep, err := audit.Check(bytes.NewReader(buf.Bytes()))
	if err != nil || rep.Entries != 4 || len(rep.Gaps) != 0 || len(rep.Backwards) != 0 {
		t.Fatalf("check: %+v %v", rep, err)
	}
}

func TestConcurrentAppendsGetUniqueSequence(t *testing.T) {
	log, buf := audittest.CaptureLogger()
	db := openDB(t, filepath.Join(t.TempDir(), "db"))
	t.Cleanup(func() { _ = db.Close() })
	l := audit.New(db, log, nil)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 25 {
				if _, err := l.Append(audit.Entry{Method: "/m", Code: "ok"}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()

	seen := map[float64]bool{}
	for _, m := range auditLines(t, buf) {
		seen[m["audit_seq"].(float64)] = true
	}
	for i := 1; i <= 200; i++ {
		if !seen[float64(i)] {
			t.Fatalf("seq %d missing (%d unique)", i, len(seen))
		}
	}
}

func TestSetDropsSecretKeys(t *testing.T) {
	ctx, c := audit.WithCollector(context.Background())
	audit.Set(ctx, "to", "0xabc", "master_password", "hunter2", "TOTP_CODE", "123456", "otpauth_uri", "x", "amount", "5")
	f := c.Fields()
	if f["to"] != "0xabc" || f["amount"] != "5" {
		t.Fatalf("fields %v", f)
	}
	for _, k := range []string{"master_password", "TOTP_CODE", "otpauth_uri"} {
		if _, ok := f[k]; ok {
			t.Errorf("%s must be dropped", k)
		}
	}
	if f["audit_dropped_field"] == "" {
		t.Error("a dropped field must be noted")
	}
	audit.Set(context.Background(), "to", "x") // no collector: no panic
}

func TestCheck(t *testing.T) {
	in := strings.Join([]string{
		`{"level":"info","msg":"audit","audit":true,"audit_seq":10}`,
		`{"level":"info","msg":"something else"}`,
		`not json at all`,
		`2026-11-30T10:38:36.975+0300	info	audit	{"app":"dv-signer","audit":true,"audit_seq":11}`,
		`{"MESSAGE":"{\"audit\":true,\"audit_seq\":12}","_SYSTEMD_UNIT":"dv-signer.service"}`,
		`{"audit":true,"audit_seq":15}`,
		`{"audit":true,"audit_seq":17}`,
		`{"audit":true,"audit_seq":3}`,
		`{"audit":true,"audit_seq":4}`,
	}, "\n")
	rep, err := audit.Check(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Entries != 7 || rep.First != 10 || rep.Last != 4 {
		t.Fatalf("%+v", rep)
	}
	if len(rep.Gaps) != 2 || rep.Gaps[0] != [2]uint64{13, 14} || rep.Gaps[1] != [2]uint64{16, 16} {
		t.Fatalf("gaps %v", rep.Gaps)
	}
	if len(rep.Backwards) != 1 || rep.Backwards[0] != 3 {
		t.Fatalf("backwards %v", rep.Backwards)
	}
}
