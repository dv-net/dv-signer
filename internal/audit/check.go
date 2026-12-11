package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// CheckReport is the result of Check.
type CheckReport struct {
	Entries uint64
	First   uint64
	Last    uint64
	// Gaps lists missing ranges [from, to].
	Gaps [][2]uint64
	// Restarts counts sequence numbers going backwards (another log segment
	// or a re-initialized signer); each is reported, never silently merged.
	Backwards []uint64
}

// Check reads log lines and reports gaps in the audit sequence numbers.
// Accepted line formats: the signer's JSON log line (`journalctl -o cat`),
// a console log line ending with the JSON fields, and `journalctl -o json`
// (the entry is in MESSAGE). Other lines are skipped.
func Check(r io.Reader) (CheckReport, error) {
	var rep CheckReport
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	var prev uint64
	for sc.Scan() {
		seq, ok := auditSeq(sc.Bytes())
		if !ok {
			continue
		}
		rep.Entries++
		switch {
		case rep.Entries == 1:
			rep.First = seq
		case seq == prev+1:
		case seq > prev+1:
			rep.Gaps = append(rep.Gaps, [2]uint64{prev + 1, seq - 1})
		default:
			rep.Backwards = append(rep.Backwards, seq)
		}
		prev = seq
		rep.Last = seq
	}
	if err := sc.Err(); err != nil {
		return rep, fmt.Errorf("read log: %w", err)
	}
	return rep, nil
}

func auditSeq(line []byte) (uint64, bool) {
	i := bytes.IndexByte(line, '{')
	if i < 0 {
		return 0, false
	}
	var v struct {
		Audit   bool   `json:"audit"`
		Seq     uint64 `json:"audit_seq"`
		Message string `json:"MESSAGE"` // journalctl -o json
	}
	if json.Unmarshal(line[i:], &v) != nil {
		return 0, false
	}
	if v.Message != "" && !v.Audit {
		return auditSeq([]byte(v.Message))
	}
	return v.Seq, v.Audit && v.Seq > 0
}
