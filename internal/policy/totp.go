package policy

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 default, required for authenticator app compatibility
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"net/url"
	"time"
)

// RFC 6238 parameters, identical to github.com/pquerna/otp defaults used by
// dv-processing (so existing secrets can be migrated).
const (
	totpPeriod = 30
	totpDigits = 6
	totpSkew   = 1 // accept one step before and after
)

// totpCode computes the 6-digit code for a time step as ASCII bytes.
func totpCode(secret []byte, step int64) [totpDigits]byte {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // step is positive
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	defer clear(sum)

	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	v %= 1_000_000

	var out [totpDigits]byte
	for i := totpDigits - 1; i >= 0; i-- {
		out[i] = byte('0' + v%10)
		v /= 10
	}
	return out
}

func totpStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// matchTOTP returns the time step the code matches within the skew window.
// All candidates are compared in constant time.
func matchTOTP(secret, code []byte, now time.Time) (int64, bool) {
	if len(code) != totpDigits {
		return 0, false
	}
	cur := totpStep(now)
	var matched int64
	found := 0
	for s := cur - totpSkew; s <= cur+totpSkew; s++ {
		want := totpCode(secret, s)
		if subtle.ConstantTimeCompare(want[:], code) == 1 {
			matched, found = s, 1
		}
		clear(want[:])
	}
	return matched, found == 1
}

func validCodeFormat(code []byte) bool {
	if len(code) != totpDigits {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// otpauthURI builds the provisioning URI (Google Authenticator key URI format).
// The caller owns the result: it contains the secret.
func otpauthURI(issuer, account string, secret []byte) []byte {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	b32 := make([]byte, enc.EncodedLen(len(secret)))
	enc.Encode(b32, secret)
	defer clear(b32)

	label := url.PathEscape(issuer)
	if account != "" {
		label += ":" + url.PathEscape(account)
	}
	out := make([]byte, 0, 128+len(b32))
	out = append(out, "otpauth://totp/"...)
	out = append(out, label...)
	out = append(out, "?secret="...)
	out = append(out, b32...)
	out = append(out, "&issuer="...)
	out = append(out, url.QueryEscape(issuer)...)
	out = append(out, "&algorithm=SHA1&digits=6&period=30"...)
	return out
}
