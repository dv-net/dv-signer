package policy

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA1, secret "12345678901234567890" (8-digit codes
// there; the last 6 digits are the 6-digit code).
func TestTOTPRFC6238(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want8 := range map[int64]string{
		59:          "94287082",
		1111111109:  "07081804",
		1111111111:  "14050471",
		1234567890:  "89005924",
		2000000000:  "69279037",
		20000000000: "65353130",
	} {
		got := totpCode(secret, unix/totpPeriod)
		if string(got[:]) != want8[2:] {
			t.Errorf("t=%d: %s, want %s", unix, got, want8[2:])
		}
	}
}

func TestMatchTOTPWindow(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0)
	cur := totpStep(now)
	for d := int64(-1); d <= 1; d++ {
		c := totpCode(secret, cur+d)
		if step, ok := matchTOTP(secret, c[:], now); !ok || step != cur+d {
			t.Errorf("offset %d: %d %v", d, step, ok)
		}
	}
	for _, d := range []int64{-2, 2} {
		c := totpCode(secret, cur+d)
		if _, ok := matchTOTP(secret, c[:], now); ok {
			t.Errorf("offset %d must not match", d)
		}
	}
	if _, ok := matchTOTP(secret, []byte("12345"), now); ok {
		t.Error("short code must not match")
	}
}

func TestOtpauthURI(t *testing.T) {
	u := string(otpauthURI("DVMerchant", "my store", []byte("12345678901234567890")))
	want := "otpauth://totp/DVMerchant:my%20store?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=DVMerchant&algorithm=SHA1&digits=6&period=30"
	if u != want {
		t.Errorf("\n got %s\nwant %s", u, want)
	}
	if !strings.HasPrefix(string(otpauthURI("DVMerchant", "", []byte{1})), "otpauth://totp/DVMerchant?") {
		t.Error("label without account")
	}
}
