package joincode

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func testCode() Code {
	c := Code{Addr: "signer.example.com:9443", Secret: bytes.Repeat([]byte{7}, 16)}
	for i := range c.ServerPin {
		c.ServerPin[i] = byte(i)
	}
	return c
}

func TestRoundTrip(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:9443", "signer.example.com:9443", "[2001:db8::1]:9443"} {
		c := testCode()
		c.Addr = addr
		s := c.String()
		if !strings.HasPrefix(s, "dvs1-") {
			t.Fatalf("prefix: %s", s)
		}
		got, err := Parse("  " + s + "\n")
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		if got.Addr != c.Addr || got.ServerPin != c.ServerPin || !bytes.Equal(got.Secret, c.Secret) {
			t.Fatalf("%s: got %+v", addr, got)
		}
	}
}

func TestParseRejects(t *testing.T) {
	good := testCode().String()
	flipped := []byte(good)
	if flipped[20] == 'A' {
		flipped[20] = 'B'
	} else {
		flipped[20] = 'A'
	}

	cases := map[string]string{
		"empty":          "",
		"no prefix":      strings.TrimPrefix(good, "dvs1-"),
		"other version":  "dvs2-" + strings.TrimPrefix(good, "dvs1-"),
		"not base64":     "dvs1-***",
		"truncated":      good[:len(good)-10],
		"one char wrong": string(flipped),
	}
	for name, s := range cases {
		if _, err := Parse(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

func TestValidate(t *testing.T) {
	for name, c := range map[string]Code{
		"short secret": {Addr: "a:1", Secret: make([]byte, MinSecret-1)},
		"long secret":  {Addr: "a:1", Secret: make([]byte, MaxSecret+1)},
		"no port":      {Addr: "a", Secret: make([]byte, MinSecret)},
		"no host":      {Addr: ":9443", Secret: make([]byte, MinSecret)},
	} {
		if err := c.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}
