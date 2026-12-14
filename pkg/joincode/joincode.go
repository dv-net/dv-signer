// Package joincode is the join code that connects a client (dv-processing) to
// dv-signer: `dv-signer admin join-token` prints it, `dv-processing signer join`
// reads it.
//
// A code carries the signer address, the pin of its server certificate (sha256
// of the SubjectPublicKeyInfo) and a one-time secret. The client trusts the
// server by the pin and proves the secret; the signer registers the pin of the
// client certificate. No private key and no CA are involved.
//
// Format: "dvs1-" + base64url(pin[32] | len(secret)[1] | secret | addr | sha256(...)[:4]).
// The checksum turns a mistyped code into a clear error instead of a pin mismatch.
package joincode

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	prefix      = "dvs1-"
	pinSize     = sha256.Size
	checksumLen = 4

	// MinSecret and MaxSecret bound the secret length in bytes.
	MinSecret = 16
	MaxSecret = 64
)

// ErrInvalid is returned for a code that can not be parsed.
var ErrInvalid = errors.New("invalid join code")

// Code is a parsed join code.
type Code struct {
	// Addr is host:port of the signer.
	Addr string
	// ServerPin is sha256 of the server certificate SubjectPublicKeyInfo.
	ServerPin [pinSize]byte
	// Secret is the one-time secret of the join token.
	Secret []byte
}

// String encodes the code. It panics on a code that Validate rejects:
// codes are built by the signer from values it checked.
func (c Code) String() string {
	if err := c.Validate(); err != nil {
		panic(err)
	}
	var b bytes.Buffer
	b.Write(c.ServerPin[:])
	b.WriteByte(byte(len(c.Secret)))
	b.Write(c.Secret)
	b.WriteString(c.Addr)
	sum := sha256.Sum256(b.Bytes())
	b.Write(sum[:checksumLen])
	return prefix + base64.RawURLEncoding.EncodeToString(b.Bytes())
}

// Validate checks the address and the secret length.
func (c Code) Validate() error {
	if l := len(c.Secret); l < MinSecret || l > MaxSecret {
		return fmt.Errorf("%w: secret must be %d..%d bytes", ErrInvalid, MinSecret, MaxSecret)
	}
	host, port, err := net.SplitHostPort(c.Addr)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("%w: address %q must be host:port", ErrInvalid, c.Addr)
	}
	return nil
}

// Parse decodes a code; surrounding spaces are ignored.
func Parse(s string) (Code, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, prefix) {
		return Code{}, fmt.Errorf("%w: it must start with %q", ErrInvalid, prefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, prefix))
	if err != nil {
		return Code{}, fmt.Errorf("%w: not base64url: check that it was copied completely", ErrInvalid)
	}
	if len(raw) < pinSize+1+MinSecret+checksumLen {
		return Code{}, fmt.Errorf("%w: too short: check that it was copied completely", ErrInvalid)
	}

	body, sum := raw[:len(raw)-checksumLen], raw[len(raw)-checksumLen:]
	want := sha256.Sum256(body)
	if !bytes.Equal(sum, want[:checksumLen]) {
		return Code{}, fmt.Errorf("%w: checksum mismatch: check that it was copied completely", ErrInvalid)
	}

	var c Code
	copy(c.ServerPin[:], body[:pinSize])
	n := int(body[pinSize])
	rest := body[pinSize+1:]
	if n > len(rest) {
		return Code{}, fmt.Errorf("%w: truncated secret", ErrInvalid)
	}
	c.Secret = bytes.Clone(rest[:n])
	c.Addr = string(rest[n:])
	if err := c.Validate(); err != nil {
		return Code{}, err
	}
	return c, nil
}
