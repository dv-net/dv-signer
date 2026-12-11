package importseal_test

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"testing"

	"github.com/dv-net/dv-signer/pkg/importseal"
)

func TestSealOpens(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("payload")

	enc, sealed, err := importseal.Seal(priv.PublicKey().Bytes(), "ik1", "owner-1", payload)
	if err != nil {
		t.Fatal(err)
	}

	hk, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	open := func(aad []byte) ([]byte, error) {
		r, err := hpke.NewRecipient(enc, hk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), importseal.Info())
		if err != nil {
			t.Fatal(err)
		}
		return r.Open(aad, sealed)
	}

	pt, err := open(importseal.AAD("ik1", "owner-1"))
	if err != nil || string(pt) != string(payload) {
		t.Fatalf("open: %q, %v", pt, err)
	}
	if _, err := open(importseal.AAD("ik1", "owner-2")); err == nil {
		t.Fatal("a blob sealed for one owner opened for another")
	}
}
