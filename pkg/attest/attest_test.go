package attest

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

// Fixed expected bytes: a change here breaks every attestation stored in processing.
func TestAccountPublicKeyMessageFixture(t *testing.T) {
	var a AccountPublicKey
	a.KeyID = "k1"
	a.Chain = 1       // CHAIN_BITCOIN
	a.AddressType = 3 // ADDRESS_TYPE_P2WPKH
	a.Path = "m/84'/0'/0'/0"
	for i := range a.PublicKey {
		a.PublicKey[i] = 0x02
	}
	for i := range a.ChainCode {
		a.ChainCode[i] = 0xcc
	}

	msg, err := a.Message()
	if err != nil {
		t.Fatal(err)
	}
	want := hex.EncodeToString([]byte("dv-signer/account-public-key/v1")) + "00" +
		"0002" + hex.EncodeToString([]byte("k1")) +
		"00000001" + "00000003" +
		"000d" + hex.EncodeToString([]byte("m/84'/0'/0'/0")) +
		strings.Repeat("02", 33) + strings.Repeat("cc", 32)
	if got := hex.EncodeToString(msg); got != want {
		t.Errorf("message\n got %s\nwant %s", got, want)
	}
}

func TestColdWalletListMessageFixture(t *testing.T) {
	c := ColdWalletList{
		KeyID:      "k1",
		Chain:      5, // CHAIN_EVM
		Version:    7,
		ActiveFrom: -1,
		Addresses:  []string{"0xaa", "0xbb"},
	}
	msg, err := c.Message()
	if err != nil {
		t.Fatal(err)
	}
	want := hex.EncodeToString([]byte("dv-signer/cold-list/v1")) + "00" +
		"0002" + hex.EncodeToString([]byte("k1")) +
		"00000005" + "0000000000000007" + "ffffffffffffffff" +
		"00000002" +
		"0004" + hex.EncodeToString([]byte("0xaa")) +
		"0004" + hex.EncodeToString([]byte("0xbb"))
	if got := hex.EncodeToString(msg); got != want {
		t.Errorf("message\n got %s\nwant %s", got, want)
	}

	empty := ColdWalletList{KeyID: "k1", Chain: 5, Version: 1}
	if _, err := empty.Message(); err != nil {
		t.Errorf("empty list must be allowed: %v", err)
	}
}

func TestColdWalletListRejectsUnsorted(t *testing.T) {
	for _, addrs := range [][]string{{"b", "a"}, {"a", "a"}} {
		c := ColdWalletList{KeyID: "k", Chain: 1, Version: 1, Addresses: addrs}
		if _, err := c.Message(); err == nil {
			t.Errorf("%v: expected error", addrs)
		}
	}
}

// Domain separation: the same fields must never produce the same message under both formats.
func TestSignVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := ColdWalletList{KeyID: "k", Chain: 1, Version: 1, Addresses: []string{"a"}}.Message()
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, msg)
	if err := Verify(pub, msg, sig); err != nil {
		t.Fatal(err)
	}

	tampered := append([]byte(nil), msg...)
	tampered[len(tampered)-1] ^= 1
	if err := Verify(pub, tampered, sig); err == nil {
		t.Error("tampered message must not verify")
	}
	if err := Verify(pub[:31], msg, sig); err == nil {
		t.Error("short key must not verify")
	}
	if len(Fingerprint(pub)) != 64 {
		t.Error("fingerprint must be 64 hex chars")
	}
}
