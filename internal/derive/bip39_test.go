package derive

import (
	"crypto/sha512"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/pbkdf2"
)

// BIP39 reference vectors (trezor/python-mnemonic vectors.json, passphrase "TREZOR").
var bip39Vectors = []struct {
	entropy, mnemonic, seed string
}{
	{
		"00000000000000000000000000000000",
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
		"c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
	},
	{
		"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
		"legal winner thank year wave sausage worth useful legal winner thank yellow",
		"2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
	},
	{
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
		"dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad",
	},
	{
		"9e885d952ad362caeb4efe34a8e91bd2",
		"ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
		"274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028",
	},
}

func TestBIP39Vectors(t *testing.T) {
	for _, v := range bip39Vectors {
		ent, _ := hex.DecodeString(v.entropy)
		m, err := MnemonicFromEntropy(ent)
		if err != nil {
			t.Fatal(err)
		}
		if string(m) != v.mnemonic {
			t.Errorf("entropy %s: mnemonic %q, want %q", v.entropy, m, v.mnemonic)
		}
		seed, err := Seed([]byte(v.mnemonic), []byte("TREZOR"))
		if err != nil {
			t.Fatalf("%q: %v", v.mnemonic, err)
		}
		if got := hex.EncodeToString(seed); got != v.seed {
			t.Errorf("%q: seed %s, want %s", v.mnemonic, got, v.seed)
		}
	}
}

func TestValidateMnemonic(t *testing.T) {
	ok := []string{
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
		// go-bip39 splits by any whitespace: these validate too.
		"abandon  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
		"abandon abandon abandon abandon abandon abandon\nabandon abandon abandon abandon abandon about\n",
	}
	for _, m := range ok {
		if err := ValidateMnemonic([]byte(m)); err != nil {
			t.Errorf("%q: %v", m, err)
		}
	}

	bad := map[string]error{
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon":  ErrMnemonicChecksum,
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon":          ErrMnemonicWordCount,
		"Abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about":    ErrMnemonicWord,
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandonx": ErrMnemonicWord,
		"": ErrMnemonicWordCount,
	}
	for m, want := range bad {
		if err := ValidateMnemonic([]byte(m)); err != want {
			t.Errorf("%q: got %v, want %v", m, err, want)
		}
	}
}

// Seed must hash the mnemonic bytes as given, like go-bip39 NewSeed.
func TestSeedNoNormalization(t *testing.T) {
	m := "abandon  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	seed, err := Seed([]byte(m), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := pbkdf2.Key([]byte(m), []byte("mnemonic"), 2048, 64, sha512.New)
	if hex.EncodeToString(seed) != hex.EncodeToString(want) {
		t.Error("seed of a mnemonic with a double space must use the raw bytes")
	}
}

func TestMnemonicRoundTrip(t *testing.T) {
	for _, n := range []int{16, 20, 24, 28, 32} {
		ent := make([]byte, n)
		for i := range ent {
			ent[i] = byte(i*37 + n)
		}
		m, err := MnemonicFromEntropy(ent)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateMnemonic(m); err != nil {
			t.Errorf("%d bytes: generated mnemonic invalid: %v", n, err)
		}
	}
	if _, err := MnemonicFromEntropy(make([]byte, 15)); err == nil {
		t.Error("15 bytes of entropy must be rejected")
	}
}

func TestNormalizeMnemonic(t *testing.T) {
	got := NormalizeMnemonic([]byte("  Abandon\tabandon  ABANDON abandon abandon abandon abandon abandon abandon abandon abandon about\n"))
	want := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	if string(got) != want {
		t.Errorf("got %q", got)
	}
}

// BIP32 test vector 1 seed has master fingerprint 3442193e.
func TestMasterFingerprint(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if _, err := MasterFingerprint(seed); err == nil {
		t.Fatal("16-byte seed must be rejected")
	}
	// Known: "abandon ... about" with empty passphrase has fingerprint 73c5da0a.
	s, err := Seed([]byte("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), nil)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := MasterFingerprint(s)
	if err != nil || fp != "73c5da0a" {
		t.Fatalf("fingerprint %q, %v; want 73c5da0a", fp, err)
	}
}
