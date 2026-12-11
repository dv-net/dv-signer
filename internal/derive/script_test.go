package derive

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestParseAddress(t *testing.T) {
	cases := []struct {
		chain     Chain
		in        string
		canonical string
		script    string
	}{
		{ChainBitcoin, "BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"},
		{ChainBitcoin, "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA", "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA", "76a914d986ed01b7a22225a70edbf2ba7cfb63a15cb3aa88ac"},
		{ChainBitcoinCash, "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6", "qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6", ""},
		{ChainBitcoinCash, "QQYX49MU0KKN9FTFJ6HJE6G2WFER34YFNQ5TAHQ3Q6", "qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6", ""},
		{ChainDogecoin, "DBus3bamQjgJULBJtYXpEzDWQRwF5iwxgC", "DBus3bamQjgJULBJtYXpEzDWQRwF5iwxgC", ""},
	}
	for _, c := range cases {
		script, canon, err := ParseAddress(c.chain, Mainnet, c.in)
		if err != nil || canon != c.canonical {
			t.Errorf("%q: %q, %v", c.in, canon, err)
			continue
		}
		if c.script != "" && hex.EncodeToString(script) != c.script {
			t.Errorf("%q: script %x", c.in, script)
		}
	}

	bad := []struct {
		chain Chain
		in    string
	}{
		{ChainBitcoin, "ltc1qjmxnz78nmc8nq77wuxh25n2es7rzm5c2rkk4wh"},                        // another chain
		{ChainLitecoin, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"},                        // another chain
		{ChainBitcoin, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyv"},                         // checksum
		{ChainBitcoin, "02c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2c0cebcd6c3d3ca8c75dc5ec6"}, // bare pubkey hex
		{ChainBitcoinCash, "bchtest:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"},             // testnet prefix
		{ChainBitcoinCash, "qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q7"},                     // checksum
		{ChainBitcoinCash, "Qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"},                     // mixed case
		{ChainDogecoin, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"},
	}
	for _, c := range bad {
		if _, _, err := ParseAddress(c.chain, Mainnet, c.in); !errors.Is(err, ErrBadAddress) {
			t.Errorf("%s %q: %v", c.chain, c.in, err)
		}
	}
}

// The script of a derived key must be what its address decodes to.
func TestPkScriptMatchesAddress(t *testing.T) {
	seed, _ := Seed([]byte("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), nil)
	for _, p := range []Path{
		{ChainBitcoin, AddressTypeP2PKH, Mainnet},
		{ChainBitcoin, AddressTypeP2SHP2WPKH, Mainnet},
		{ChainBitcoin, AddressTypeP2WPKH, Mainnet},
		{ChainBitcoin, AddressTypeP2TR, Mainnet},
		{ChainLitecoin, AddressTypeP2TR, Testnet},
		{ChainBitcoinCash, AddressTypeNone, Mainnet},
		{ChainDogecoin, AddressTypeNone, Mainnet},
	} {
		k, err := DeriveKey(seed, p, 3)
		if err != nil {
			t.Fatal(err)
		}
		script, err := PkScript(p, k.Public)
		if err != nil {
			t.Fatal(err)
		}
		fromAddr, canon, err := ParseAddress(p.Chain, p.Network, k.Address)
		if err != nil || canon != k.Address || hex.EncodeToString(fromAddr) != hex.EncodeToString(script) {
			t.Errorf("%+v: address %s -> %x %q %v, pk script %x", p, k.Address, fromAddr, canon, err, script)
		}
	}
}
