package migrate

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/scrypt"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
)

// The export file (scripts/export-owners.sql) has one JSON object per line and
// owner. Database texts that hold secrets are base64, so they decode straight
// into []byte, byte for byte.
type ownerLine struct {
	OwnerID      string       `json:"owner_id"`
	Mnemonic     []byte       `json:"mnemonic"`
	Passphrase   []byte       `json:"passphrase"`
	OTPData      []byte       `json:"otp_data"`
	OTPSecret    []byte       `json:"otp_secret"`
	OTPConfirmed bool         `json:"otp_confirmed"`
	Hot          []walletLine `json:"hot"`
	Processing   []walletLine `json:"processing"`
	Cold         []walletLine `json:"cold"`
}

type walletLine struct {
	Blockchain string `json:"blockchain"`
	Address    string `json:"address"`
	Sequence   uint32 `json:"sequence"`
}

type network struct {
	chain      signerv1.Chain
	evmChainID uint64
}

// dv-processing pkg/walletsdk/wconstants.
var networks = map[string]network{
	"bitcoin":     {signerv1.Chain_CHAIN_BITCOIN, 0},
	"litecoin":    {signerv1.Chain_CHAIN_LITECOIN, 0},
	"bitcoincash": {signerv1.Chain_CHAIN_BITCOIN_CASH, 0},
	"dogecoin":    {signerv1.Chain_CHAIN_DOGECOIN, 0},
	"tron":        {signerv1.Chain_CHAIN_TRON, 0},
	"ton":         {signerv1.Chain_CHAIN_TON, 0}, // branch feat/ton-integration
	"ethereum":    {signerv1.Chain_CHAIN_EVM, 1},
	"bsc":         {signerv1.Chain_CHAIN_EVM, 56},
	"polygon":     {signerv1.Chain_CHAIN_EVM, 137},
	"arbitrum":    {signerv1.Chain_CHAIN_EVM, 42161},
	"optimism":    {signerv1.Chain_CHAIN_EVM, 10},
	"linea":       {signerv1.Chain_CHAIN_EVM, 59144},
}

// Wipe zeroes the secrets of a parsed request.
func Wipe(r *signerv1.ImportOwnerRequest) {
	if r != nil {
		clear(r.Mnemonic)
		clear(r.Passphrase)
		clear(r.TotpSecret)
	}
}

// ParseLine decodes and decrypts one line of the export file. The caller wipes
// the result. Errors never quote the line: it holds secrets.
//
// Wallets and cold wallets of EVM networks outside evmChainIDs (the signer's
// networks.evm_chain_ids) are left out and their names returned: the address
// is the same on every EVM network, and the signer refuses to sign for such a
// network anyway. Other networks unknown to the signer are an error.
func ParseLine(line []byte, evmChainIDs []uint64) (*signerv1.ImportOwnerRequest, []string, error) {
	var o ownerLine
	if err := json.Unmarshal(line, &o); err != nil {
		return nil, nil, errors.New("not a valid owner record")
	}
	defer clear(o.OTPData)
	defer clear(o.OTPSecret)
	if o.OwnerID == "" || len(o.Mnemonic) == 0 {
		clear(o.Mnemonic)
		return nil, nil, errors.New("owner_id and mnemonic are required")
	}

	req := &signerv1.ImportOwnerRequest{OwnerRef: o.OwnerID, Passphrase: o.Passphrase}
	var err error
	if req.Mnemonic, err = decrypt(o.Mnemonic, o.OwnerID); err != nil {
		return nil, nil, fmt.Errorf("owner %s: mnemonic: %w", o.OwnerID, err)
	}
	if req.TotpSecret, err = o.totp(); err != nil {
		Wipe(req)
		return nil, nil, fmt.Errorf("owner %s: TOTP: %w", o.OwnerID, err)
	}
	skipped, err := o.addresses(req, evmChainIDs)
	if err != nil {
		Wipe(req)
		return nil, nil, fmt.Errorf("owner %s: %w", o.OwnerID, err)
	}
	return req, skipped, nil
}

func (o *ownerLine) addresses(req *signerv1.ImportOwnerRequest, evmChainIDs []uint64) ([]string, error) {
	var skipped []string
	network := func(blockchain string) (network, bool, error) {
		n, ok := networks[blockchain]
		if !ok {
			return n, false, fmt.Errorf("unknown blockchain %q", blockchain)
		}
		if n.chain == signerv1.Chain_CHAIN_EVM && !slices.Contains(evmChainIDs, n.evmChainID) {
			if !slices.Contains(skipped, blockchain) {
				skipped = append(skipped, blockchain)
			}
			return n, false, nil
		}
		return n, true, nil
	}
	// Processing wallets first: they must be in the first chunk of a request.
	for i, list := range [][]walletLine{o.Processing, o.Hot} {
		for _, w := range list {
			n, use, err := network(w.Blockchain)
			if err != nil {
				return nil, err
			}
			if !use {
				continue
			}
			req.Wallets = append(req.Wallets, &signerv1.MigratedWallet{
				Chain: n.chain, EvmChainId: n.evmChainID, Sequence: w.Sequence, Address: w.Address, Processing: i == 0,
			})
		}
	}
	for _, w := range o.Cold {
		n, use, err := network(w.Blockchain)
		if err != nil {
			return nil, err
		}
		if !use {
			continue
		}
		// The signer keeps one cold list per chain: EVM networks are merged.
		i := slices.IndexFunc(req.ColdWallets, func(c *signerv1.MigratedColdWallets) bool { return c.Chain == n.chain })
		if i < 0 {
			i = len(req.ColdWallets)
			req.ColdWallets = append(req.ColdWallets, &signerv1.MigratedColdWallets{Chain: n.chain})
		}
		req.ColdWallets[i].Addresses = append(req.ColdWallets[i].Addresses, w.Address)
	}
	slices.Sort(skipped)
	return skipped, nil
}

// totp returns the raw secret of a confirmed authenticator or nil. Like
// dv-processing (owners/2fa.go): otp_data when set, else the legacy columns.
func (o *ownerLine) totp() ([]byte, error) {
	secret, confirmed := o.OTPSecret, o.OTPConfirmed
	if len(o.OTPData) != 0 {
		data, err := decrypt(o.OTPData, o.OwnerID)
		if err != nil {
			return nil, err
		}
		defer clear(data)
		var d struct {
			Secret    json.RawMessage `json:"otp_secret"`
			Confirmed bool            `json:"otp_confirmed"`
		}
		if json.Unmarshal(data, &d) != nil {
			return nil, errors.New("otp_data is not valid")
		}
		defer clear(d.Secret)
		secret, confirmed = bytes.Trim(d.Secret, `"`), d.Confirmed // base32 or base64: no escapes
		if bytes.Equal(secret, []byte("null")) {
			secret = nil
		}
	}
	if !confirmed {
		return nil, nil // the owner enrolls in the signer
	}
	plain, err := decrypt(secret, o.OwnerID)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	b32 := bytes.TrimRight(bytes.TrimSpace(plain), "=")
	up := make([]byte, len(b32))
	defer clear(up)
	for i, c := range b32 {
		if 'a' <= c && c <= 'z' {
			c -= 'a' - 'A'
		}
		up[i] = c
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	out := make([]byte, enc.DecodedLen(len(up)))
	n, err := enc.Decode(out, up)
	if err != nil || n == 0 {
		clear(out)
		return nil, errors.New("confirmed, but the secret is not base32")
	}
	return out[:n], nil
}

var encPrefix = []byte("ENCv1:")

// decrypt opens a value of dv-processing pkg/encryption (scrypt, AES-256-GCM,
// base64 of salt|nonce|ciphertext; the password is the owner id) or returns a
// copy of a value that is not encrypted.
func decrypt(v []byte, ownerID string) ([]byte, error) {
	if !bytes.HasPrefix(v, encPrefix) {
		return bytes.Clone(v), nil
	}
	const saltSize, nonceSize = 16, 12
	b64 := v[len(encPrefix):]
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(b64)))
	n, err := base64.StdEncoding.Decode(raw, b64)
	if err != nil || n < saltSize+nonceSize {
		return nil, errors.New("malformed encrypted value")
	}
	raw = raw[:n]
	key, err := scrypt.Key([]byte(ownerID), raw[:saltSize], 1<<15, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out, err := gcm.Open(nil, raw[saltSize:saltSize+nonceSize], raw[saltSize+nonceSize:], nil)
	if err != nil {
		return nil, errors.New("cannot decrypt: wrong owner id or damaged value")
	}
	return out, nil
}
