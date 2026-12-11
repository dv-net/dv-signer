package vault

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const keyedHashDomain = "dv-signer/keyed-hash/v1"

// Key records store {mnemonic, passphrase} sealed under the DEK with context
// "key\x00<key_id>", so a ciphertext copied into another record does not open.
// The mnemonic is stored byte-for-byte as received (parity with dv-processing:
// the BIP39 seed is computed from raw bytes).

const keyContextPrefix = "key\x00"

// KeyContext is the Seal context of a key record (for RotateDEK re-encryption).
func KeyContext(keyID string) []byte {
	return append([]byte(keyContextPrefix), keyID...)
}

// SealMnemonic encrypts mnemonic and BIP39 passphrase for the key record keyID.
func (v *Vault) SealMnemonic(keyID string, mnemonic, passphrase []byte) ([]byte, error) {
	if len(mnemonic) == 0 || len(mnemonic) > 0xffff || len(passphrase) > 0xffff {
		return nil, errors.New("mnemonic or passphrase length out of range")
	}

	pt := make([]byte, 0, 4+len(mnemonic)+len(passphrase))
	pt = binary.BigEndian.AppendUint16(pt, uint16(len(mnemonic)))
	pt = append(pt, mnemonic...)
	pt = binary.BigEndian.AppendUint16(pt, uint16(len(passphrase)))
	pt = append(pt, passphrase...)
	defer clear(pt)

	return v.Seal(KeyContext(keyID), pt)
}

// OpenMnemonic decrypts a SealMnemonic result. The returned slices share one
// buffer; call the returned wipe function when done.
func (v *Vault) OpenMnemonic(keyID string, blob []byte) (mnemonic, passphrase []byte, wipe func(), err error) {
	pt, err := v.Open(KeyContext(keyID), blob)
	if err != nil {
		return nil, nil, nil, err
	}
	wipe = func() { clear(pt) }

	bad := func() ([]byte, []byte, func(), error) {
		wipe()
		return nil, nil, nil, ErrDecrypt
	}
	if len(pt) < 2 {
		return bad()
	}
	ml := int(binary.BigEndian.Uint16(pt))
	if len(pt) < 2+ml+2 {
		return bad()
	}
	mnemonic = pt[2 : 2+ml : 2+ml]
	pl := int(binary.BigEndian.Uint16(pt[2+ml:]))
	if len(pt) != 2+ml+2+pl {
		return bad()
	}
	passphrase = pt[4+ml : 4+ml+pl : 4+ml+pl]
	return mnemonic, passphrase, wipe, nil
}

// KeyedHash returns HMAC-SHA256 of data under the vault index key for
// context. Used for lookups that must not reveal the data, e.g. the import
// dedup index idx/fp/<KeyedHash("fp", seed)>: equal seeds give equal hashes,
// but the hash says nothing about the seed without the index key. The index
// key is random, sealed under the DEK and survives RotateDEK unchanged, so
// the index stays valid.
func (v *Vault) KeyedHash(context string, data []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.indexKey == nil {
		return nil, v.lockedErr()
	}

	km := hmac.New(sha256.New, v.indexKey.Bytes())
	km.Write([]byte(keyedHashDomain))
	km.Write([]byte{0})
	km.Write([]byte(context))
	key := km.Sum(nil)
	defer clear(key)

	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil), nil
}
