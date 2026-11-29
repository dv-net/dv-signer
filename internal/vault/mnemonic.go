package vault

import (
	"encoding/binary"
	"errors"
)

// Key records store {mnemonic, passphrase} sealed under the DEK with context
// "key\x00<key_id>", so a ciphertext copied into another record does not open.
// The mnemonic is stored byte-for-byte as received (parity with dv-processing:
// the BIP39 seed is computed from raw bytes).

const keyContextPrefix = "key\x00"

func keyContext(keyID string) []byte {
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

	return v.Seal(keyContext(keyID), pt)
}

// OpenMnemonic decrypts a SealMnemonic result. The returned slices share one
// buffer; call the returned wipe function when done.
func (v *Vault) OpenMnemonic(keyID string, blob []byte) (mnemonic, passphrase []byte, wipe func(), err error) {
	pt, err := v.Open(keyContext(keyID), blob)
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
