package derive

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

// english.txt is the BIP39 English wordlist (bitcoin/bips bip-0039/english.txt).
//
//go:embed english.txt
var englishTxt string

const englishCRC32 = 0xc1dbd296

var (
	wordList []string
	wordMap  map[string]uint16
)

func init() {
	if crc32.ChecksumIEEE([]byte(englishTxt)) != englishCRC32 {
		panic("derive: bip39 english wordlist checksum mismatch")
	}
	wordList = strings.Split(strings.TrimSpace(englishTxt), "\n")
	if len(wordList) != 2048 {
		panic("derive: bip39 english wordlist must have 2048 words")
	}
	wordMap = make(map[string]uint16, len(wordList))
	for i, w := range wordList {
		wordMap[w] = uint16(i) //nolint:gosec // i < 2048
	}
}

var (
	ErrMnemonicWordCount = errors.New("mnemonic must have 12, 15, 18, 21 or 24 words")
	ErrMnemonicWord      = errors.New("mnemonic contains a word not in the BIP39 English wordlist")
	ErrMnemonicChecksum  = errors.New("mnemonic checksum is invalid")
)

// ValidateMnemonic checks word count, words and checksum exactly like
// github.com/dv-net/go-bip39 IsMnemonicValid: words are split by any Unicode
// whitespace (bytes.Fields), case-sensitive, English wordlist.
//
// The error never contains the mnemonic or any of its words.
func ValidateMnemonic(mnemonic []byte) error {
	words := bytes.Fields(mnemonic)
	n := len(words)
	if n < 12 || n > 24 || n%3 != 0 {
		return ErrMnemonicWordCount
	}

	// 11 bits per word: ENT bits of entropy followed by CS = ENT/32 checksum bits.
	bits := make([]byte, (n*11+7)/8)
	defer clear(bits)

	pos := 0
	for _, w := range words {
		idx, ok := wordMap[string(w)] // map lookup with string(b) does not allocate
		if !ok {
			return ErrMnemonicWord
		}
		for i := 10; i >= 0; i-- {
			if idx>>uint(i)&1 == 1 {
				bits[pos/8] |= 0x80 >> (pos % 8)
			}
			pos++
		}
	}

	entBytes := n * 32 / 3 / 8 // 16..32
	csBits := n / 3            // 4..8

	sum := sha256.Sum256(bits[:entBytes])
	defer clear(sum[:])

	for i := range csBits {
		p := entBytes*8 + i
		got := bits[p/8] >> (7 - p%8) & 1
		want := sum[0] >> (7 - i) & 1
		if got != want {
			return ErrMnemonicChecksum
		}
	}

	return nil
}

// Seed returns the 64-byte BIP39 seed: PBKDF2-HMAC-SHA512(mnemonic, "mnemonic"||passphrase, 2048).
//
// Like github.com/dv-net/go-bip39 NewSeed, the mnemonic and passphrase are used
// as is: no NFKD normalization and no whitespace cleanup. This is required for
// parity with mnemonics already stored by dv-processing (a stored mnemonic with
// a double space validates, but yields a different seed than a cleaned one).
// The caller must zero the result.
func Seed(mnemonic, passphrase []byte) ([]byte, error) {
	if err := ValidateMnemonic(mnemonic); err != nil {
		return nil, err
	}

	salt := make([]byte, 0, len("mnemonic")+len(passphrase))
	salt = append(salt, "mnemonic"...)
	salt = append(salt, passphrase...)
	defer clear(salt)

	return pbkdf2.Key(mnemonic, salt, 2048, 64, sha512.New), nil
}

// MnemonicFromEntropy encodes 16..32 bytes (multiple of 4) of entropy as a
// BIP39 English mnemonic, words separated by single spaces. The caller must
// zero the result.
func MnemonicFromEntropy(entropy []byte) ([]byte, error) {
	ent := len(entropy)
	if ent < 16 || ent > 32 || ent%4 != 0 {
		return nil, fmt.Errorf("entropy must be 16..32 bytes and a multiple of 4, got %d", ent)
	}

	sum := sha256.Sum256(entropy)
	defer clear(sum[:])

	n := (ent*8 + ent/4) / 11
	buf := make([]byte, ent+1)
	defer clear(buf)
	copy(buf, entropy)
	buf[ent] = sum[0]

	out := make([]byte, 0, n*9)
	pos := 0
	for w := range n {
		var idx uint16
		for range 11 {
			idx = idx<<1 | uint16(buf[pos/8]>>(7-pos%8)&1)
			pos++
		}
		if w > 0 {
			out = append(out, ' ')
		}
		out = append(out, wordList[idx]...)
	}

	return out, nil
}

// NormalizeMnemonic returns the mnemonic as lowercase ASCII words separated by
// single spaces, as wallets do before computing the seed. Used for new imports
// only; mnemonics migrated from dv-processing are kept byte-for-byte.
// The caller must zero the result.
func NormalizeMnemonic(mnemonic []byte) []byte {
	words := bytes.Fields(mnemonic)
	out := make([]byte, 0, len(mnemonic))
	for i, w := range words {
		if i > 0 {
			out = append(out, ' ')
		}
		for _, c := range w {
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, c)
		}
	}
	return out
}
