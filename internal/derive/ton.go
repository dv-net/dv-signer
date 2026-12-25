package derive

// TON: SLIP-0010 ed25519 m/44'/607'/sequence' (all hardened) and wallet v5r1
// address in the basechain, ported from dv-processing pkg/walletsdk/ton
// (branch feat/ton-integration). Same path as Tonkeeper, OKX and Trust Wallet.

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

const (
	tonMainnetGlobalID int32 = -239
	tonTestnetGlobalID int32 = -3
	tonBasechain       int8  = 0

	tonTagBounceable    byte = 0x11
	tonTagNonBounceable byte = 0x51
	tonTagTestOnly      byte = 0x80
)

// Code cell of the official wallet v5r1 contract: representation hash and depth
// (@ton/ton WalletContractV5R1 init.code.hash() / depth()).
var tonWalletV5R1Code = tonCellRef{
	hash:  mustHex32("20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f"),
	depth: 6,
}

func deriveTON(seed []byte, n Network, sequence uint32) (*Key, error) {
	mac := hmac.New(sha512.New, []byte("ed25519 seed"))
	mac.Write(seed)
	sum := mac.Sum(nil)
	defer clear(sum)

	key := make([]byte, 32)
	chainCode := make([]byte, 32)
	defer clear(chainCode)
	copy(key, sum[:32])
	copy(chainCode, sum[32:])

	data := make([]byte, 37)
	defer clear(data)
	for _, idx := range []uint32{44, 607, sequence} {
		data[0] = 0
		copy(data[1:33], key)
		binary.BigEndian.PutUint32(data[33:], idx|hardened)

		m := hmac.New(sha512.New, chainCode)
		m.Write(data)
		s := m.Sum(nil)
		copy(key, s[:32])
		copy(chainCode, s[32:])
		clear(s)
	}

	priv := ed25519.NewKeyFromSeed(key)
	pub := make([]byte, ed25519.PublicKeySize)
	copy(pub, priv[32:])
	clear(priv)

	return &Key{Private: key, Public: pub, Address: tonAddress(pub, n)}, nil
}

// TONAddress returns the non-bounceable user-friendly v5r1 address of an ed25519 public key.
func TONAddress(pub []byte, n Network) string { return tonAddress(pub, n) }

func tonAddress(pub []byte, n Network) string {
	globalID := tonMainnetGlobalID
	if n == Testnet {
		globalID = tonTestnetGlobalID
	}
	return FormatTON(TONAccount{Workchain: tonBasechain, Hash: tonV5R1StateInitHash(pub, tonBasechain, globalID, 0)}, n)
}

// TONWalletID is the wallet_id of the v5r1 wallets the signer derives:
// network_global_id XOR client context (is_client = 1, basechain, v5r1, subwallet 0).
func TONWalletID(n Network) uint32 {
	globalID := tonMainnetGlobalID
	if n == Testnet {
		globalID = tonTestnetGlobalID
	}
	return tonWalletID(tonBasechain, globalID, 0)
}

// TONAccount is a TON address without the bounceable and network flags.
type TONAccount struct {
	Workchain int8
	Hash      [32]byte
}

// FormatTON returns the canonical form of an address: user-friendly, non-bounceable
// (UQ..., on testnet 0Q...), the form of the wallet addresses.
func FormatTON(a TONAccount, n Network) string {
	tag := tonTagNonBounceable
	if n == Testnet {
		tag |= tonTagTestOnly
	}
	b := make([]byte, 0, 36)
	b = append(b, tag, byte(a.Workchain))
	b = append(b, a.Hash[:]...)
	b = binary.BigEndian.AppendUint16(b, crc16XModem(b))
	return base64.URLEncoding.EncodeToString(b)
}

// ParseTON accepts the raw (0:<hex>) and the user-friendly forms (both base64 alphabets).
// A user-friendly address flagged test-only is refused on mainnet.
func ParseTON(s string, n Network) (TONAccount, error) {
	var a TONAccount
	if wc, h, ok := strings.Cut(s, ":"); ok {
		w, err := strconv.ParseInt(wc, 10, 8)
		if err != nil || len(h) != 64 {
			return a, fmt.Errorf("%q is not a raw TON address", s)
		}
		b, err := hex.DecodeString(h)
		if err != nil {
			return a, fmt.Errorf("%q is not a raw TON address", s)
		}
		a.Workchain = int8(w)
		copy(a.Hash[:], b)
	} else {
		b, err := base64.URLEncoding.Strict().DecodeString(strings.NewReplacer("+", "-", "/", "_").Replace(s))
		if err != nil || len(b) != 36 {
			return a, fmt.Errorf("%q is not a TON address", s)
		}
		if binary.BigEndian.Uint16(b[34:]) != crc16XModem(b[:34]) {
			return a, fmt.Errorf("%q: wrong checksum", s)
		}
		if tag := b[0] &^ tonTagTestOnly; tag != tonTagNonBounceable && tag != tonTagBounceable {
			return a, fmt.Errorf("%q: unknown address tag", s)
		}
		if b[0]&tonTagTestOnly != 0 && n != Testnet {
			return a, fmt.Errorf("%q is a testnet address", s)
		}
		a.Workchain = int8(b[1])
		copy(a.Hash[:], b[2:34])
	}
	if a.Workchain != 0 && a.Workchain != -1 {
		return a, fmt.Errorf("%q: unknown workchain %d", s, a.Workchain)
	}
	return a, nil
}

// tonWalletID is network_global_id XOR client context:
// 1 bit "is client" = 1, int8 workchain, uint8 version (v5r1 = 0), uint15 subwallet.
func tonWalletID(workchain int8, networkGlobalID int32, subwallet uint16) uint32 {
	context := uint32(1)<<31 | uint32(uint8(workchain))<<23 | uint32(subwallet&0x7fff) //nolint:gosec
	return uint32(networkGlobalID) ^ context                                           //nolint:gosec
}

func tonV5R1StateInitHash(pub []byte, workchain int8, networkGlobalID int32, subwallet uint16) [32]byte {
	walletID := tonWalletID(workchain, networkGlobalID, subwallet)

	var data tonBits
	data.putUint(1, 1)                 // is_signature_allowed
	data.putUint(0, 32)                // seqno
	data.putUint(uint64(walletID), 32) // wallet_id
	data.putBytes(pub)                 // public_key
	data.putUint(0, 1)                 // extensions: empty dict

	// StateInit: split_depth 0, special 0, code ^Cell 1, data ^Cell 1, library 0
	var stateInit tonBits
	stateInit.putUint(0b00110, 5)

	return tonCellHash(stateInit, tonWalletV5R1Code, tonCellHash(data)).hash
}

type tonBits struct {
	buf []byte
	n   int
}

func (b *tonBits) putUint(v uint64, width int) {
	for i := width - 1; i >= 0; i-- {
		if b.n%8 == 0 {
			b.buf = append(b.buf, 0)
		}
		if (v>>uint(i))&1 == 1 {
			b.buf[b.n/8] |= 0x80 >> (b.n % 8)
		}
		b.n++
	}
}

func (b *tonBits) putBytes(p []byte) {
	for _, x := range p {
		b.putUint(uint64(x), 8)
	}
}

type tonCellRef struct {
	hash  [32]byte
	depth uint16
}

// tonCellHash is the representation hash of an ordinary level-0 cell (tvm.pdf 3.1.4–3.1.5).
func tonCellHash(data tonBits, refs ...tonCellRef) tonCellRef {
	repr := make([]byte, 0, 2+len(data.buf)+len(refs)*34)
	repr = append(repr, byte(len(refs)), byte(data.n/8+(data.n+7)/8)) //nolint:gosec

	start := len(repr)
	repr = append(repr, data.buf...)
	if data.n%8 != 0 {
		repr[start+data.n/8] |= 0x80 >> (data.n % 8) // completion tag
	}

	var depth uint16
	for _, r := range refs {
		repr = binary.BigEndian.AppendUint16(repr, r.depth)
		depth = max(depth, r.depth+1)
	}
	for _, r := range refs {
		repr = append(repr, r.hash[:]...)
	}
	return tonCellRef{hash: sha256.Sum256(repr), depth: depth}
}

func crc16XModem(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func mustHex32(s string) [32]byte {
	var h [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic("invalid 32-byte hex: " + s)
	}
	copy(h[:], b)
	return h
}
