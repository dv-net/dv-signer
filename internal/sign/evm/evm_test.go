package evm

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

func enc(t *testing.T, tx *types.Transaction) []byte {
	t.Helper()
	b, err := tx.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// EIP-155 reference example: key 0x4646..46, nonce 9, 20 gwei, 21000 gas,
// to 0x3535..35, 1 ether, chain id 1.
func TestSignEIP155Vector(t *testing.T) {
	to := common.HexToAddress("0x3535353535353535353535353535353535353535")
	tx := types.NewTx(&types.LegacyTx{
		Nonce: 9, GasPrice: big.NewInt(20_000_000_000), Gas: 21000, To: &to,
		Value: new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil),
	})
	p, err := Parse(enc(t, tx), 1)
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != KindNative || p.Destination != to || p.MaxFee.Cmp(big.NewInt(21000*20_000_000_000)) != 0 {
		t.Fatalf("parsed %+v", p)
	}

	key, _ := hex.DecodeString("4646464646464646464646464646464646464646464646464646464646464646")
	signed, hash, from, err := Sign(p, 1, key)
	if err != nil {
		t.Fatal(err)
	}
	want := "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
	if got := hex.EncodeToString(signed); got != want {
		t.Fatalf("signed\n got %s\nwant %s", got, want)
	}
	if from != common.HexToAddress("0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F") {
		t.Fatalf("from %s", from.Hex())
	}
	if hash != "0x33469b22e9f636356c4160a87eb19df52b7412e8eac32a4a55ffe88ea8350788" {
		t.Fatalf("hash %s", hash)
	}
}

func TestParseERC20AndDynamicFee(t *testing.T) {
	token := common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7")
	recipient := common.HexToAddress("0x1111111111111111111111111111111111111111")
	data := append([]byte{}, SelectorTransfer[:]...)
	data = append(data, common.LeftPadBytes(recipient.Bytes(), 32)...)
	data = append(data, common.LeftPadBytes(big.NewInt(1_000_000).Bytes(), 32)...)

	tx := types.NewTx(&types.DynamicFeeTx{
		ChainID: big.NewInt(56), Nonce: 3, GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(5_000_000_000),
		Gas: 60000, To: &token, Value: big.NewInt(0), Data: data,
	})
	p, err := Parse(enc(t, tx), 56)
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != KindERC20Transfer || p.Destination != recipient || p.Token != token || p.Amount.Int64() != 1_000_000 {
		t.Fatalf("parsed %+v", p)
	}

	key, _ := crypto.GenerateKey()
	signed, _, from, err := Sign(p, 56, crypto.FromECDSA(key))
	if err != nil {
		t.Fatal(err)
	}
	var stx types.Transaction
	if err := stx.UnmarshalBinary(signed); err != nil {
		t.Fatal(err)
	}
	sender, err := types.Sender(types.LatestSignerForChainID(big.NewInt(56)), &stx)
	if err != nil || sender != from || from != crypto.PubkeyToAddress(key.PublicKey) {
		t.Fatalf("recovered %s, want %s: %v", sender.Hex(), from.Hex(), err)
	}
	if !bytes.Equal(stx.Data(), data) || stx.Nonce() != 3 {
		t.Fatal("signed tx differs from the parsed one")
	}

	// wrong chain id for a typed tx
	if _, err := Parse(enc(t, tx), 1); !isRule(err, "evm.chain_id") {
		t.Fatalf("chain id mismatch: %v", err)
	}
}

func isRule(err error, rule string) bool {
	var re *RefusedError
	return errors.As(err, &re) && re.Rule == rule
}

func TestParseRefuses(t *testing.T) {
	to := common.HexToAddress("0x2222222222222222222222222222222222222222")
	transfer := func(word []byte) []byte {
		d := append([]byte{}, SelectorTransfer[:]...)
		d = append(d, word...)
		return append(d, make([]byte, 32)...)
	}
	dirty := make([]byte, 32)
	dirty[0] = 1

	cases := map[string]struct {
		tx   *types.Transaction
		rule string
	}{
		"contract creation": {types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), Gas: 1, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1), Data: []byte{1}}), "evm.contract_creation"},
		"approve":           {types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), To: &to, Gas: 1, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1), Data: append([]byte{0x09, 0x5e, 0xa7, 0xb3}, make([]byte, 64)...)}), "evm.call_not_allowed"},
		"short call":        {types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), To: &to, Gas: 1, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1), Data: []byte{1, 2}}), "evm.call_not_allowed"},
		"transfer + value":  {types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), To: &to, Value: big.NewInt(1), Gas: 1, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1), Data: transfer(make([]byte, 32))}), "evm.erc20_value"},
		"transfer dirty to": {types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), To: &to, Gas: 1, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1), Data: transfer(dirty)}), "evm.erc20_malformed"},
		"transfer extra":    {types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), To: &to, Gas: 1, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1), Data: append(transfer(make([]byte, 32)), 0)}), "evm.erc20_malformed"},
		"set code (7702)": {types.NewTx(&types.SetCodeTx{
			ChainID: uint256.NewInt(1), To: to, Gas: 1, GasFeeCap: uint256.NewInt(1), GasTipCap: uint256.NewInt(1), Value: uint256.NewInt(0),
			AuthList: []types.SetCodeAuthorization{{ChainID: *uint256.NewInt(1), Address: to}},
		}), "evm.tx_type"},
	}
	for name, c := range cases {
		if _, err := Parse(enc(t, c.tx), 1); !isRule(err, c.rule) {
			t.Errorf("%s: got %v, want rule %s", name, err, c.rule)
		}
	}
}

func TestParseMalformed(t *testing.T) {
	to := common.HexToAddress("0x2222222222222222222222222222222222222222")
	key, _ := crypto.GenerateKey()
	signed, _ := types.SignNewTx(key, types.LatestSignerForChainID(big.NewInt(1)), &types.DynamicFeeTx{ChainID: big.NewInt(1), To: &to, Gas: 21000, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1)})

	for name, raw := range map[string][]byte{
		"garbage":        {0xde, 0xad},
		"empty":          nil,
		"already signed": enc(t, signed),
		"trailing bytes": append(enc(t, types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), To: &to, Gas: 21000, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1)})), 0),
	} {
		if _, err := Parse(raw, 1); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want ErrMalformed", name, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	to := common.HexToAddress("0x2222222222222222222222222222222222222222")
	seed, _ := types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), To: &to, Gas: 21000, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1)}).MarshalBinary()
	f.Add(seed)
	f.Add([]byte{0xc0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := Parse(raw, 1)
		if err != nil {
			return
		}
		// Anything accepted must be one of the two kinds with a destination and amount.
		if (p.Kind != KindNative && p.Kind != KindERC20Transfer) || p.Amount == nil || p.MaxFee == nil {
			t.Fatalf("accepted an unclassified tx: %+v", p)
		}
	})
}
