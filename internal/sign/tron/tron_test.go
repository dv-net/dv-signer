package tron

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	tronpb "github.com/dv-net/dv-signer/api/tron"
	"github.com/dv-net/dv-signer/internal/derive"
)

const abandon = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// testdata/golden.json: transactions signed by dv-processing walletsdk
// (cmd/goldentron, branch chore/golden-vectors) with "abandon ... about" keys.
type golden struct {
	Name      string `json:"name"`
	Sequence  uint32 `json:"sequence"`
	From      string `json:"from"`
	RawData   string `json:"raw_data"`
	SignedTx  string `json:"signed_tx"`
	TxID      string `json:"txid"`
	Signature string `json:"signature"`
}

var goldenNow = time.UnixMilli(1_800_000_000_000)

func TestGoldenParity(t *testing.T) {
	data, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []golden
	if err := json.Unmarshal(data, &vs); err != nil {
		t.Fatal(err)
	}
	seed, _ := derive.Seed([]byte(abandon), nil)
	kinds := map[string]Kind{
		"trx_transfer_to_owned": KindTRX, "trx_payout_external": KindTRX, "trc20_transfer": KindTRC20Transfer,
		"account_create": KindAccountCreate, "delegate_energy": KindDelegate, "undelegate_energy": KindUnDelegate,
	}

	for _, v := range vs {
		raw, _ := hex.DecodeString(v.RawData)
		tx, err := Parse(raw, goldenNow, nil)
		if err != nil {
			t.Fatalf("%s: parse: %v", v.Name, err)
		}
		if tx.Kind != kinds[v.Name] {
			t.Errorf("%s: kind %s", v.Name, tx.Kind)
		}
		if Address(tx.Owner) != v.From {
			t.Errorf("%s: owner %s, want %s", v.Name, Address(tx.Owner), v.From)
		}

		k, err := derive.DeriveKey(seed, derive.Path{Chain: derive.ChainTron}, v.Sequence)
		if err != nil {
			t.Fatal(err)
		}
		signed, txid, err := Sign(tx, k.Private)
		if err != nil {
			t.Fatal(err)
		}
		if txid != v.TxID {
			t.Errorf("%s: txid %s, want %s", v.Name, txid, v.TxID)
		}
		if got := hex.EncodeToString(signed); got != v.SignedTx {
			t.Errorf("%s: signed tx differs from walletsdk\n got %s\nwant %s", v.Name, got, v.SignedTx)
		}
		sig, _ := hex.DecodeString(v.Signature)
		if who, err := Signer(tx.TxID, sig); err != nil || Address(who) != v.From {
			t.Errorf("%s: signature recovers %s: %v", v.Name, Address(who), err)
		}
	}
}

func addr(b byte) []byte {
	a := make([]byte, 21)
	a[0] = 0x41
	for i := 1; i < 21; i++ {
		a[i] = b
	}
	return a
}

func build(t *testing.T, mutate func(r *tronpb.TransactionRaw), contracts ...*tronpb.Transaction_Contract) []byte {
	t.Helper()
	r := &tronpb.TransactionRaw{
		RefBlockBytes: []byte{1, 2}, RefBlockHash: []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Expiration: goldenNow.Add(time.Minute).UnixMilli(), Timestamp: goldenNow.UnixMilli(),
		Contract: contracts,
	}
	if mutate != nil {
		mutate(r)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func contract(t *testing.T, typ tronpb.Transaction_Contract_ContractType, m proto.Message) *tronpb.Transaction_Contract {
	t.Helper()
	a, err := anypb.New(m)
	if err != nil {
		t.Fatal(err)
	}
	return &tronpb.Transaction_Contract{Type: typ, Parameter: a}
}

func isRule(err error, rule string) bool {
	var re *RefusedError
	return errors.As(err, &re) && re.Rule == rule
}

func TestRefuses(t *testing.T) {
	transfer := contract(t, tronpb.Transaction_Contract_TransferContract, &tronpb.TransferContract{OwnerAddress: addr(1), ToAddress: addr(2), Amount: 1})
	approve := append([]byte{0x09, 0x5e, 0xa7, 0xb3}, make([]byte, 64)...)
	trc20 := func(m *tronpb.TriggerSmartContract) *tronpb.Transaction_Contract {
		return contract(t, tronpb.Transaction_Contract_TriggerSmartContract, m)
	}
	transferData := append([]byte{0xa9, 0x05, 0x9c, 0xbb}, make([]byte, 64)...)
	perm := contract(t, tronpb.Transaction_Contract_AccountPermissionUpdateContract, &tronpb.TransferContract{OwnerAddress: addr(1)})
	perm.Parameter.TypeUrl = "type.googleapis.com/protocol.AccountPermissionUpdateContract"

	cases := map[string]struct {
		raw  []byte
		rule string
	}{
		"permission update":     {build(t, nil, perm), "tron.contract_not_allowed"},
		"two contracts":         {build(t, nil, transfer, transfer), "tron.contract_count"},
		"memo":                  {build(t, func(r *tronpb.TransactionRaw) { r.Data = []byte("hi") }, transfer), "tron.memo"},
		"auths":                 {build(t, func(r *tronpb.TransactionRaw) { r.Auths = [][]byte{{1}} }, transfer), "tron.auths"},
		"expired":               {build(t, func(r *tronpb.TransactionRaw) { r.Expiration = goldenNow.UnixMilli() }, transfer), "tron.expired"},
		"expiration far ahead":  {build(t, func(r *tronpb.TransactionRaw) { r.Expiration = goldenNow.Add(48 * time.Hour).UnixMilli() }, transfer), "tron.expiration_too_far"},
		"non-owner permission":  {build(t, func(r *tronpb.TransactionRaw) { r.Contract[0].PermissionId = 2 }, proto.Clone(transfer).(*tronpb.Transaction_Contract)), "tron.permission"},
		"trc20 approve":         {build(t, nil, trc20(&tronpb.TriggerSmartContract{OwnerAddress: addr(1), ContractAddress: addr(3), Data: approve})), "tron.call_not_allowed"},
		"trc20 with call value": {build(t, nil, trc20(&tronpb.TriggerSmartContract{OwnerAddress: addr(1), ContractAddress: addr(3), Data: transferData, CallValue: 1})), "tron.call_value"},
		"trc20 short":           {build(t, nil, trc20(&tronpb.TriggerSmartContract{OwnerAddress: addr(1), ContractAddress: addr(3), Data: transferData[:40]})), "tron.trc20_malformed"},
		"locked delegation": {build(t, nil, contract(t, tronpb.Transaction_Contract_DelegateResourceContract,
			&tronpb.DelegateResourceContract{OwnerAddress: addr(1), ReceiverAddress: addr(2), Resource: tronpb.ResourceCode_ENERGY, Balance: 1, Lock: true})), "tron.delegate_lock"},
		"tron power": {build(t, nil, contract(t, tronpb.Transaction_Contract_DelegateResourceContract,
			&tronpb.DelegateResourceContract{OwnerAddress: addr(1), ReceiverAddress: addr(2), Resource: tronpb.ResourceCode_TRON_POWER, Balance: 1})), "tron.resource"},
	}
	for name, c := range cases {
		if _, err := Parse(c.raw, goldenNow, nil); !isRule(err, c.rule) {
			t.Errorf("%s: got %v, want rule %s", name, err, c.rule)
		}
	}
}

func TestMalformed(t *testing.T) {
	ok := build(t, nil, contract(t, tronpb.Transaction_Contract_TransferContract, &tronpb.TransferContract{OwnerAddress: addr(1), ToAddress: addr(2), Amount: 1}))
	wrongURL := contract(t, tronpb.Transaction_Contract_TransferContract, &tronpb.TransferContract{OwnerAddress: addr(1), ToAddress: addr(2), Amount: 1})
	wrongURL.Parameter.TypeUrl = "type.googleapis.com/protocol.TriggerSmartContract"
	badAddr := contract(t, tronpb.Transaction_Contract_TransferContract, &tronpb.TransferContract{OwnerAddress: addr(1)[:20], ToAddress: addr(2), Amount: 1})

	for name, raw := range map[string][]byte{
		"garbage":           {0xff, 0xff},
		"unknown top field": append(append([]byte{}, ok...), 0xa8, 0x01, 0x01), // field 21 varint
		"duplicate field":   append(append([]byte{}, ok...), 0x40, 0x01),       // expiration again: non-canonical
		"wrong type url":    build(t, nil, wrongURL),
		"short address":     build(t, nil, badAddr),
	} {
		if _, err := Parse(raw, goldenNow, nil); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want ErrMalformed", name, err)
		}
	}
	if _, err := Parse(ok, goldenNow, nil); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestActivator(t *testing.T) {
	activator := addr(9)
	call := func(contract []byte, data []byte) []byte {
		return build(t, nil, contract2(t, &tronpb.TriggerSmartContract{OwnerAddress: addr(1), ContractAddress: contract, Data: data}))
	}
	activate := append([]byte{0x1c, 0x5a, 0x9d, 0x9c}, append(make([]byte, 12), addr(2)[1:]...)...)

	tx, err := Parse(call(activator, activate), goldenNow, activator)
	if err != nil {
		t.Fatal(err)
	}
	if tx.Kind != KindActivate || Address(tx.Destination) != Address(addr(2)) || Address(tx.Owner) != Address(addr(1)) || tx.Amount.Sign() != 0 || tx.Token != nil {
		t.Fatalf("activate: %+v", tx)
	}

	transferData := append([]byte{0xa9, 0x05, 0x9c, 0xbb}, make([]byte, 64)...)
	cases := map[string]struct {
		raw       []byte
		activator []byte
		rule      string
	}{
		"no activator configured":      {call(activator, activate), nil, "tron.call_not_allowed"},
		"activate on another contract": {call(addr(8), activate), activator, "tron.call_not_allowed"},
		"transfer on the activator":    {call(activator, transferData), activator, "tron.activator_call_not_allowed"},
		"activate too long":            {call(activator, append(append([]byte{}, activate...), 0)), activator, "tron.activate_malformed"},
		"activate dirty padding":       {call(activator, append([]byte{0x1c, 0x5a, 0x9d, 0x9c, 1}, activate[5:]...)), activator, "tron.activate_malformed"},
		"activate with call value": {build(t, nil, contract2(t, &tronpb.TriggerSmartContract{
			OwnerAddress: addr(1), ContractAddress: activator, Data: activate, CallValue: 1,
		})), activator, "tron.call_value"},
	}
	for name, c := range cases {
		if _, err := Parse(c.raw, goldenNow, c.activator); !isRule(err, c.rule) {
			t.Errorf("%s: got %v, want rule %s", name, err, c.rule)
		}
	}
}

func contract2(t *testing.T, m *tronpb.TriggerSmartContract) *tronpb.Transaction_Contract {
	t.Helper()
	return contract(t, tronpb.Transaction_Contract_TriggerSmartContract, m)
}

func TestParseAddress(t *testing.T) {
	a, err := ParseAddress("TQuCVz7ZXMwcuT2ERcBYCZzLeNAZofcTgY")
	if err != nil || Address(a) != "TQuCVz7ZXMwcuT2ERcBYCZzLeNAZofcTgY" {
		t.Fatalf("got %x, %v", a, err)
	}
	for _, bad := range []string{"", "TQuCVz7ZXMwcuT2ERcBYCZzLeNAZofcTgZ", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"} {
		if _, err := ParseAddress(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func FuzzParse(f *testing.F) {
	data, _ := os.ReadFile("testdata/golden.json")
	var vs []golden
	_ = json.Unmarshal(data, &vs)
	for _, v := range vs {
		raw, _ := hex.DecodeString(v.RawData)
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		tx, err := Parse(raw, goldenNow, addr(9))
		if err != nil {
			return
		}
		if tx.Kind == 0 || len(tx.Owner) != 21 || len(tx.Destination) != 21 || tx.Amount == nil {
			t.Fatalf("accepted an unclassified tx: %+v", tx)
		}
	})
}
