// Package tron decodes and signs Tron transactions for the signer.
//
// The signer never signs a hash: it decodes raw_data itself, accepts only
// canonical encodings without unknown fields, exactly one contract under the
// owner permission, and only these contracts:
//
//   - TransferContract (TRX);
//   - TriggerSmartContract with a TRC-20 transfer(address,uint256) and no
//     TRX/TRC-10 value attached;
//   - AccountCreateContract (activation of an address);
//   - DelegateResourceContract without lock and UnDelegateResourceContract
//     (energy and bandwidth only).
//
// Everything else - AccountPermissionUpdateContract above all, which can hand
// the account to another key - is refused.
//
// Signing matches dv-processing: txid = sha256(raw_data), signature is the
// 65-byte go-ethereum crypto.Sign (R || S || V).
package tron

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/ethereum/go-ethereum/crypto"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	tronpb "github.com/dv-net/dv-signer/api/tron"
)

// Kind of an understood transaction.
type Kind int

const (
	KindTRX Kind = iota + 1
	KindTRC20Transfer
	KindAccountCreate
	KindDelegate
	KindUnDelegate
	// KindActivate: activate(address) on the activator contract from the config; the call
	// pays the account creation from the caller's resources.
	KindActivate
)

func (k Kind) String() string {
	switch k {
	case KindTRX:
		return "trx_transfer"
	case KindTRC20Transfer:
		return "trc20_transfer"
	case KindAccountCreate:
		return "account_create"
	case KindDelegate:
		return "delegate_resource"
	case KindUnDelegate:
		return "undelegate_resource"
	case KindActivate:
		return "activate"
	default:
		return "unknown"
	}
}

// Moves value to Destination (TRX, TRC-20); the others only spend fees or resources.
func (k Kind) IsTransfer() bool { return k == KindTRX || k == KindTRC20Transfer }

// Creates the Destination account (AccountCreateContract or the activator contract).
func (k Kind) IsActivation() bool { return k == KindAccountCreate || k == KindActivate }

const (
	addressPrefix = 0x41
	addressLen    = 21
	typeURLPrefix = "type.googleapis.com/protocol."
	// Tron nodes reject expiration more than 24 h after the reference block.
	maxExpiration = 24*time.Hour + time.Minute
)

var selectorTransfer = []byte{0xa9, 0x05, 0x9c, 0xbb}

// activate(address) of the activator contract (dv-processing ActivatorActivateMethodSignature).
var selectorActivate = []byte{0x1c, 0x5a, 0x9d, 0x9c}

// ErrMalformed: not a canonical raw_data of the supported messages.
var ErrMalformed = errors.New("malformed tron raw_data")

// RefusedError is a well-formed transaction the signer does not sign by rule.
type RefusedError struct {
	Rule   string
	Detail string
}

func (e *RefusedError) Error() string { return e.Rule + ": " + e.Detail }

func refuse(rule, format string, args ...any) error {
	return &RefusedError{Rule: rule, Detail: fmt.Sprintf(format, args...)}
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

// Tx is a decoded raw_data.
type Tx struct {
	raw *tronpb.TransactionRaw

	Kind Kind
	// Owner is the sender (21 bytes, 0x41 prefix).
	Owner []byte
	// Destination receives the value (TRX, TRC-20 recipient - not the token
	// contract) or the resources / activation (receiver, account).
	Destination []byte
	// Token is the TRC-20 contract; nil otherwise.
	Token []byte
	// Amount in sun (TRX), token base units (TRC-20) or the delegated balance.
	Amount *big.Int
	// FeeLimit in sun: the most a contract call may burn.
	FeeLimit   int64
	Expiration time.Time
	TxID       [32]byte
}

// Parse decodes serialized raw_data. now bounds the expiration. activator is the
// activator contract (21 bytes) from the config, nil if activation calls are not allowed.
func Parse(raw []byte, now time.Time, activator []byte) (*Tx, error) {
	var pb tronpb.TransactionRaw
	if err := proto.Unmarshal(raw, &pb); err != nil {
		return nil, malformed("%v", err)
	}
	if err := canonical(&pb, raw); err != nil {
		return nil, err
	}

	if len(pb.Auths) != 0 || len(pb.Scripts) != 0 {
		return nil, refuse("tron.auths", "auths and scripts are not allowed")
	}
	if len(pb.Data) != 0 {
		return nil, refuse("tron.memo", "memo (raw_data.data) is not allowed")
	}
	if len(pb.Contract) != 1 {
		return nil, refuse("tron.contract_count", "exactly one contract is allowed, got %d", len(pb.Contract))
	}
	c := pb.Contract[0]
	if c.PermissionId != 0 || len(c.Provider) != 0 || len(c.ContractName) != 0 {
		return nil, refuse("tron.permission", "only the owner permission is allowed")
	}
	if pb.FeeLimit < 0 {
		return nil, malformed("negative fee_limit")
	}

	exp := time.UnixMilli(pb.Expiration)
	if !exp.After(now) {
		return nil, refuse("tron.expired", "expiration %s is in the past", exp.UTC().Format(time.RFC3339))
	}
	if exp.After(now.Add(maxExpiration)) {
		return nil, refuse("tron.expiration_too_far", "expiration %s is more than 24h ahead", exp.UTC().Format(time.RFC3339))
	}

	tx := &Tx{raw: &pb, FeeLimit: pb.FeeLimit, Expiration: exp, TxID: sha256.Sum256(raw)}
	if err := tx.decodeContract(c, activator); err != nil {
		return nil, err
	}
	return tx, nil
}

func (tx *Tx) decodeContract(c *tronpb.Transaction_Contract, activator []byte) error {
	switch c.Type {
	case tronpb.Transaction_Contract_TransferContract:
		var m tronpb.TransferContract
		if err := param(c, "TransferContract", &m); err != nil {
			return err
		}
		if err := checkAddrs(m.OwnerAddress, m.ToAddress); err != nil {
			return err
		}
		if m.Amount <= 0 {
			return malformed("transfer amount must be positive")
		}
		tx.Kind, tx.Owner, tx.Destination, tx.Amount = KindTRX, m.OwnerAddress, m.ToAddress, big.NewInt(m.Amount)

	case tronpb.Transaction_Contract_TriggerSmartContract:
		var m tronpb.TriggerSmartContract
		if err := param(c, "TriggerSmartContract", &m); err != nil {
			return err
		}
		if err := checkAddrs(m.OwnerAddress, m.ContractAddress); err != nil {
			return err
		}
		if m.CallValue != 0 || m.CallTokenValue != 0 || m.TokenId != 0 {
			return refuse("tron.call_value", "contract call must not carry TRX or TRC-10 value")
		}
		d := m.Data
		if activator != nil && bytes.Equal(m.ContractAddress, activator) {
			if len(d) < 4 || !bytes.Equal(d[:4], selectorActivate) {
				return refuse("tron.activator_call_not_allowed", "only activate(address) may be called on the activator contract")
			}
			if len(d) != 36 || !bytes.Equal(d[4:16], make([]byte, 12)) {
				return refuse("tron.activate_malformed", "activate calldata must be 36 bytes with a 20-byte address")
			}
			tx.Kind, tx.Owner = KindActivate, m.OwnerAddress
			tx.Destination = append([]byte{addressPrefix}, d[16:36]...)
			tx.Amount = new(big.Int)
			return nil
		}
		if len(d) < 4 || !bytes.Equal(d[:4], selectorTransfer) {
			sel := d
			if len(sel) > 4 {
				sel = sel[:4]
			}
			return refuse("tron.call_not_allowed", "only TRC-20 transfer is allowed (selector %x)", sel)
		}
		if len(d) != 68 || !bytes.Equal(d[4:16], make([]byte, 12)) {
			return refuse("tron.trc20_malformed", "transfer calldata must be 68 bytes with a 20-byte address")
		}
		tx.Kind, tx.Owner, tx.Token = KindTRC20Transfer, m.OwnerAddress, m.ContractAddress
		tx.Destination = append([]byte{addressPrefix}, d[16:36]...)
		tx.Amount = new(big.Int).SetBytes(d[36:68])

	case tronpb.Transaction_Contract_AccountCreateContract:
		var m tronpb.AccountCreateContract
		if err := param(c, "AccountCreateContract", &m); err != nil {
			return err
		}
		if err := checkAddrs(m.OwnerAddress, m.AccountAddress); err != nil {
			return err
		}
		if m.Type != 0 {
			return refuse("tron.account_type", "only normal accounts may be created")
		}
		tx.Kind, tx.Owner, tx.Destination, tx.Amount = KindAccountCreate, m.OwnerAddress, m.AccountAddress, new(big.Int)

	case tronpb.Transaction_Contract_DelegateResourceContract:
		var m tronpb.DelegateResourceContract
		if err := param(c, "DelegateResourceContract", &m); err != nil {
			return err
		}
		if err := checkAddrs(m.OwnerAddress, m.ReceiverAddress); err != nil {
			return err
		}
		if err := checkResource(m.Resource, m.Balance); err != nil {
			return err
		}
		if m.Lock || m.LockPeriod != 0 {
			return refuse("tron.delegate_lock", "locked delegation is not allowed")
		}
		tx.Kind, tx.Owner, tx.Destination, tx.Amount = KindDelegate, m.OwnerAddress, m.ReceiverAddress, big.NewInt(m.Balance)

	case tronpb.Transaction_Contract_UnDelegateResourceContract:
		var m tronpb.UnDelegateResourceContract
		if err := param(c, "UnDelegateResourceContract", &m); err != nil {
			return err
		}
		if err := checkAddrs(m.OwnerAddress, m.ReceiverAddress); err != nil {
			return err
		}
		if err := checkResource(m.Resource, m.Balance); err != nil {
			return err
		}
		tx.Kind, tx.Owner, tx.Destination, tx.Amount = KindUnDelegate, m.OwnerAddress, m.ReceiverAddress, big.NewInt(m.Balance)

	default:
		return refuse("tron.contract_not_allowed", "contract type %s is not allowed", c.Type)
	}
	return nil
}

// param unpacks the contract parameter into m, checking the type URL and that
// the inner message is canonical too (the outer check copies Any.value verbatim).
func param(c *tronpb.Transaction_Contract, name string, m proto.Message) error {
	if c.Parameter == nil || c.Parameter.TypeUrl != typeURLPrefix+name {
		return malformed("contract parameter must be %s", name)
	}
	if err := proto.Unmarshal(c.Parameter.Value, m); err != nil {
		return malformed("%s: %v", name, err)
	}
	return canonical(m, c.Parameter.Value)
}

// canonical refuses unknown fields anywhere and any encoding other than the
// one Go protobuf produces, so what is checked is exactly what is hashed.
func canonical(m proto.Message, raw []byte) error {
	if hasUnknown(m.ProtoReflect()) {
		return malformed("unknown fields")
	}
	enc, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil || !bytes.Equal(enc, raw) {
		return malformed("non-canonical encoding")
	}
	return nil
}

func hasUnknown(m protoreflect.Message) bool {
	if len(m.GetUnknown()) != 0 {
		return true
	}
	found := false
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() != protoreflect.MessageKind {
			return true
		}
		if fd.IsList() {
			l := v.List()
			for i := range l.Len() {
				if hasUnknown(l.Get(i).Message()) {
					found = true
					return false
				}
			}
			return true
		}
		if hasUnknown(v.Message()) {
			found = true
			return false
		}
		return true
	})
	return found
}

func checkAddrs(addrs ...[]byte) error {
	for _, a := range addrs {
		if len(a) != addressLen || a[0] != addressPrefix {
			return malformed("address must be 21 bytes with prefix 0x41")
		}
	}
	return nil
}

func checkResource(r tronpb.ResourceCode, balance int64) error {
	if r != tronpb.ResourceCode_ENERGY && r != tronpb.ResourceCode_BANDWIDTH {
		return refuse("tron.resource", "only energy and bandwidth are allowed")
	}
	if balance <= 0 {
		return malformed("resource balance must be positive")
	}
	return nil
}

// ParseAddress decodes a base58check Tron address (T...) into 21 bytes.
func ParseAddress(s string) ([]byte, error) {
	payload, version, err := base58.CheckDecode(s)
	if err != nil {
		return nil, fmt.Errorf("tron address %q: %w", s, err)
	}
	a := append([]byte{version}, payload...)
	if err := checkAddrs(a); err != nil {
		return nil, fmt.Errorf("tron address %q: %w", s, err)
	}
	return a, nil
}

// Address formats a 21-byte address as base58check (T...).
func Address(a []byte) string {
	if len(a) != addressLen {
		return ""
	}
	return base58.CheckEncode(a[1:], a[0])
}

// Sign signs the transaction with a 32-byte secp256k1 private key and returns
// the serialized signed Transaction and the txid hex.
func Sign(tx *Tx, privateKey []byte) (signed []byte, txid string, err error) {
	// The ecdsa key is a Go heap object that can not be wiped reliably; the
	// caller zeroes privateKey.
	priv, err := crypto.ToECDSA(privateKey)
	if err != nil {
		return nil, "", fmt.Errorf("private key: %w", err)
	}
	sig, err := crypto.Sign(tx.TxID[:], priv)
	if err != nil {
		return nil, "", fmt.Errorf("sign: %w", err)
	}
	signed, err = proto.MarshalOptions{Deterministic: true}.Marshal(&tronpb.Transaction{RawData: tx.raw, Signature: [][]byte{sig}})
	if err != nil {
		return nil, "", err
	}
	return signed, hex.EncodeToString(tx.TxID[:]), nil
}

// Signer recovers the address that produced a signature over txid (for tests
// and self-checks).
func Signer(txid [32]byte, sig []byte) ([]byte, error) {
	pub, err := crypto.SigToPub(txid[:], sig)
	if err != nil {
		return nil, err
	}
	return append([]byte{addressPrefix}, crypto.PubkeyToAddress(*pub).Bytes()...), nil
}
