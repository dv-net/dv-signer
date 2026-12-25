// Package policy holds TOTP, cold wallet lists and withdrawal approvals.
package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dv-net/mx/logger"
	"google.golang.org/protobuf/types/known/timestamppb"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
	"github.com/dv-net/dv-signer/pkg/attest"
)

// Violation is a final refusal by policy (PermissionDenied + PolicyViolation).
type Violation struct {
	Rule   string
	Detail string
}

func (e *Violation) Error() string { return e.Rule + ": " + e.Detail }

// Deny builds a Violation.
func Deny(rule, format string, args ...any) *Violation {
	return &Violation{Rule: rule, Detail: fmt.Sprintf(format, args...)}
}

var (
	ErrInvalidArgument = errors.New("invalid argument")
	ErrNotEnrolled     = errors.New("TOTP is not enrolled for this key")
	ErrNotConfirmed    = errors.New("TOTP enrollment is not confirmed yet")
	ErrAlreadyEnrolled = errors.New("TOTP is already confirmed; reset it on the signer host (dv-signer admin reset-totp)")
	ErrAlreadyExists   = errors.New("already exists")
)

const (
	secretSize      = 20 // RFC 4226 recommends 160 bits
	maxColdWallets  = 1000
	maxRequestIDLen = 128
)

type Options struct {
	Issuer         string
	MaxFailures    int
	Lockout        time.Duration
	ColdListDelay  time.Duration
	ApprovalTTL    time.Duration
	RefundInterval time.Duration
	Now            func() time.Time
}

type Service struct {
	db    *storage.DB
	vault *vault.Vault
	keys  *keys.Service
	log   logger.Logger
	opts  Options
}

func New(db *storage.DB, v *vault.Vault, k *keys.Service, log logger.Logger, opts Options) *Service {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Service{db: db, vault: v, keys: k, log: log, opts: opts}
}

// ----- records -----

type totpRecord struct {
	Sealed      []byte    `json:"sealed"` // vault.Seal("totp\0<key_id>")
	Confirmed   bool      `json:"confirmed"`
	LastStep    int64     `json:"last_step"`
	Failed      int       `json:"failed"`
	LockedUntil int64     `json:"locked_until"`
	CreatedAt   time.Time `json:"created_at"`
}

type approvalRecord struct {
	Chain       signerv1.Chain `json:"chain"`
	EVMChainID  uint64         `json:"evm_chain_id"`
	FromChain   signerv1.Chain `json:"from_chain"`
	FromType    int32          `json:"from_type"`
	FromSeq     uint32         `json:"from_seq"`
	Destination string         `json:"destination"`
	Token       string         `json:"token"`
	Amount      string         `json:"amount"` // decimal
	ExpiresAt   int64          `json:"expires_at"`
	// Binding identifies the first signed transaction: EVM nonce, Tron txid.
	Binding string `json:"binding,omitempty"`
}

func totpKey(keyID string) string     { return storage.PrefixTOTP + keyID }
func totpContext(keyID string) []byte { return append([]byte("totp\x00"), keyID...) }
func coldKey(keyID string, c signerv1.Chain) string {
	return storage.PrefixPolicy + keyID + "/cold/" + strconv.Itoa(int(c))
}

func approvalKey(keyID, requestID string) string {
	return storage.PrefixApproval + keyID + "/" + requestID
}

func getJSON(tx *storage.Txn, key string, v any) (bool, error) {
	raw, err := tx.Get(key)
	if errors.Is(err, storage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(raw, v)
}

func setJSON(tx *storage.Txn, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Set(key, raw)
}

// ----- TOTP -----

// EnrollTOTP returns the otpauth URI of the pending secret, generating one if
// there is none. A confirmed TOTP is never returned again.
func (s *Service) EnrollTOTP(ctx context.Context, keyID, account string) ([]byte, error) {
	if err := s.keys.Exists(keyID); err != nil {
		return nil, err
	}

	var secret []byte
	defer func() { clear(secret) }()
	var pending bool
	err := s.db.Update(func(tx *storage.Txn) error {
		var rec totpRecord
		found, err := getJSON(tx, totpKey(keyID), &rec)
		if err != nil {
			return err
		}
		if found && rec.Confirmed {
			return ErrAlreadyEnrolled
		}
		if found {
			pending = true
			secret, err = s.vault.Open(totpContext(keyID), rec.Sealed)
			return err
		}
		secret = make([]byte, secretSize)
		if _, err := rand.Read(secret); err != nil {
			return err
		}
		sealed, err := s.vault.Seal(totpContext(keyID), secret)
		if err != nil {
			return err
		}
		return setJSON(tx, totpKey(keyID), totpRecord{Sealed: sealed, CreatedAt: s.opts.Now().UTC()})
	})
	if err != nil {
		return nil, err
	}
	if pending {
		audit.Set(ctx, "totp", "pending_returned", "account_name", account)
	} else {
		audit.Set(ctx, "totp", "enrolled", "account_name", account)
	}
	return otpauthURI(s.opts.Issuer, account, secret), nil
}

// TOTPStatus returns the TOTP state of a key and, while wrong codes lock it,
// the end of the lockout.
func (s *Service) TOTPStatus(keyID string) (signerv1.TOTPState, time.Time, error) {
	if err := s.keys.Exists(keyID); err != nil {
		return signerv1.TOTPState_TOTP_STATE_UNSPECIFIED, time.Time{}, err
	}
	raw, err := s.db.Get(totpKey(keyID))
	if errors.Is(err, storage.ErrNotFound) {
		return signerv1.TOTPState_TOTP_STATE_NONE, time.Time{}, nil
	}
	if err != nil {
		return signerv1.TOTPState_TOTP_STATE_UNSPECIFIED, time.Time{}, err
	}
	var rec totpRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return signerv1.TOTPState_TOTP_STATE_UNSPECIFIED, time.Time{}, fmt.Errorf("decode totp record: %w", err)
	}
	if !rec.Confirmed {
		return signerv1.TOTPState_TOTP_STATE_PENDING, time.Time{}, nil
	}
	var locked time.Time
	if rec.LockedUntil > s.opts.Now().Unix() {
		locked = time.Unix(rec.LockedUntil, 0)
	}
	return signerv1.TOTPState_TOTP_STATE_CONFIRMED, locked, nil
}

// VerifyTOTP checks a code of a confirmed key for an action outside the
// signer. Wrong codes count towards the lockout; a valid code is not consumed.
func (s *Service) VerifyTOTP(ctx context.Context, keyID string, code []byte) error {
	if err := s.keys.Exists(keyID); err != nil {
		return err
	}
	return s.checkCode(ctx, keyID, code, true, false, nil)
}

// ConfirmTOTP confirms enrollment with the first valid code.
func (s *Service) ConfirmTOTP(ctx context.Context, keyID string, code []byte) error {
	return s.withCode(ctx, keyID, code, false, func(tx *storage.Txn, rec *totpRecord) error {
		rec.Confirmed = true
		return nil
	})
}

// ResetTOTP deletes the TOTP of a key (admin, signer host only).
func (s *Service) ResetTOTP(ctx context.Context, keyID string) error {
	if err := s.keys.Exists(keyID); err != nil {
		return err
	}
	audit.Set(ctx, "totp", "reset")
	return s.db.Update(func(tx *storage.Txn) error { return tx.Delete(totpKey(keyID)) })
}

// withCode verifies a TOTP code, consumes its time step and, if it is valid,
// runs fn in the same transaction. Failure counters are persisted even when the
// code is wrong (the transaction commits the counter; the outcome is returned afterwards).
func (s *Service) withCode(ctx context.Context, keyID string, code []byte, requireConfirmed bool, fn func(tx *storage.Txn, rec *totpRecord) error) error {
	return s.checkCode(ctx, keyID, code, requireConfirmed, true, fn)
}

// checkCode verifies a code; with consume a valid code's time step can not be
// used again and fn runs in the same transaction.
func (s *Service) checkCode(ctx context.Context, keyID string, code []byte, requireConfirmed, consume bool, fn func(tx *storage.Txn, rec *totpRecord) error) error {
	if !validCodeFormat(code) {
		return fmt.Errorf("%w: totp_code must be 6 digits", ErrInvalidArgument)
	}
	var outcome error
	err := s.db.Update(func(tx *storage.Txn) error {
		var rec totpRecord
		found, err := getJSON(tx, totpKey(keyID), &rec)
		if err != nil {
			return err
		}
		if !found {
			outcome = ErrNotEnrolled
			return nil
		}
		if requireConfirmed && !rec.Confirmed {
			outcome = ErrNotConfirmed
			return nil
		}
		now := s.opts.Now()
		if rec.LockedUntil > now.Unix() {
			outcome = Deny("totp.locked", "too many wrong codes, locked until %s", time.Unix(rec.LockedUntil, 0).UTC().Format(time.RFC3339))
			return nil
		}

		secret, err := s.vault.Open(totpContext(keyID), rec.Sealed)
		if err != nil {
			return err
		}
		step, ok := matchTOTP(secret, code, now)
		clear(secret)

		switch {
		case !ok:
			rec.Failed++
			if rec.Failed >= s.opts.MaxFailures {
				rec.Failed, rec.LockedUntil = 0, now.Add(s.opts.Lockout).Unix()
			}
			outcome = Deny("totp.invalid", "wrong code")
			s.log.Warnw("totp rejected", "key_id", keyID, "reason", "wrong code")
			return setJSON(tx, totpKey(keyID), rec)
		case consume && step <= rec.LastStep:
			outcome = Deny("totp.replayed", "this code was already used")
			s.log.Warnw("totp rejected", "key_id", keyID, "reason", "replayed step")
			return nil
		}

		if consume {
			rec.LastStep = step
		}
		rec.Failed, rec.LockedUntil = 0, 0
		if fn != nil {
			if err := fn(tx, &rec); err != nil {
				return err
			}
		}
		return setJSON(tx, totpKey(keyID), rec)
	})
	if err != nil {
		return err
	}
	audit.Set(ctx, "totp", totpOutcome(outcome))
	return outcome
}

func totpOutcome(err error) string {
	var v *Violation
	switch {
	case err == nil:
		return "accepted"
	case errors.Is(err, ErrNotEnrolled):
		return "not_enrolled"
	case errors.Is(err, ErrNotConfirmed):
		return "not_confirmed"
	case errors.As(err, &v):
		return v.Rule
	default:
		return "error"
	}
}

// ----- cold wallet lists -----

// AttestColdWallets replaces the cold wallet list of one chain after a valid
// TOTP code and returns it signed by the identity key.
func (s *Service) AttestColdWallets(ctx context.Context, keyID string, chain signerv1.Chain, addresses []string, code []byte) (*signerv1.ColdWalletList, error) {
	lists, err := s.AttestColdWalletsBatch(ctx, keyID, []*signerv1.ColdWallets{{Chain: chain, Addresses: addresses}}, code)
	if err != nil {
		return nil, err
	}
	return lists[0], nil
}

// AttestColdWalletsBatch replaces the cold wallet lists of several chains
// after one valid TOTP code: the code is consumed once, all lists or none are
// changed. The lists are returned signed, in the order of the request.
func (s *Service) AttestColdWalletsBatch(ctx context.Context, keyID string, items []*signerv1.ColdWallets, code []byte) ([]*signerv1.ColdWalletList, error) {
	if err := s.keys.Exists(keyID); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: no cold wallet lists", ErrInvalidArgument)
	}
	norms := make([][]string, len(items))
	seen := make(map[signerv1.Chain]struct{}, len(items))
	for i, it := range items {
		if it == nil {
			return nil, fmt.Errorf("%w: empty cold wallet list item", ErrInvalidArgument)
		}
		if _, dup := seen[it.Chain]; dup {
			return nil, fmt.Errorf("%w: chain %s is given twice", ErrInvalidArgument, it.Chain)
		}
		seen[it.Chain] = struct{}{}
		norm, err := s.normalizeColdList(it.Chain, it.Addresses)
		if err != nil {
			return nil, err
		}
		norms[i] = norm
	}
	// Several lists may only shrink: one intercepted code must not add a
	// destination to every chain at once. Checked before the code is consumed.
	var expected []uint64
	if len(items) > 1 {
		expected = make([]uint64, len(items))
		for i, it := range items {
			v, err := s.checkShrinks(keyID, it, norms[i])
			if err != nil {
				return nil, err
			}
			expected[i] = v
		}
	}

	var lists []*signerv1.ColdWalletList
	err := s.withCode(ctx, keyID, code, true, func(tx *storage.Txn, _ *totpRecord) error {
		lists = make([]*signerv1.ColdWalletList, 0, len(items))
		activeFrom := s.opts.Now().Add(s.opts.ColdListDelay).Unix()
		for i, it := range items {
			var version uint64
			if raw, err := tx.Get(coldKey(keyID, it.Chain)); err == nil {
				if version, err = strconv.ParseUint(string(raw), 10, 64); err != nil {
					return err
				}
			} else if !errors.Is(err, storage.ErrNotFound) {
				return err
			}
			if expected != nil && version != expected[i] {
				// attested concurrently after the check: the subset was checked against an old list
				return Deny("cold_list.stale_version", "the %s list changed meanwhile (version %d), retry", it.Chain, version)
			}
			version++

			list, err := s.signColdList(keyID, it.Chain, version, activeFrom, norms[i])
			if err != nil {
				return err
			}
			if err := tx.Set(coldKey(keyID, it.Chain), []byte(strconv.FormatUint(version, 10))); err != nil {
				return err
			}
			lists = append(lists, list)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	chains := make([]string, len(lists))
	versions := make([]string, len(lists))
	addresses := make([]string, len(lists))
	for i, l := range lists {
		chains[i] = l.Chain.String()
		versions[i] = strconv.FormatUint(l.Version, 10)
		addresses[i] = strings.Join(norms[i], ",")
		s.log.Infow("cold wallet list attested", "key_id", keyID, "chain", l.Chain.String(), "version", l.Version, "addresses", len(norms[i]))
	}
	if len(lists) == 1 {
		audit.Set(ctx, "cold_list_version", versions[0], "cold_addresses", addresses[0])
	} else {
		// one value per list, in the order of cold_chains
		audit.Set(ctx, "cold_chains", strings.Join(chains, ";"), "cold_list_version", strings.Join(versions, ";"),
			"cold_addresses", strings.Join(addresses, ";"))
	}
	audit.Set(ctx, "cold_active_from", time.Unix(lists[0].ActiveFrom, 0).UTC().Format(time.RFC3339))
	return lists, nil
}

// checkShrinks checks that the new list norm of a batch item removes addresses
// only: item.Current must be the current list of the chain signed by this
// signer, and norm a subset of it. Returns the current version (0: none).
func (s *Service) checkShrinks(keyID string, item *signerv1.ColdWallets, norm []string) (uint64, error) {
	raw, err := s.db.Get(coldKey(keyID, item.Chain))
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return 0, err
	}
	var current uint64
	if err == nil {
		if current, err = strconv.ParseUint(string(raw), 10, 64); err != nil {
			return 0, err
		}
	}

	cur := item.Current
	if cur == nil {
		if current != 0 {
			return 0, Deny("cold_list.batch_current", "a batch of several lists needs the current %s list (version %d)", item.Chain, current)
		}
		if len(norm) > 0 {
			return 0, Deny("cold_list.batch_adds", "a batch of several lists may only remove addresses: %s has no list yet; add with a code per chain", item.Chain)
		}
		return 0, nil
	}
	if cur.KeyId != keyID || cur.Chain != item.Chain {
		return 0, Deny("cold_list.batch_current", "the current list of %s belongs to another key or chain", item.Chain)
	}
	identity, err := s.vault.IdentityPublic()
	if err != nil {
		return 0, err
	}
	msg, err := attest.ColdWalletList{KeyID: cur.KeyId, Chain: uint32(cur.Chain), Version: cur.Version, ActiveFrom: cur.ActiveFrom, Addresses: cur.Addresses}.Message() //nolint:gosec // enum
	if err != nil {
		return 0, Deny("cold_list.batch_current", "the current list of %s: %v", item.Chain, err)
	}
	if err := attest.Verify(identity, msg, cur.Signature); err != nil {
		return 0, Deny("cold_list.batch_current", "the current list of %s is not signed by this signer", item.Chain)
	}
	if cur.Version != current {
		return 0, Deny("cold_list.stale_version", "the current list of %s has version %d, current %d", item.Chain, cur.Version, current)
	}
	have := make(map[string]struct{}, len(cur.Addresses))
	for _, a := range cur.Addresses {
		have[a] = struct{}{}
	}
	for _, a := range norm {
		if _, ok := have[a]; !ok {
			return 0, Deny("cold_list.batch_adds", "a batch of several lists may only remove addresses: %s is not on the %s list; add with a code per chain", a, item.Chain)
		}
	}
	return current, nil
}

// normalizeColdList returns the canonical, sorted, unique addresses of a list.
func (s *Service) normalizeColdList(chain signerv1.Chain, addresses []string) ([]string, error) {
	if !s.keys.Enabled(chain) {
		return nil, fmt.Errorf("%w: chain %s is not enabled", ErrInvalidArgument, chain)
	}
	if len(addresses) > maxColdWallets {
		return nil, fmt.Errorf("%w: at most %d cold wallets per chain", ErrInvalidArgument, maxColdWallets)
	}
	norm := make([]string, 0, len(addresses))
	for _, a := range addresses {
		n, err := NormalizeAddress(chain, s.keys.Network(), a)
		if err != nil {
			return nil, err
		}
		norm = append(norm, n)
	}
	slices.Sort(norm)
	return slices.Compact(norm), nil
}

// CheckColdList verifies a cold wallet list presented with a sign request and
// that destination (canonical form) is on it.
func (s *Service) CheckColdList(ctx context.Context, keyID string, chain signerv1.Chain, cl *signerv1.ColdWalletList, destination string) error {
	audit.Set(ctx, "cold_list_version", strconv.FormatUint(cl.Version, 10))
	if cl.KeyId != keyID || cl.Chain != chain {
		return Deny("cold_list.wrong_key", "the list belongs to another key or chain")
	}
	identity, err := s.vault.IdentityPublic()
	if err != nil {
		return err
	}
	msg, err := attest.ColdWalletList{KeyID: cl.KeyId, Chain: uint32(cl.Chain), Version: cl.Version, ActiveFrom: cl.ActiveFrom, Addresses: cl.Addresses}.Message() //nolint:gosec // enum
	if err != nil {
		return Deny("cold_list.invalid", "%v", err)
	}
	if err := attest.Verify(identity, msg, cl.Signature); err != nil {
		return Deny("cold_list.invalid_signature", "the list is not signed by this signer")
	}

	raw, err := s.db.Get(coldKey(keyID, chain))
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	if current, _ := strconv.ParseUint(string(raw), 10, 64); current != cl.Version {
		return Deny("cold_list.stale_version", "list version %d, current %d", cl.Version, current)
	}
	if now := s.opts.Now().Unix(); now < cl.ActiveFrom {
		return Deny("cold_list.not_active", "the list becomes active at %s", time.Unix(cl.ActiveFrom, 0).UTC().Format(time.RFC3339))
	}
	if _, ok := slices.BinarySearch(cl.Addresses, destination); !ok {
		return Deny("cold_list.destination_not_listed", "%s is not a cold wallet of the owner", destination)
	}
	return nil
}

// ----- withdrawal approvals -----

// ApproveWithdrawal records one TOTP-approved transfer. A repeat with the same
// request id and parameters returns the existing approval without a code.
func (s *Service) ApproveWithdrawal(ctx context.Context, req *signerv1.ApproveWithdrawalRequest) (*timestamppb.Timestamp, error) {
	rec, err := s.approvalFromRequest(req)
	if err != nil {
		return nil, err
	}

	var expires int64
	var existing bool
	err = s.db.Update(func(tx *storage.Txn) error {
		var prev approvalRecord
		found, err := getJSON(tx, approvalKey(req.KeyId, req.RequestId), &prev)
		if err != nil || !found {
			return err
		}
		cmp := prev
		cmp.ExpiresAt, cmp.Binding = 0, ""
		if cmp != *rec {
			return fmt.Errorf("%w: request_id %q was approved with other parameters", ErrAlreadyExists, req.RequestId)
		}
		expires, existing = prev.ExpiresAt, true
		return nil
	})
	if err != nil {
		return nil, err
	}
	audit.Set(ctx, "approved_destination", rec.Destination, "approved_token", rec.Token, "approved_amount", rec.Amount,
		"from_sequence", strconv.FormatUint(uint64(rec.FromSeq), 10))
	if existing {
		audit.Set(ctx, "result", "idempotent_repeat", "approval_expires_at", time.Unix(expires, 0).UTC().Format(time.RFC3339))
		return timestamppb.New(time.Unix(expires, 0)), nil
	}

	rec.ExpiresAt = s.opts.Now().Add(s.opts.ApprovalTTL).Unix()
	err = s.withCode(ctx, req.KeyId, req.TotpCode, true, func(tx *storage.Txn, _ *totpRecord) error {
		return setJSON(tx, approvalKey(req.KeyId, req.RequestId), rec)
	})
	if err != nil {
		return nil, err
	}
	audit.Set(ctx, "result", "approved", "approval_expires_at", time.Unix(rec.ExpiresAt, 0).UTC().Format(time.RFC3339))
	s.log.Infow("withdrawal approved", "key_id", req.KeyId, "request_id", req.RequestId, "chain", req.Chain.String(),
		"evm_chain_id", req.EvmChainId, "destination", rec.Destination, "token", rec.Token, "amount", rec.Amount)
	return timestamppb.New(time.Unix(rec.ExpiresAt, 0)), nil
}

func (s *Service) approvalFromRequest(req *signerv1.ApproveWithdrawalRequest) (*approvalRecord, error) {
	if err := s.keys.Exists(req.KeyId); err != nil {
		return nil, err
	}
	if l := len(req.RequestId); l == 0 || l > maxRequestIDLen {
		return nil, fmt.Errorf("%w: request_id must be 1..%d bytes", ErrInvalidArgument, maxRequestIDLen)
	}
	if err := s.keys.ValidateDerivation(req.From); err != nil {
		return nil, fmt.Errorf("%w: from: %v", ErrInvalidArgument, err)
	}
	if req.From.Chain != req.Chain {
		return nil, fmt.Errorf("%w: from.chain must equal chain", ErrInvalidArgument)
	}
	if req.Chain == signerv1.Chain_CHAIN_EVM {
		if !s.keys.EVMChainEnabled(req.EvmChainId) {
			return nil, fmt.Errorf("%w: evm_chain_id %d is not enabled", ErrInvalidArgument, req.EvmChainId)
		}
	} else if req.EvmChainId != 0 {
		return nil, fmt.Errorf("%w: evm_chain_id must be 0 for %s", ErrInvalidArgument, req.Chain)
	}
	dest, err := NormalizeAddress(req.Chain, s.keys.Network(), req.Destination)
	if err != nil {
		return nil, err
	}
	token := ""
	if req.Token != "" {
		if req.Chain != signerv1.Chain_CHAIN_EVM && req.Chain != signerv1.Chain_CHAIN_TRON && req.Chain != signerv1.Chain_CHAIN_TON {
			return nil, fmt.Errorf("%w: %s has no tokens", ErrInvalidArgument, req.Chain)
		}
		if token, err = NormalizeAddress(req.Chain, s.keys.Network(), req.Token); err != nil {
			return nil, fmt.Errorf("token: %w", err)
		}
	}
	if len(req.Amount) == 0 || len(req.Amount) > 32 {
		return nil, fmt.Errorf("%w: amount must be 1..32 bytes", ErrInvalidArgument)
	}
	amount := new(big.Int).SetBytes(req.Amount)
	if amount.Sign() == 0 {
		return nil, fmt.Errorf("%w: amount must be positive", ErrInvalidArgument)
	}
	return &approvalRecord{
		Chain: req.Chain, EVMChainID: req.EvmChainId,
		FromChain: req.From.Chain, FromType: int32(req.From.AddressType), FromSeq: req.From.Sequence,
		Destination: dest, Token: token, Amount: amount.String(),
	}, nil
}

// Withdrawal is what a decoded transaction does, matched against an approval.
type Withdrawal struct {
	Chain       signerv1.Chain
	EVMChainID  uint64
	FromType    signerv1.AddressType // unspecified for single-type chains
	FromSeq     uint32
	Destination string // canonical
	Token       string // canonical, empty for native
	Amount      *big.Int
	// Binding is what identifies the transaction across re-signing: the EVM
	// nonce (a fee bump keeps it), the Tron txid, the TON wallet seqno. One approval, one binding.
	Binding string
}

// UseApproval checks that an approval for requestID covers w and binds it to
// w.Binding on first use. Later signatures are allowed only for the same binding.
func (s *Service) UseApproval(ctx context.Context, keyID, requestID string, w Withdrawal) error {
	if requestID == "" {
		return Deny("withdrawal.not_approved", "transfer to an external address needs an approved withdrawal")
	}
	var outcome error
	err := s.db.Update(func(tx *storage.Txn) error {
		var rec approvalRecord
		found, err := getJSON(tx, approvalKey(keyID, requestID), &rec)
		if err != nil {
			return err
		}
		switch {
		case !found:
			outcome = Deny("withdrawal.not_approved", "no approved withdrawal for request %q", requestID)
		case s.opts.Now().Unix() >= rec.ExpiresAt:
			outcome = Deny("withdrawal.expired", "the approval of request %q has expired", requestID)
		case rec.Chain != w.Chain || rec.EVMChainID != w.EVMChainID || rec.FromSeq != w.FromSeq || rec.FromType != int32(w.FromType) ||
			rec.Destination != w.Destination || rec.Token != w.Token || !withinAmount(rec.Amount, w.Amount):
			outcome = Deny("withdrawal.mismatch", "the transaction differs from the approved withdrawal")
		case rec.Binding != "" && rec.Binding != w.Binding:
			outcome = Deny("withdrawal.already_used", "the approval was already used for another transaction")
		}
		if outcome != nil {
			return nil
		}
		if rec.Binding != "" {
			audit.Set(ctx, "approval", "reused_same_transaction")
			return nil
		}
		audit.Set(ctx, "approval", "used", "approval_binding", w.Binding)
		rec.Binding = w.Binding
		return setJSON(tx, approvalKey(keyID, requestID), rec)
	})
	if err != nil {
		return err
	}
	return outcome
}

// withinAmount tells whether the transaction amount does not exceed the approved
// one: a native coin refund pays the fee from the amount.
func withinAmount(approved string, amount *big.Int) bool {
	a, ok := new(big.Int).SetString(approved, 10)
	return ok && amount != nil && amount.Sign() >= 0 && amount.Cmp(a) <= 0
}

// ----- DEK rotation -----

// Reencrypt re-seals TOTP secrets for vault.RotateDEK.
func Reencrypt(tx *storage.Txn, rewrap vault.Rewrap) (int, error) {
	type update struct {
		key string
		raw []byte
	}
	var updates []update
	if err := tx.Scan(storage.PrefixTOTP, func(k string, v []byte) error {
		var r totpRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("decode %s: %w", k, err)
		}
		sealed, err := rewrap(totpContext(k[len(storage.PrefixTOTP):]), r.Sealed)
		if err != nil {
			return fmt.Errorf("re-seal %s: %w", k, err)
		}
		r.Sealed = sealed
		raw, err := json.Marshal(&r)
		if err != nil {
			return err
		}
		updates = append(updates, update{k, raw})
		return nil
	}); err != nil {
		return 0, err
	}
	for _, u := range updates {
		if err := tx.Set(u.key, u.raw); err != nil {
			return 0, err
		}
	}
	return len(updates), nil
}

func hexAddr(b []byte) string { return "0x" + hex.EncodeToString(b) }
