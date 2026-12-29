// Package sign decides whether a transaction may be signed and signs it.
// The transaction is decoded by the signer (internal/sign/evm, ...).
package sign

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dv-net/mx/logger"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/derive"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/sign/btclike"
	"github.com/dv-net/dv-signer/internal/sign/evm"
	"github.com/dv-net/dv-signer/internal/sign/ton"
	"github.com/dv-net/dv-signer/internal/sign/tron"
)

// PolicyError is a final refusal: processing must not retry.
type PolicyError = policy.Violation

func deny(rule, format string, args ...any) *PolicyError { return policy.Deny(rule, format, args...) }

// ErrInvalidArgument: the request itself is malformed.
var ErrInvalidArgument = errors.New("invalid argument")

type Options struct {
	EVMChainIDs []uint64
	// EVMMaxFee: chain id -> max gas*fee per tx in wei.
	EVMMaxFee map[uint64]*big.Int
	// BTCLikeMaxFee: chain -> max fee in satoshi.
	BTCLikeMaxFee map[signerv1.Chain]uint64
	// TronMaxFeeLimit: max raw_data.fee_limit in sun.
	TronMaxFeeLimit int64
	// TronActivator: the activator contract (21 bytes) whose activate(address) may be
	// signed; nil: activation calls are refused.
	TronActivator []byte
	// TONMaxAttached: max nanograms attached to a jetton transfer for fees; nil: no cap.
	TONMaxAttached *big.Int
	// ProcessingPayout allows transfers from the processing wallet to any address
	// and Tron activation of any account from it without TOTP.
	ProcessingPayout bool
	// RefundWithoutTOTP allows refunds without TOTP. BTC-like ones are proven by the source
	// transaction. EVM, Tron and TON ones are rate limited: the signer can not prove who
	// sent the deposit there, so any address and amount pass.
	RefundWithoutTOTP bool
	Now               func() time.Time
}

type Service struct {
	keys   *keys.Service
	policy *policy.Service
	log    logger.Logger
	opts   Options
}

func New(k *keys.Service, p *policy.Service, log logger.Logger, opts Options) *Service {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Service{keys: k, policy: p, log: log, opts: opts}
}

// decision is what policy allowed a transaction, for the log.
type decision string

const (
	allowOwned          decision = "owned_destination"
	allowPayout         decision = "processing_payout"
	allowCold           decision = "cold_list"
	allowApproved       decision = "approved_withdrawal"
	allowActivation     decision = "processing_activation"
	allowGasTopUp       decision = "gas_topup"
	allowRefundVerified decision = "refund_verified"
	allowRefundLimited  decision = "refund_rate_limited"
)

func denyHotToHot() *PolicyError {
	return deny("owned_destination.hot_to_hot", "a transfer between hot addresses of the key is refused: it would be counted as a deposit")
}

// denyRefundFromProcessing: deposits come to hot addresses, so a refund never leaves the
// processing wallet. Otherwise the refund purpose would bypass Options.ProcessingPayout.
func denyRefundFromProcessing() *PolicyError {
	return deny("refund.from_processing", "a refund is sent from the hot address of the deposit, not from the processing wallet")
}

func denyRefundWithoutTOTP() *PolicyError {
	return deny("refund.totp_required", "refunds without TOTP are disabled (policy.external.refund_without_totp): approve the refund as a withdrawal")
}

// SignEVM signs an EVM transaction from the key's address at req.sequence.
func (s *Service) SignEVM(ctx context.Context, req *signerv1.SignEVMRequest) (*signerv1.SignEVMResponse, error) {
	sc := req.GetCtx()
	if sc.GetKeyId() == "" {
		return nil, fmt.Errorf("%w: ctx.key_id is required", ErrInvalidArgument)
	}
	if req.Sequence >= 1<<31 {
		return nil, fmt.Errorf("%w: sequence must be below 2^31", ErrInvalidArgument)
	}
	if !s.keys.Enabled(signerv1.Chain_CHAIN_EVM) || !slices.Contains(s.opts.EVMChainIDs, req.ChainId) {
		return nil, deny("evm.chain_not_allowed", "chain id %d is not in networks.evm_chain_ids", req.ChainId)
	}
	if sc.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_RESCUE {
		return nil, deny("rescue.not_supported_yet", "rescue of unregistered tokens is not implemented yet")
	}

	tx, err := evm.Parse(req.UnsignedTx, req.ChainId)
	if err != nil {
		var re *evm.RefusedError
		if errors.As(err, &re) {
			return nil, deny(re.Rule, "%s", re.Detail)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	audit.Set(ctx, "kind", tx.Kind.String(), "to", evm.Address(tx.Destination), "token", tokenOf(tx),
		"amount", tx.Amount.String(), "nonce", strconv.FormatUint(tx.Nonce, 10), "max_fee_wei", tx.MaxFee.String())
	if limit, ok := s.opts.EVMMaxFee[req.ChainId]; ok && tx.MaxFee.Cmp(limit) > 0 {
		return nil, deny("fee.cap_exceeded", "max fee %s wei exceeds the cap %s wei for chain %d", tx.MaxFee, limit, req.ChainId)
	}

	if d := req.OwnedDestination.GetDerivation(); req.OwnedDestination != nil {
		if d.GetChain() != signerv1.Chain_CHAIN_EVM || d.GetAddressType() != signerv1.AddressType_ADDRESS_TYPE_UNSPECIFIED || d.GetSequence() >= 1<<31 {
			return nil, fmt.Errorf("%w: owned_destination must be an EVM derivation", ErrInvalidArgument)
		}
	}

	path := derive.Path{Chain: derive.ChainEVM, AddressType: derive.AddressTypeNone, Network: s.keys.Network()}
	var resp *signerv1.SignEVMResponse
	err = s.keys.WithSeed(sc.KeyId, func(seed []byte) error {
		dec, err := s.evmDecision(ctx, seed, path, req, tx)
		if err != nil {
			return err
		}

		sender, err := derive.DeriveKey(seed, path, req.Sequence)
		if err != nil {
			return err
		}
		defer sender.Zero()

		signed, hash, from, err := evm.Sign(tx, req.ChainId, sender.Private)
		if err != nil {
			return err
		}
		if evm.Address(from) != sender.Address {
			return errors.New("signer derived a different sender address") // must never happen
		}

		audit.Set(ctx, "decision", string(dec), "from", sender.Address, "txid", hash)
		s.log.Infow("evm signed", ctxFields(sc, "chain_id", req.ChainId, "decision", string(dec), "kind", tx.Kind.String(),
			"from", sender.Address, "to", evm.Address(tx.Destination), "token", tokenOf(tx), "amount", tx.Amount.String(),
			"nonce", tx.Nonce, "tx_hash", hash)...)
		resp = &signerv1.SignEVMResponse{SignedTx: signed, TxHash: hash, From: sender.Address}
		return nil
	})
	if err != nil {
		var pe *PolicyError
		if errors.As(err, &pe) {
			s.log.Warnw("evm refused", ctxFields(sc, "chain_id", req.ChainId, "rule", pe.Rule, "to", evm.Address(tx.Destination), "token", tokenOf(tx))...)
		}
		return nil, err
	}
	return resp, nil
}

func (s *Service) evmDecision(ctx context.Context, seed []byte, path derive.Path, req *signerv1.SignEVMRequest, tx *evm.Tx) (decision, error) {
	dest := evm.Address(tx.Destination)

	seq, bound, err := s.keys.ProcessingSequence(req.Ctx.KeyId, signerv1.Chain_CHAIN_EVM, req.ChainId)
	if err != nil {
		return "", err
	}
	fromProcessing := bound && seq == req.Sequence

	if req.OwnedDestination != nil {
		k, err := derive.DeriveKey(seed, path, req.OwnedDestination.Derivation.Sequence)
		if err != nil {
			return "", err
		}
		k.Zero()
		if k.Address != dest {
			return "", deny("owned_destination.mismatch", "destination %s is not the owner's address at sequence %d", dest, req.OwnedDestination.Derivation.Sequence)
		}
		toProcessing := bound && req.OwnedDestination.Derivation.Sequence == seq
		switch {
		case toProcessing && fromProcessing:
			return allowOwned, nil
		case toProcessing:
		case fromProcessing:
			if tokenOf(tx) != "" {
				return "", deny("owned_destination.token_to_hot", "processing -> hot address moves only the native coin (gas)")
			}
			return allowGasTopUp, nil
		default:
			return "", denyHotToHot()
		}
	}

	if fromProcessing && req.Ctx.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_REFUND {
		return "", denyRefundFromProcessing()
	}

	if fromProcessing && s.opts.ProcessingPayout {
		return allowPayout, nil
	}

	if cl := req.Ctx.ColdList; cl != nil {
		if err := s.policy.CheckColdList(ctx, req.Ctx.KeyId, signerv1.Chain_CHAIN_EVM, cl, dest); err != nil {
			return "", err
		}
		return allowCold, nil
	}

	if req.Ctx.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_REFUND {
		if !s.opts.RefundWithoutTOTP {
			return "", denyRefundWithoutTOTP()
		}
		if err := s.policy.UseRefundSlot(ctx, req.Ctx.KeyId, req.Ctx.RequestId, evmRefundBinding(req, dest, tx)); err != nil {
			return "", err
		}
		return allowRefundLimited, nil
	}

	if err := s.policy.UseApproval(ctx, req.Ctx.KeyId, req.Ctx.RequestId, policy.Withdrawal{
		Chain:       signerv1.Chain_CHAIN_EVM,
		EVMChainID:  req.ChainId,
		FromSeq:     req.Sequence,
		Destination: dest,
		Token:       tokenOf(tx),
		Amount:      tx.Amount,
		Binding:     strconv.FormatUint(tx.Nonce, 10),
	}); err != nil {
		return "", err
	}
	return allowApproved, nil
}

// evmRefundBinding identifies a refund across fee bumps: everything but the fee fields.
func evmRefundBinding(req *signerv1.SignEVMRequest, dest string, tx *evm.Tx) string {
	return strings.Join([]string{
		"evm", strconv.FormatUint(req.ChainId, 10), strconv.FormatUint(uint64(req.Sequence), 10),
		strconv.FormatUint(tx.Nonce, 10), dest, tokenOf(tx), tx.Amount.String(),
	}, ":")
}

func tokenOf(tx *evm.Tx) string {
	if tx.Kind == evm.KindERC20Transfer {
		return evm.Address(tx.Token)
	}
	return ""
}

// ctxFields are the request fields every sign log line carries.
func ctxFields(sc *signerv1.SignContext, kv ...any) []any {
	return append([]any{"key_id", sc.KeyId, "request_id", sc.RequestId, "purpose", sc.Purpose.String()}, kv...)
}

// SignTron signs a Tron transaction from the key's address at req.sequence.
func (s *Service) SignTron(ctx context.Context, req *signerv1.SignTronRequest) (*signerv1.SignTronResponse, error) {
	sc := req.GetCtx()
	if sc.GetKeyId() == "" {
		return nil, fmt.Errorf("%w: ctx.key_id is required", ErrInvalidArgument)
	}
	if req.Sequence >= 1<<31 {
		return nil, fmt.Errorf("%w: sequence must be below 2^31", ErrInvalidArgument)
	}
	if !s.keys.Enabled(signerv1.Chain_CHAIN_TRON) {
		return nil, deny("tron.chain_not_allowed", "tron is not in networks.enabled")
	}
	if sc.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_RESCUE {
		return nil, deny("rescue.not_supported_yet", "rescue of unregistered tokens is not implemented yet")
	}
	if d := req.OwnedDestination.GetDerivation(); req.OwnedDestination != nil {
		if d.GetChain() != signerv1.Chain_CHAIN_TRON || d.GetAddressType() != signerv1.AddressType_ADDRESS_TYPE_UNSPECIFIED || d.GetSequence() >= 1<<31 {
			return nil, fmt.Errorf("%w: owned_destination must be a Tron derivation", ErrInvalidArgument)
		}
	}

	tx, err := tron.Parse(req.RawData, s.opts.Now(), s.opts.TronActivator)
	if err != nil {
		var re *tron.RefusedError
		if errors.As(err, &re) {
			return nil, deny(re.Rule, "%s", re.Detail)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	if s.opts.TronMaxFeeLimit > 0 && tx.FeeLimit > s.opts.TronMaxFeeLimit {
		return nil, deny("fee.cap_exceeded", "fee_limit %d sun exceeds the cap %d sun", tx.FeeLimit, s.opts.TronMaxFeeLimit)
	}

	path := derive.Path{Chain: derive.ChainTron, AddressType: derive.AddressTypeNone, Network: s.keys.Network()}
	dest := tron.Address(tx.Destination)
	audit.Set(ctx, "kind", tx.Kind.String(), "to", dest, "amount", tx.Amount.String(), "fee_limit_sun", strconv.FormatInt(tx.FeeLimit, 10),
		"from", tron.Address(tx.Owner), "txid", hex.EncodeToString(tx.TxID[:]))
	token := ""
	if tx.Token != nil {
		token = tron.Address(tx.Token)
		audit.Set(ctx, "token", token)
	}

	var resp *signerv1.SignTronResponse
	err = s.keys.WithSeed(sc.KeyId, func(seed []byte) error {
		sender, err := derive.DeriveKey(seed, path, req.Sequence)
		if err != nil {
			return err
		}
		defer sender.Zero()
		if tron.Address(tx.Owner) != sender.Address {
			return deny("tron.owner_mismatch", "owner %s is not the key's address at sequence %d", tron.Address(tx.Owner), req.Sequence)
		}

		dec, err := s.tronDecision(ctx, seed, path, req, tx, dest, token)
		if err != nil {
			return err
		}

		signed, txid, err := tron.Sign(tx, sender.Private)
		if err != nil {
			return err
		}
		audit.Set(ctx, "decision", string(dec), "token", token)
		s.log.Infow("tron signed", ctxFields(sc, "decision", string(dec), "kind", tx.Kind.String(), "from", sender.Address,
			"to", dest, "token", token, "amount", tx.Amount.String(), "fee_limit", tx.FeeLimit, "txid", txid)...)
		resp = &signerv1.SignTronResponse{SignedTx: signed, Txid: txid}
		return nil
	})
	if err != nil {
		var pe *PolicyError
		if errors.As(err, &pe) {
			s.log.Warnw("tron refused", ctxFields(sc, "rule", pe.Rule, "kind", tx.Kind.String(), "to", dest, "token", token)...)
		}
		return nil, err
	}
	return resp, nil
}

func (s *Service) tronDecision(ctx context.Context, seed []byte, path derive.Path, req *signerv1.SignTronRequest, tx *tron.Tx, dest, token string) (decision, error) {
	seq, bound, err := s.keys.ProcessingSequence(req.Ctx.KeyId, signerv1.Chain_CHAIN_TRON, 0)
	if err != nil {
		return "", err
	}
	fromProcessing := bound && seq == req.Sequence

	if req.OwnedDestination != nil {
		k, err := derive.DeriveKey(seed, path, req.OwnedDestination.Derivation.Sequence)
		if err != nil {
			return "", err
		}
		k.Zero()
		if k.Address != dest {
			return "", deny("owned_destination.mismatch", "destination %s is not the owner's address at sequence %d", dest, req.OwnedDestination.Derivation.Sequence)
		}
		toProcessing := bound && req.OwnedDestination.Derivation.Sequence == seq
		switch {
		case !tx.Kind.IsTransfer(), toProcessing && fromProcessing:
			return allowOwned, nil
		case toProcessing:
		case fromProcessing:
			if token != "" {
				return "", deny("owned_destination.token_to_hot", "processing -> hot address moves only TRX (fees, activation)")
			}
			return allowGasTopUp, nil
		default:
			return "", denyHotToHot()
		}
	}

	if !tx.Kind.IsTransfer() {
		if tx.Kind.IsActivation() && fromProcessing && s.opts.ProcessingPayout {
			return allowActivation, nil
		}
		return "", deny("tron.resource_needs_owned_destination", "%s is allowed only to the owner's own address", tx.Kind)
	}

	if fromProcessing && req.Ctx.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_REFUND {
		return "", denyRefundFromProcessing()
	}

	if fromProcessing && s.opts.ProcessingPayout {
		return allowPayout, nil
	}

	if cl := req.Ctx.ColdList; cl != nil {
		if err := s.policy.CheckColdList(ctx, req.Ctx.KeyId, signerv1.Chain_CHAIN_TRON, cl, dest); err != nil {
			return "", err
		}
		return allowCold, nil
	}

	if req.Ctx.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_REFUND {
		if !s.opts.RefundWithoutTOTP {
			return "", denyRefundWithoutTOTP()
		}
		if err := s.policy.UseRefundSlot(ctx, req.Ctx.KeyId, req.Ctx.RequestId, "tron:"+hex.EncodeToString(tx.TxID[:])); err != nil {
			return "", err
		}
		return allowRefundLimited, nil
	}

	if err := s.policy.UseApproval(ctx, req.Ctx.KeyId, req.Ctx.RequestId, policy.Withdrawal{
		Chain:       signerv1.Chain_CHAIN_TRON,
		FromSeq:     req.Sequence,
		Destination: dest,
		Token:       token,
		Amount:      tx.Amount,
		Binding:     hex.EncodeToString(tx.TxID[:]),
	}); err != nil {
		return "", err
	}
	return allowApproved, nil
}

// SignTON signs a message of the key's TON wallet at req.sequence.
func (s *Service) SignTON(ctx context.Context, req *signerv1.SignTONRequest) (*signerv1.SignTONResponse, error) {
	sc := req.GetCtx()
	if sc.GetKeyId() == "" {
		return nil, fmt.Errorf("%w: ctx.key_id is required", ErrInvalidArgument)
	}
	if req.Sequence >= 1<<31 {
		return nil, fmt.Errorf("%w: sequence must be below 2^31", ErrInvalidArgument)
	}
	if !s.keys.Enabled(signerv1.Chain_CHAIN_TON) {
		return nil, deny("ton.chain_not_allowed", "ton is not in networks.enabled")
	}
	if sc.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_RESCUE {
		return nil, deny("rescue.not_supported_yet", "rescue is not implemented for TON")
	}
	if d := req.OwnedDestination.GetDerivation(); req.OwnedDestination != nil {
		if d.GetChain() != signerv1.Chain_CHAIN_TON || d.GetAddressType() != signerv1.AddressType_ADDRESS_TYPE_UNSPECIFIED || d.GetSequence() >= 1<<31 {
			return nil, fmt.Errorf("%w: owned_destination must be a TON derivation", ErrInvalidArgument)
		}
	}

	net := s.keys.Network()
	tx, err := ton.Parse(req.UnsignedBodyBoc, derive.TONWalletID(net), s.opts.Now())
	if err != nil {
		var re *ton.RefusedError
		if errors.As(err, &re) {
			return nil, deny(re.Rule, "%s", re.Detail)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	dest := derive.FormatTON(tx.Destination, net)
	seqno := strconv.FormatUint(uint64(tx.Seqno), 10)
	audit.Set(ctx, "kind", tx.Kind.String(), "to", dest, "amount", tx.Amount.String(), "seqno", seqno)
	if tx.Kind == ton.KindJetton {
		audit.Set(ctx, "jetton_wallet", derive.FormatTON(tx.JettonWallet, net), "attached", tx.Attached.String())
		if limit := s.opts.TONMaxAttached; limit != nil && tx.Attached.Cmp(limit) > 0 {
			return nil, deny("fee.cap_exceeded", "%s nanograms attached to a jetton transfer exceed the cap %s", tx.Attached, limit)
		}
	}

	path := derive.Path{Chain: derive.ChainTON, AddressType: derive.AddressTypeNone, Network: net}
	var token string
	var resp *signerv1.SignTONResponse
	err = s.keys.WithSeed(sc.KeyId, func(seed []byte) error {
		sender, err := derive.DeriveKey(seed, path, req.Sequence)
		if err != nil {
			return err
		}
		defer sender.Zero()
		wallet, err := derive.ParseTON(sender.Address, net)
		if err != nil {
			return err
		}
		token = tonToken(tx, wallet, net)

		dec, err := s.tonDecision(ctx, seed, path, req, tx, sender.Address, dest, token)
		if err != nil {
			return err
		}

		signed, hash, err := ton.Sign(tx, sender.Private, wallet)
		if err != nil {
			return err
		}
		audit.Set(ctx, "decision", string(dec), "from", sender.Address, "token", token, "txid", hash)
		s.log.Infow("ton signed", ctxFields(sc, "decision", string(dec), "kind", tx.Kind.String(), "from", sender.Address,
			"to", dest, "token", token, "amount", tx.Amount.String(), "seqno", tx.Seqno, "message_hash", hash)...)
		resp = &signerv1.SignTONResponse{SignedMessageBoc: signed, MessageHash: hash}
		return nil
	})
	if err != nil {
		var pe *PolicyError
		if errors.As(err, &pe) {
			s.log.Warnw("ton refused", ctxFields(sc, "rule", pe.Rule, "kind", tx.Kind.String(), "to", dest, "token", token)...)
		}
		return nil, err
	}
	return resp, nil
}

// tonToken is the jetton master the transfer moves, empty for GRAM. A jetton wallet the
// signer can not attribute gives a value no approval has: approvals keep addresses.
func tonToken(tx *ton.Tx, owner derive.TONAccount, net derive.Network) string {
	if tx.Kind != ton.KindJetton {
		return ""
	}
	if master, ok := ton.Master(owner, tx.JettonWallet, net); ok {
		return derive.FormatTON(master, net)
	}
	return "unknown jetton wallet " + derive.FormatTON(tx.JettonWallet, net)
}

func (s *Service) tonDecision(ctx context.Context, seed []byte, path derive.Path, req *signerv1.SignTONRequest, tx *ton.Tx, from, dest, token string) (decision, error) {
	seq, bound, err := s.keys.ProcessingSequence(req.Ctx.KeyId, signerv1.Chain_CHAIN_TON, 0)
	if err != nil {
		return "", err
	}
	fromProcessing := bound && seq == req.Sequence

	addressAt := func(sequence uint32) (string, error) {
		k, err := derive.DeriveKey(seed, path, sequence)
		if err != nil {
			return "", err
		}
		k.Zero()
		return k.Address, nil
	}

	// what is left of the attached GRAM returns to the sender or to the processing
	// wallet that has paid for it
	if tx.Kind == ton.KindJetton {
		if back := derive.FormatTON(tx.ResponseTo, path.Network); back != from {
			var processing string
			if bound {
				if processing, err = addressAt(seq); err != nil {
					return "", err
				}
			}
			if back != processing {
				return "", deny("ton.response_destination", "the rest of the fees would go to %s, which is neither the sender nor the processing wallet", back)
			}
		}
	}

	if req.OwnedDestination != nil {
		owned, err := addressAt(req.OwnedDestination.Derivation.Sequence)
		if err != nil {
			return "", err
		}
		if owned != dest {
			return "", deny("owned_destination.mismatch", "destination %s is not the owner's address at sequence %d", dest, req.OwnedDestination.Derivation.Sequence)
		}
		toProcessing := bound && req.OwnedDestination.Derivation.Sequence == seq
		switch {
		case toProcessing && fromProcessing:
			return allowOwned, nil
		case toProcessing:
		case fromProcessing:
			if tx.Kind != ton.KindNative {
				return "", deny("owned_destination.token_to_hot", "processing -> hot address moves only GRAM (fees)")
			}
			return allowGasTopUp, nil
		default:
			return "", denyHotToHot()
		}
	}

	if fromProcessing && req.Ctx.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_REFUND {
		return "", denyRefundFromProcessing()
	}

	if fromProcessing && s.opts.ProcessingPayout {
		return allowPayout, nil
	}

	if cl := req.Ctx.ColdList; cl != nil {
		if err := s.policy.CheckColdList(ctx, req.Ctx.KeyId, signerv1.Chain_CHAIN_TON, cl, dest); err != nil {
			return "", err
		}
		return allowCold, nil
	}

	// The wallet executes one message per seqno, so a message signed again with the same
	// seqno (the first one has expired) replaces it and can not pay twice.
	seqno := strconv.FormatUint(uint64(tx.Seqno), 10)

	if req.Ctx.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_REFUND {
		if !s.opts.RefundWithoutTOTP {
			return "", denyRefundWithoutTOTP()
		}
		binding := strings.Join([]string{"ton", strconv.FormatUint(uint64(req.Sequence), 10), seqno, dest, token, tx.Amount.String()}, ":")
		if err := s.policy.UseRefundSlot(ctx, req.Ctx.KeyId, req.Ctx.RequestId, binding); err != nil {
			return "", err
		}
		return allowRefundLimited, nil
	}

	if err := s.policy.UseApproval(ctx, req.Ctx.KeyId, req.Ctx.RequestId, policy.Withdrawal{
		Chain:       signerv1.Chain_CHAIN_TON,
		FromSeq:     req.Sequence,
		Destination: dest,
		Token:       token,
		Amount:      tx.Amount,
		Binding:     seqno,
	}); err != nil {
		return "", err
	}
	return allowApproved, nil
}

var btclikeChains = map[signerv1.Chain]derive.Chain{
	signerv1.Chain_CHAIN_BITCOIN:      derive.ChainBitcoin,
	signerv1.Chain_CHAIN_LITECOIN:     derive.ChainLitecoin,
	signerv1.Chain_CHAIN_BITCOIN_CASH: derive.ChainBitcoinCash,
	signerv1.Chain_CHAIN_DOGECOIN:     derive.ChainDogecoin,
}

// SignBitcoinLike builds and signs a BTC/LTC/BCH/DOGE transaction.
func (s *Service) SignBitcoinLike(ctx context.Context, req *signerv1.SignBitcoinLikeRequest) (*signerv1.SignBitcoinLikeResponse, error) {
	sc := req.GetCtx()
	if sc.GetKeyId() == "" {
		return nil, fmt.Errorf("%w: ctx.key_id is required", ErrInvalidArgument)
	}
	dchain, ok := btclikeChains[req.Chain]
	if !ok {
		return nil, fmt.Errorf("%w: chain %s is not bitcoin-like", ErrInvalidArgument, req.Chain)
	}
	if !s.keys.Enabled(req.Chain) {
		return nil, deny("btclike.chain_not_allowed", "%s is not in networks.enabled", req.Chain)
	}
	if sc.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_RESCUE {
		return nil, deny("rescue.not_supported_yet", "rescue is not implemented for %s", req.Chain)
	}
	if len(req.Inputs) == 0 || len(req.Inputs) > btclike.MaxInputs || len(req.Outputs) == 0 || len(req.Outputs) > btclike.MaxOutputs {
		return nil, fmt.Errorf("%w: 1..%d inputs and 1..%d outputs", ErrInvalidArgument, btclike.MaxInputs, btclike.MaxOutputs)
	}

	net := s.keys.Network()
	toPath := func(d *signerv1.Derivation) (derive.Path, error) {
		if err := s.keys.ValidateDerivation(d); err != nil {
			return derive.Path{}, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
		}
		if d.Chain != req.Chain {
			return derive.Path{}, fmt.Errorf("%w: derivation of another chain", ErrInvalidArgument)
		}
		at := map[signerv1.AddressType]derive.AddressType{
			signerv1.AddressType_ADDRESS_TYPE_UNSPECIFIED: derive.AddressTypeNone,
			signerv1.AddressType_ADDRESS_TYPE_P2PKH:       derive.AddressTypeP2PKH,
			signerv1.AddressType_ADDRESS_TYPE_P2SH_P2WPKH: derive.AddressTypeP2SHP2WPKH,
			signerv1.AddressType_ADDRESS_TYPE_P2WPKH:      derive.AddressTypeP2WPKH,
			signerv1.AddressType_ADDRESS_TYPE_P2TR:        derive.AddressTypeP2TR,
		}[d.AddressType]
		return derive.Path{Chain: dchain, AddressType: at, Network: net}, nil
	}

	inPaths := make([]derive.Path, len(req.Inputs))
	for i, in := range req.Inputs {
		p, err := toPath(in.GetDerivation())
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}
		inPaths[i] = p
	}

	// External outputs: decode now (no seed needed).
	var externals []btclikeExternal
	extScripts := make(map[int][]byte)
	for i, o := range req.Outputs {
		if a := o.GetAddress(); a != "" {
			script, canon, err := derive.ParseAddress(dchain, net, a)
			if err != nil {
				return nil, fmt.Errorf("%w: output %d: %v", ErrInvalidArgument, i, err)
			}
			externals = append(externals, btclikeExternal{addr: canon, amount: o.Amount, script: script})
			extScripts[i] = script
		} else if o.GetOwned() == nil {
			return nil, fmt.Errorf("%w: output %d needs address or owned", ErrInvalidArgument, i)
		}
	}

	procSeq, bound, err := s.keys.ProcessingSequence(sc.KeyId, req.Chain, 0)
	if err != nil {
		return nil, err
	}
	fromProcessing := bound   // every input
	spendsProcessing := false // at least one input
	for _, in := range req.Inputs {
		if in.GetDerivation().GetSequence() != procSeq {
			fromProcessing = false
		} else if bound {
			spendsProcessing = true
		}
	}
	isRefund := sc.Purpose == signerv1.SignPurpose_SIGN_PURPOSE_REFUND || req.GetRefundSource() != nil

	var resp *signerv1.SignBitcoinLikeResponse
	err = s.keys.WithSeed(sc.KeyId, func(seed []byte) error {
		t := btclike.Tx{Chain: dchain, Version: req.Version, LockTime: req.LockTime}
		inScripts := make([][]byte, len(req.Inputs))
		for i, in := range req.Inputs {
			k, err := derive.DeriveKey(seed, inPaths[i], in.Derivation.Sequence)
			if err != nil {
				return err
			}
			defer k.Zero()
			if inScripts[i], err = derive.PkScript(inPaths[i], k.Public); err != nil {
				return err
			}
			t.Spends = append(t.Spends, btclike.Spend{
				PrevTxID: in.PrevTxid, Vout: in.PrevVout, Sequence: in.Sequence,
				Path: inPaths[i], Key: k, Amount: in.Amount, PrevTx: in.PrevTx,
			})
		}
		for i, o := range req.Outputs {
			script := extScripts[i]
			if d := o.GetOwned(); d != nil {
				p, err := toPath(d)
				if err != nil {
					return fmt.Errorf("output %d: %w", i, err)
				}
				k, err := derive.DeriveKey(seed, p, d.Sequence)
				if err != nil {
					return err
				}
				k.Zero()
				if script, err = derive.PkScript(p, k.Public); err != nil {
					return err
				}
				toProcessing := bound && d.Sequence == procSeq
				isChange := !slices.ContainsFunc(inScripts, func(in []byte) bool { return !bytes.Equal(in, script) })
				switch {
				case toProcessing && !fromProcessing:
					_, canon, err := derive.ParseAddress(dchain, net, k.Address)
					if err != nil {
						return err
					}
					externals = append(externals, btclikeExternal{addr: canon, amount: o.Amount, script: script})
				case toProcessing, isChange:
				default:
					return denyHotToHot()
				}
			}
			t.Outputs = append(t.Outputs, btclike.Output{Amount: o.Amount, Script: script})
		}

		outs := make([]string, len(externals))
		for i, e := range externals {
			outs[i] = e.addr + ":" + strconv.FormatUint(e.amount, 10)
		}
		audit.Set(ctx, "inputs", strconv.Itoa(len(t.Spends)), "outputs", strconv.Itoa(len(t.Outputs)),
			"external_outputs", strings.Join(outs, ","))
		res, err := btclike.Sign(t)
		if err != nil {
			if errors.Is(err, btclike.ErrMalformed) {
				return fmt.Errorf("%w: %v", ErrInvalidArgument, err)
			}
			return err
		}
		audit.Set(ctx, "fee", strconv.FormatUint(res.Fee, 10), "txid", res.TxID)
		if limit, ok := s.opts.BTCLikeMaxFee[req.Chain]; ok && res.Fee > limit {
			return deny("fee.cap_exceeded", "fee %d exceeds the cap %d for %s", res.Fee, limit, req.Chain)
		}

		if isRefund && spendsProcessing && len(externals) > 0 {
			return denyRefundFromProcessing()
		}
		dec, err := s.btclikeDecision(ctx, req, externals, inScripts, fromProcessing, res.UnsignedTxID)
		if err != nil {
			return err
		}

		audit.Set(ctx, "decision", string(dec))
		s.log.Infow("btclike signed", ctxFields(sc, "chain", req.Chain.String(), "decision", string(dec), "inputs", len(t.Spends),
			"outputs", len(t.Outputs), "external_outputs", len(externals), "fee", res.Fee, "txid", res.TxID)...)
		resp = &signerv1.SignBitcoinLikeResponse{SignedTx: res.Signed, Txid: res.TxID, Fee: res.Fee}
		return nil
	})
	if err != nil {
		var pe *PolicyError
		if errors.As(err, &pe) {
			s.log.Warnw("btclike refused", ctxFields(sc, "chain", req.Chain.String(), "rule", pe.Rule, "external_outputs", len(externals))...)
		}
		return nil, err
	}
	return resp, nil
}

type btclikeExternal struct {
	addr   string // canonical
	amount uint64
	script []byte
}

func (s *Service) btclikeDecision(ctx context.Context, req *signerv1.SignBitcoinLikeRequest, externals []btclikeExternal, inScripts [][]byte, fromProcessing bool, unsignedTxID string) (decision, error) {
	if len(externals) == 0 {
		return allowOwned, nil
	}
	if fromProcessing && s.opts.ProcessingPayout {
		return allowPayout, nil
	}

	if src := req.GetRefundSource(); src != nil {
		if !s.opts.RefundWithoutTOTP {
			return "", denyRefundWithoutTOTP()
		}
		if err := checkRefundSource(src, req.Inputs, inScripts, externals); err != nil {
			return "", err
		}
		audit.Set(ctx, "refund", "verified")
		return allowRefundVerified, nil
	}

	if cl := req.Ctx.ColdList; cl != nil {
		for _, e := range externals {
			if err := s.policy.CheckColdList(ctx, req.Ctx.KeyId, req.Chain, cl, e.addr); err != nil {
				return "", err
			}
		}
		return allowCold, nil
	}

	if len(externals) != 1 {
		return "", deny("withdrawal.not_approved", "an approved withdrawal pays exactly one external output, got %d", len(externals))
	}
	first := req.Inputs[0].Derivation
	for _, in := range req.Inputs[1:] {
		if in.Derivation.AddressType != first.AddressType || in.Derivation.Sequence != first.Sequence {
			return "", deny("withdrawal.not_approved", "inputs of several addresses: not a processing payout, and a withdrawal is approved for one address")
		}
	}
	if err := s.policy.UseApproval(ctx, req.Ctx.KeyId, req.Ctx.RequestId, policy.Withdrawal{
		Chain:       req.Chain,
		FromType:    first.AddressType,
		FromSeq:     first.Sequence,
		Destination: externals[0].addr,
		Amount:      new(big.Int).SetUint64(externals[0].amount),
		Binding:     unsignedTxID,
	}); err != nil {
		return "", err
	}
	return allowApproved, nil
}
