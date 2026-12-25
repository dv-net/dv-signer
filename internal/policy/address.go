package policy

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcutil/base58"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/derive"
)

const tronVersion = 0x41

var btclikeChains = map[signerv1.Chain]derive.Chain{
	signerv1.Chain_CHAIN_BITCOIN:      derive.ChainBitcoin,
	signerv1.Chain_CHAIN_LITECOIN:     derive.ChainLitecoin,
	signerv1.Chain_CHAIN_BITCOIN_CASH: derive.ChainBitcoinCash,
	signerv1.Chain_CHAIN_DOGECOIN:     derive.ChainDogecoin,
}

// NormalizeAddress returns the canonical form the signer compares with
// destinations decoded from transactions:
//
//   - EVM: lowercase 0x-hex of 20 bytes (any input case accepted);
//   - Tron: base58check with version 0x41 (validated, re-encoded);
//   - BTC, LTC, DOGE, BCH: derive.ParseAddress (bech32 lowercase, base58 as
//     is, cashaddr lowercase without prefix) for the configured network;
//   - TON: user-friendly non-bounceable (UQ..., on testnet 0Q...); raw and
//     bounceable input is accepted.
func NormalizeAddress(chain signerv1.Chain, net derive.Network, s string) (string, error) {
	s = strings.TrimSpace(s)
	if dc, ok := btclikeChains[chain]; ok {
		_, canon, err := derive.ParseAddress(dc, net, s)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidArgument, err)
		}
		return canon, nil
	}
	switch chain {
	case signerv1.Chain_CHAIN_EVM:
		h, ok := strings.CutPrefix(strings.ToLower(s), "0x")
		if !ok || len(h) != 40 {
			return "", fmt.Errorf("%w: %q is not a 0x-prefixed 20-byte EVM address", ErrInvalidArgument, s)
		}
		b, err := hex.DecodeString(h)
		if err != nil {
			return "", fmt.Errorf("%w: %q is not hex", ErrInvalidArgument, s)
		}
		return hexAddr(b), nil

	case signerv1.Chain_CHAIN_TRON:
		payload, version, err := base58.CheckDecode(s)
		if err != nil || version != tronVersion || len(payload) != 20 {
			return "", fmt.Errorf("%w: %q is not a Tron address", ErrInvalidArgument, s)
		}
		return base58.CheckEncode(payload, tronVersion), nil

	case signerv1.Chain_CHAIN_TON:
		a, err := derive.ParseTON(s, net)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidArgument, err)
		}
		return derive.FormatTON(a, net), nil

	default:
		return "", fmt.Errorf("%w: addresses of %s are not supported yet", ErrInvalidArgument, chain)
	}
}
