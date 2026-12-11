package keys

import (
	"fmt"
	"slices"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/derive"
)

// Networks is the enabled network set from config (networks.*).
type Networks struct {
	// Enabled config names: btc ltc bch doge evm tron ton.
	Enabled     []string
	Testnet     bool
	EVMChainIDs []uint64
}

func (n Networks) network() derive.Network {
	if n.Testnet {
		return derive.Testnet
	}
	return derive.Mainnet
}

var chainConfigName = map[signerv1.Chain]string{
	signerv1.Chain_CHAIN_BITCOIN:      "btc",
	signerv1.Chain_CHAIN_LITECOIN:     "ltc",
	signerv1.Chain_CHAIN_BITCOIN_CASH: "bch",
	signerv1.Chain_CHAIN_DOGECOIN:     "doge",
	signerv1.Chain_CHAIN_EVM:          "evm",
	signerv1.Chain_CHAIN_TRON:         "tron",
	signerv1.Chain_CHAIN_TON:          "ton",
}

var chainDerive = map[signerv1.Chain]derive.Chain{
	signerv1.Chain_CHAIN_BITCOIN:      derive.ChainBitcoin,
	signerv1.Chain_CHAIN_LITECOIN:     derive.ChainLitecoin,
	signerv1.Chain_CHAIN_BITCOIN_CASH: derive.ChainBitcoinCash,
	signerv1.Chain_CHAIN_DOGECOIN:     derive.ChainDogecoin,
	signerv1.Chain_CHAIN_EVM:          derive.ChainEVM,
	signerv1.Chain_CHAIN_TRON:         derive.ChainTron,
	signerv1.Chain_CHAIN_TON:          derive.ChainTON,
}

var addressTypeDerive = map[signerv1.AddressType]derive.AddressType{
	signerv1.AddressType_ADDRESS_TYPE_UNSPECIFIED: derive.AddressTypeNone,
	signerv1.AddressType_ADDRESS_TYPE_P2PKH:       derive.AddressTypeP2PKH,
	signerv1.AddressType_ADDRESS_TYPE_P2SH_P2WPKH: derive.AddressTypeP2SHP2WPKH,
	signerv1.AddressType_ADDRESS_TYPE_P2WPKH:      derive.AddressTypeP2WPKH,
	signerv1.AddressType_ADDRESS_TYPE_P2TR:        derive.AddressTypeP2TR,
}

func (n Networks) enabled(c signerv1.Chain) bool {
	name, ok := chainConfigName[c]
	return ok && slices.Contains(n.Enabled, name)
}

// path validates (chain, address type) against enabled networks.
func (n Networks) path(c signerv1.Chain, t signerv1.AddressType) (derive.Path, error) {
	if !n.enabled(c) {
		return derive.Path{}, fmt.Errorf("%w: chain %s is not enabled", ErrInvalidArgument, c)
	}
	dt, ok := addressTypeDerive[t]
	if !ok {
		return derive.Path{}, fmt.Errorf("%w: unknown address type %s", ErrInvalidArgument, t)
	}
	p := derive.Path{Chain: chainDerive[c], AddressType: dt, Network: n.network()}
	if c == signerv1.Chain_CHAIN_TON {
		if dt != derive.AddressTypeNone {
			return derive.Path{}, fmt.Errorf("%w: TON has a single address type", ErrInvalidArgument)
		}
		return p, nil
	}
	if _, err := p.AccountPath(); err != nil {
		return derive.Path{}, fmt.Errorf("%w: address type %s is not valid for %s", ErrInvalidArgument, t, c)
	}
	return p, nil
}

type branch struct {
	chain signerv1.Chain
	at    signerv1.AddressType
}

// accountBranches lists every enabled (chain, address type) with public
// derivation, in a stable order. TON has none.
func (n Networks) accountBranches() []branch {
	btcTypes := []signerv1.AddressType{
		signerv1.AddressType_ADDRESS_TYPE_P2PKH,
		signerv1.AddressType_ADDRESS_TYPE_P2SH_P2WPKH,
		signerv1.AddressType_ADDRESS_TYPE_P2WPKH,
		signerv1.AddressType_ADDRESS_TYPE_P2TR,
	}
	var out []branch
	for _, c := range []signerv1.Chain{
		signerv1.Chain_CHAIN_BITCOIN, signerv1.Chain_CHAIN_LITECOIN,
		signerv1.Chain_CHAIN_BITCOIN_CASH, signerv1.Chain_CHAIN_DOGECOIN,
		signerv1.Chain_CHAIN_EVM, signerv1.Chain_CHAIN_TRON,
	} {
		if !n.enabled(c) {
			continue
		}
		if c == signerv1.Chain_CHAIN_BITCOIN || c == signerv1.Chain_CHAIN_LITECOIN {
			for _, t := range btcTypes {
				out = append(out, branch{c, t})
			}
			continue
		}
		out = append(out, branch{c, signerv1.AddressType_ADDRESS_TYPE_UNSPECIFIED})
	}
	return out
}

// validateBinding checks a processing wallet binding.
func (n Networks) validateBinding(b *signerv1.ProcessingWalletBinding) error {
	if b == nil {
		return fmt.Errorf("%w: empty processing wallet binding", ErrInvalidArgument)
	}
	if !n.enabled(b.Chain) {
		return fmt.Errorf("%w: chain %s is not enabled", ErrInvalidArgument, b.Chain)
	}
	if b.Chain == signerv1.Chain_CHAIN_EVM {
		if !slices.Contains(n.EVMChainIDs, b.EvmChainId) {
			return fmt.Errorf("%w: evm_chain_id %d is not in networks.evm_chain_ids", ErrInvalidArgument, b.EvmChainId)
		}
	} else if b.EvmChainId != 0 {
		return fmt.Errorf("%w: evm_chain_id must be 0 for %s", ErrInvalidArgument, b.Chain)
	}
	if b.Sequence >= 1<<31 {
		return fmt.Errorf("%w: sequence must be below 2^31", ErrInvalidArgument)
	}
	return nil
}
