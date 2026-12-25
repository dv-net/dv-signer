package ton

import (
	"encoding/hex"

	"github.com/xssnick/tonutils-go/tvm/cell"

	"github.com/dv-net/dv-signer/internal/derive"
)

// jetton describes how the address of an owner's jetton wallet is computed: it is the
// hash of the initial code and data, and the data holds the owner and the master.
type jetton struct {
	master derive.TONAccount
	// codeHash of the wallet code. The code cell is a library reference to it.
	codeHash [32]byte
}

// jettons known on mainnet. The layout of the initial data is that of the stablecoin
// contract: status:uint4 balance:coins owner:address master:address.
var jettons = []jetton{{
	// USDT
	master:   derive.TONAccount{Hash: hash32("b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe")},
	codeHash: hash32("8f452d7a4dfd74066b682365177259ed05734435be76b5fd4bd5d8af2b7c3d68"),
}}

// Master returns the jetton that a jetton wallet of owner holds; false: not a wallet of
// a known jetton.
func Master(owner, wallet derive.TONAccount, n derive.Network) (derive.TONAccount, bool) {
	if n != derive.Mainnet {
		return derive.TONAccount{}, false
	}
	for _, j := range jettons {
		w, err := j.wallet(owner)
		if err == nil && w == wallet {
			return j.master, true
		}
	}
	return derive.TONAccount{}, false
}

func (j jetton) wallet(owner derive.TONAccount) (derive.TONAccount, error) {
	var a derive.TONAccount
	code, err := cell.BeginCell().MustStoreUInt(2, 8).MustStoreSlice(j.codeHash[:], 256).EndCellSpecial(true)
	if err != nil {
		return a, err
	}
	data := cell.BeginCell().MustStoreUInt(0, 4).MustStoreUInt(0, 4).
		MustStoreAddr(addr(owner)).MustStoreAddr(addr(j.master)).EndCell()
	init := cell.BeginCell().MustStoreUInt(0b00110, 5).MustStoreRef(code).MustStoreRef(data).EndCell()
	copy(a.Hash[:], init.Hash())
	return a, nil
}

func hash32(s string) (h [32]byte) {
	if n, err := hex.Decode(h[:], []byte(s)); err != nil || n != len(h) {
		panic("invalid 32-byte hex: " + s)
	}
	return h
}
