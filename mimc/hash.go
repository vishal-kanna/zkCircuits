package mimc

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	mimc "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
)

func computeMiMC(preimage *big.Int) *big.Int {

	h := mimc.NewMiMC()

	h.Write(preimage.Bytes())

	var out fr.Element
	out.SetBytes(h.Sum(nil))
	return out.BigInt(new(big.Int))
}
