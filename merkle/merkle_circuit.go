package merkle

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/accumulator/merkle"
	"github.com/consensys/gnark/std/hash/mimc"
)

// this verififes if the leaf data exists or not
type MerkleCircuit struct {
	LeafData frontend.Variable
	Proof    merkle.MerkleProof `gnark:",public"`
	Index    frontend.Variable  `gnark:",public"`
}

func (c *MerkleCircuit) Define(api frontend.API) error {

	mimc, _ := mimc.NewMiMC(api)

	api.AssertIsEqual(c.LeafData, c.Proof.Path[0])

	c.Proof.VerifyProof(api, &mimc, c.Index)
	return nil
}
