package mimc

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/mimc"
)

type HashCircuit struct {
	PreImage frontend.Variable
	Hash     frontend.Variable `gnark:",public"`
}

func (c *HashCircuit) Define(api frontend.API) error {
	mimc, _ := mimc.NewMiMC(api)
	mimc.Reset()

	mimc.Write(c.PreImage)
	hash := mimc.Sum()

	api.AssertIsEqual(hash, c.Hash)
	return nil
}
