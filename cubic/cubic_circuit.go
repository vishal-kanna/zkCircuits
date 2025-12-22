package cubic

import "github.com/consensys/gnark/frontend"

// x^3=y
type CubicCircuit struct {
	X frontend.Variable `gnark:",secret"`
	Y frontend.Variable `gnark:",public"`
}

func (c *CubicCircuit) Define(api frontend.API) error {
	x3 := api.Mul(c.X, c.X, c.X)
	api.AssertIsEqual(x3, c.Y)
	return nil
}
