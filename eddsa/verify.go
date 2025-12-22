package eddsa

import (
	"crypto/rand"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/twistededwards"
	td "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark-crypto/hash"
	nativeeddsa "github.com/consensys/gnark-crypto/signature/eddsa"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func VerifyEddsa() {

	// -----------------------------
	// 1. Compile circuit
	// -----------------------------
	var circuit EddsaCircuit

	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuit)

	if err != nil {
		panic(err)
	}

	// -----------------------------
	// 2. Setup Groth16
	// -----------------------------
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		panic(err)
	}

	// -----------------------------
	// 3. Native EdDSA keygen
	// -----------------------------
	privKey, err := nativeeddsa.New(
		td.BN254, rand.Reader,
	)

	if err != nil {
		panic(err)
	}

	pubKey := privKey.Public()

	// -----------------------------
	// 4. Message
	// -----------------------------
	messageBytes := []byte("hello zk eddsa")
	hFunc := hash.MIMC_BN254.New()

	// -----------------------------
	// 5. Sign message
	// -----------------------------
	signature, err := privKey.Sign(messageBytes, hFunc)
	if err != nil {
		panic(err)
	}

	// -----------------------------
	// 6. Build witness
	// -----------------------------
	var assignment EddsaCircuit
	assignment.Message = messageBytes
	pkb := pubKey.Bytes()
	assignment.PublicKey.Assign(twistededwards.BN254, pkb[:32])

	assignment.Signature.Assign(twistededwards.BN254, signature)

	fullWitness, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		panic(err)
	}

	publicWitness, err := fullWitness.Public()
	if err != nil {
		panic(err)
	}

	// -----------------------------
	// 7. Prove
	// -----------------------------
	proof, err := groth16.Prove(ccs, pk, fullWitness)
	if err != nil {
		panic(err)
	}

	// -----------------------------
	// 8. Verify
	// -----------------------------
	err = groth16.Verify(proof, vk, publicWitness)
	if err != nil {
		panic(err)
	}

	fmt.Println("✅ EdDSA signature verified inside zk circuit")
}
