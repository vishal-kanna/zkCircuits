package mimc

import (
	"log"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func MimcVerify() {

	var circuit HashCircuit
	ccs, _ := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuit)

	// fmt.Println("ccs--------", ccs)
	pk, vk, _ := groth16.Setup(ccs)

	hash := computeMiMC(big.NewInt(10))
	assignment := HashCircuit{PreImage: big.NewInt(10), Hash: hash}

	witness, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		log.Fatal("error while generating witness")
	}

	publicWitness, err := witness.Public()
	if err != nil {
		log.Fatal("error while generating Public witness")
	}
	proof, err := groth16.Prove(ccs, pk, witness)

	if err != nil {
		log.Fatal("error while generating the proof")
	}

	err = groth16.Verify(proof, vk, publicWitness)

	if err != nil {
		log.Fatal("error while verifying the proof")
	}
}
