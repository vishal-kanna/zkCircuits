package merkle

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"math"
	"math/big"

	"github.com/consensys/gnark-crypto/accumulator/merkletree"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/hash"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func MerkleCircuitVerify() {
	// var circuit MerkleCircuit
	// ccs, _ := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuit)

	// // fmt.Println("ccs--------", ccs)
	// pk, vk, _ := groth16.Setup(ccs)

	// -----------------------------
	// 1. Merkle tree parameters
	// -----------------------------
	numLeaves := 2
	depth := int(math.Log2(float64(numLeaves)))
	curve := ecc.BN254
	hashFunc := hash.MIMC_BN254
	segmentSize := 32

	// prepare leaves buffer
	mod := curve.ScalarField()
	modNbBytes := len(mod.Bytes())

	var buf bytes.Buffer
	// for i := 0; i < numLeaves; i++ {
	// 	leaf, _ := rand.Int(rand.Reader, mod)
	// 	b := leaf.Bytes()
	// 	buf.Write(make([]byte, modNbBytes-len(b)))
	// 	buf.Write(b)
	// }

	var leaves []*big.Int
	for i := 0; i < numLeaves; i++ {
		leaf, _ := rand.Int(rand.Reader, mod)
		leaves = append(leaves, leaf)
		b := leaf.Bytes()
		buf.Write(make([]byte, modNbBytes-len(b)))
		buf.Write(b)
	}

	// build Merkle proof for leaf index 0
	proofIndex := uint64(0)
	hGo := hashFunc.New()
	merkleRoot, proofPath, numLeavesOut, err := merkletree.BuildReaderProof(&buf, hGo, segmentSize, proofIndex)
	if err != nil {
		panic(err)
	}
	if numLeavesOut == 0 {
		panic("numLeavesOut is zero")
	}

	// -----------------------------
	// 2. Compile circuit
	// -----------------------------
	var circuit MerkleCircuit
	circuit.Proof.Path = make([]frontend.Variable, depth+1)

	ccs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &circuit)
	if err != nil {
		panic(err)
	}

	// -----------------------------
	// 3. Build witness
	// -----------------------------
	var witness MerkleCircuit
	witness.LeafData = frontend.Variable(leaves[proofIndex])
	witness.Index = frontend.Variable(proofIndex)
	witness.Proof.RootHash = frontend.Variable(merkleRoot)
	witness.Proof.Path = make([]frontend.Variable, depth+1)
	for i := 0; i < depth+1; i++ {
		witness.Proof.Path[i] = frontend.Variable(proofPath[i])
	}

	fullWitness, err := frontend.NewWitness(&witness, curve.ScalarField())
	if err != nil {
		panic(err)
	}

	publicWitness, err := fullWitness.Public()
	if err != nil {
		panic(err)
	}

	// -----------------------------
	// 4. Setup Groth16
	// -----------------------------
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		panic(err)
	}

	// -----------------------------
	// 5. Generate proof
	// -----------------------------
	proof, err := groth16.Prove(ccs, pk, fullWitness)
	if err != nil {
		panic(err)
	}

	// -----------------------------
	// 6. Verify proof
	// -----------------------------
	err = groth16.Verify(proof, vk, publicWitness)
	if err != nil {
		panic(err)
	}

	fmt.Println("✅ Merkle proof verified inside zk circuit")

}
