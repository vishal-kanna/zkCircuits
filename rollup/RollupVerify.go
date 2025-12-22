package rollup

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"math"
	"math/big"

	"github.com/consensys/gnark-crypto/accumulator/merkletree"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/twistededwards/eddsa"
	"github.com/consensys/gnark-crypto/hash"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// Create an account with deterministic balance and key
func CreateAccount(idx int) Account {
	var acc Account
	acc.Index = uint64(idx)
	acc.Balance = big.NewInt(int64(20 + idx))
	acc.Nonce = uint64(idx)

	priv, _ := eddsa.GenerateKey(rand.Reader)
	PublicKey := priv.PublicKey
	_ = *priv
	acc.PublicKey.A.X = PublicKey.A.X
	acc.PublicKey.A.Y = PublicKey.A.Y
	return acc
}

func RollupVerify() {

	// ------------------------------------------------
	// 1. Merkle parameters
	// ------------------------------------------------
	numLeaves := 2
	depth := int(math.Log2(float64(numLeaves)))

	curve := ecc.BN254
	hashFunc := hash.MIMC_BN254
	segmentSize := 32 // each leaf is 32 bytes

	// ------------------------------------------------
	// 2. Build leaves (leaf = last byte = index)
	// ------------------------------------------------
	var buf bytes.Buffer

	var accounts []Account
	for i := range numLeaves {
		acc := CreateAccount(i)
		accounts = append(accounts, acc)
		leaf := make([]byte, segmentSize) // 32 bytes zeroed
		leaf[segmentSize-1] = byte(i)     // leaf value = i
		buf.Write(leaf)
	}

	fmt.Println("accounts--------", accounts)
	buf1 := bytes.NewBuffer(buf.Bytes())
	buf2 := bytes.NewBuffer(buf.Bytes())

	// ------------------------------------------------
	// 3. Build Merkle proofs for sender and receiver
	// ------------------------------------------------
	hGo := hashFunc.New()

	root, senderPath, _, err := merkletree.BuildReaderProof(buf1, hGo, segmentSize, 0)
	if err != nil {
		panic(err)
	}

	root, receiverPath, _, err := merkletree.BuildReaderProof(buf2, hGo, segmentSize, 1)
	if err != nil {
		panic(err)
	}

	// ------------------------------------------------
	// 4. Compile circuit
	// ------------------------------------------------
	var circuit RollupCircuit

	// Allocate correct path length
	circuit.MerkleProofSenderBefore.Path = make([]frontend.Variable, depth+1)
	circuit.MerkleProofReceiverBefore.Path = make([]frontend.Variable, depth+1)

	ccs, err := frontend.Compile(
		curve.ScalarField(),
		r1cs.NewBuilder,
		&circuit,
	)
	if err != nil {
		panic(err)
	}

	// ------------------------------------------------
	// 5. Build witness
	// ------------------------------------------------
	var witness RollupCircuit

	// Leaf values (last byte of each 32-byte leaf)
	witness.LeafSender = frontend.Variable(0)
	witness.LeafReceiver = frontend.Variable(1)

	witness.RootHashesBefore = root
	witness.MerkleProofSenderBefore.RootHash = frontend.Variable(root)
	witness.MerkleProofReceiverBefore.RootHash = frontend.Variable(root)

	// Allocate witness path arrays
	witness.MerkleProofSenderBefore.Path = make([]frontend.Variable, depth+1)
	witness.MerkleProofReceiverBefore.Path = make([]frontend.Variable, depth+1)

	for i := 0; i < depth+1; i++ {
		witness.MerkleProofSenderBefore.Path[i] = senderPath[i]
		witness.MerkleProofReceiverBefore.Path[i] = receiverPath[i]
	}

	fullWitness, err := frontend.NewWitness(&witness, curve.ScalarField())
	if err != nil {
		panic(err)
	}

	publicWitness, err := fullWitness.Public()
	if err != nil {
		panic(err)
	}

	// ------------------------------------------------
	// 6. Setup, prove, verify
	// ------------------------------------------------
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		panic(err)
	}

	proof, err := groth16.Prove(ccs, pk, fullWitness)
	if err != nil {
		panic(err)
	}

	err = groth16.Verify(proof, vk, publicWitness)
	if err != nil {
		panic(err)
	}

	fmt.Println("✅ Merkle proof verified in zk circuit")
}
