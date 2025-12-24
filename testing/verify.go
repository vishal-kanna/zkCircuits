package testing

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"log"
	"math/big"

	"hash"

	"github.com/consensys/gnark-crypto/accumulator/merkletree"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	bn254mimc "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	cryptoeddsa "github.com/consensys/gnark-crypto/ecc/bn254/twistededwards/eddsa"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/signature/eddsa"
)

const (
	nbAccounts = 16 // Must match TreeDepth = 5 (2^5 = 32, but we use 16)
	// TreeDepth  = 5  // Merkle tree depth
)

func VerifyTesting() {
	// Initialize hash function
	hFunc := bn254mimc.NewMiMC()

	// Step 1: Generate test accounts with key pairs
	fmt.Println("Step 1: Generating accounts...")
	accounts, privKeys := generateAccounts(nbAccounts)

	// Sender is account 0, receiver is account 1
	senderIdx := uint64(0)
	receiverIdx := uint64(1)
	transferAmount := uint64(1)

	// Step 2: Build initial Merkle tree
	fmt.Println("Step 2: Building initial Merkle tree...")
	hashStateBefore := hashAccounts(accounts, hFunc)
	rootBefore, senderProofBefore, receiverProofBefore := buildMerkleProofs(
		hashStateBefore, hFunc, senderIdx, receiverIdx,
	)

	// Step 3: Create and sign transfer
	fmt.Println("Step 3: Creating and signing transfer...")
	transfer := createTransfer(
		transferAmount,
		accounts[senderIdx],
		accounts[receiverIdx],
		privKeys[senderIdx],
		hFunc,
	)

	// Step 4: Update accounts
	fmt.Println("Step 4: Updating accounts...")
	accountsAfter := make([]Account, nbAccounts)
	copy(accountsAfter, accounts)
	accountsAfter[senderIdx].nonce++
	accountsAfter[senderIdx].balance.Sub(&accountsAfter[senderIdx].balance, &transfer.amount)
	accountsAfter[receiverIdx].balance.Add(&accountsAfter[receiverIdx].balance, &transfer.amount)

	// Step 5: Build Merkle tree after update
	fmt.Println("Step 5: Building updated Merkle tree...")
	hashStateAfter := hashAccounts(accountsAfter, hFunc)
	rootAfter, senderProofAfter, receiverProofAfter := buildMerkleProofs(
		hashStateAfter, hFunc, senderIdx, receiverIdx,
	)

	// Step 6: Prepare circuit witness
	fmt.Println("Step 6: Preparing circuit witness...")
	assignment := prepareWitness(
		accounts[senderIdx], accounts[receiverIdx],
		accountsAfter[senderIdx], accountsAfter[receiverIdx],
		transfer,
		senderIdx, receiverIdx,
		rootBefore, rootAfter,
		senderProofBefore, receiverProofBefore,
		senderProofAfter, receiverProofAfter,
	)

	// Step 7: Compile circuit
	fmt.Println("Step 7: Compiling circuit...")
	var circuit SingleTransferCircuit
	circuit.ReceiverProofBefore.Path = make([]frontend.Variable, TreeDepth)
	circuit.SenderProofBefore.Path = make([]frontend.Variable, TreeDepth)
	circuit.ReceiverProofAfter.Path = make([]frontend.Variable, TreeDepth)
	circuit.SenderProofAfter.Path = make([]frontend.Variable, TreeDepth)
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuit)
	if err != nil {
		log.Fatal("Circuit compilation failed:", err)
	}
	fmt.Printf("Circuit compiled: %d constraints\n", ccs.GetNbConstraints())

	// Step 8: Setup (generate proving and verifying keys)
	fmt.Println("Step 8: Running trusted setup...")
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		log.Fatal("Setup failed:", err)
	}

	witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		log.Fatal("error while generating witness")
	}
	// Step 9: Generate proof
	fmt.Println("Step 9: Generating proof...")
	proof, err := groth16.Prove(ccs, pk, witness)
	if err != nil {
		log.Fatal("Proof generation failed:", err)
	}
	fmt.Println("✓ Proof generated successfully")

	// Step 10: Prepare public witness
	publicWitness, err := witness.Public()
	if err != nil {
		log.Fatal("Failed to extract public witness:", err)
	}

	// Step 11: Verify proof
	fmt.Println("Step 10: Verifying proof...")
	err = groth16.Verify(proof, vk, publicWitness)
	if err != nil {
		log.Fatal("Proof verification failed:", err)
	}
	fmt.Println("✓ Proof verified successfully!")
	fmt.Println("\n=== SUCCESS: Transfer proof generated and verified ===")

	var sender big.Int
	accountsAfter[0].balance.BigInt(&sender)
	var receiver big.Int
	accountsAfter[1].balance.BigInt(&receiver)
	fmt.Printf("sender: %v\n", sender)
	fmt.Printf("receiver: %v\n", receiver)
}

// Account represents a rollup account
type Account struct {
	index   uint64
	nonce   uint64
	balance fr.Element
	pubKey  cryptoeddsa.PublicKey
}

func (ac *Account) Serialize() []byte {
	var res [160]byte
	// Implementation similar to your provided code
	var frNonce, frIndex fr.Element
	frIndex.SetUint64(ac.index)
	frNonce.SetUint64(ac.nonce)

	buf := frIndex.Bytes()
	copy(res[0:32], buf[:])
	buf = frNonce.Bytes()
	copy(res[32:64], buf[:])
	buf = ac.balance.Bytes()
	copy(res[64:96], buf[:])
	buf = ac.pubKey.A.X.Bytes()
	copy(res[96:128], buf[:])
	buf = ac.pubKey.A.Y.Bytes()
	copy(res[128:160], buf[:])

	return res[:]
}

// generateAccounts creates test accounts with keypairs
func generateAccounts(n int) ([]Account, []cryptoeddsa.PrivateKey) {
	accounts := make([]Account, n)
	privKeys := make([]cryptoeddsa.PrivateKey, n)

	for i := 0; i < n; i++ {
		// Generate keypair
		privKey, err := cryptoeddsa.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		privKeys[i] = *privKey

		// Create account
		accounts[i] = Account{
			index:  uint64(i),
			nonce:  0,
			pubKey: privKey.PublicKey,
		}

		// Give initial balance to first 2 accounts
		if i < 2 {
			accounts[i].balance.SetUint64(100)
		}
	}

	return accounts, privKeys
}

// hashAccounts creates hashed state for Merkle tree
func hashAccounts(accounts []Account, h hash.Hash) []byte {
	hashState := make([]byte, h.Size()*len(accounts))

	for i, acc := range accounts {
		h.Reset()
		serialized := acc.Serialize()
		h.Write(serialized)
		hash := h.Sum(nil)
		copy(hashState[i*h.Size():(i+1)*h.Size()], hash)
	}

	return hashState
}

// buildMerkleProofs generates Merkle root and proofs for sender and receiver
func buildMerkleProofs(hashState []byte, h hash.Hash, senderIdx, receiverIdx uint64) (
	[]byte, [][]byte, [][]byte,
) {
	segmentSize := h.Size()

	// Build proof for sender
	buf := bytes.NewBuffer(hashState)
	root, senderProof, _, err := merkletree.BuildReaderProof(buf, h, segmentSize, senderIdx)
	if err != nil {
		log.Fatal(err)
	}

	// Build proof for receiver
	buf = bytes.NewBuffer(hashState)
	_, receiverProof, _, err := merkletree.BuildReaderProof(buf, h, segmentSize, receiverIdx)
	if err != nil {
		log.Fatal(err)
	}

	return root, senderProof, receiverProof
}

// createTransfer creates and signs a transfer
func createTransfer(
	amount uint64,
	sender, receiver Account,
	senderPrivKey cryptoeddsa.PrivateKey,
	h hash.Hash,
) struct {
	amount         fr.Element
	nonce          uint64
	senderPubKey   cryptoeddsa.PublicKey
	receiverPubKey cryptoeddsa.PublicKey
	signature      cryptoeddsa.Signature
} {
	var transfer struct {
		amount         fr.Element
		nonce          uint64
		senderPubKey   cryptoeddsa.PublicKey
		receiverPubKey cryptoeddsa.PublicKey
		signature      cryptoeddsa.Signature
	}

	transfer.amount.SetUint64(amount)
	transfer.nonce = sender.nonce
	transfer.senderPubKey = sender.pubKey
	transfer.receiverPubKey = receiver.pubKey

	// Sign the transfer
	h.Reset()
	var frNonce fr.Element
	frNonce.SetUint64(transfer.nonce)

	b := frNonce.Bytes()
	h.Write(b[:])
	b = transfer.amount.Bytes()
	h.Write(b[:])
	b = transfer.senderPubKey.A.X.Bytes()
	h.Write(b[:])
	b = transfer.senderPubKey.A.Y.Bytes()
	h.Write(b[:])
	b = transfer.receiverPubKey.A.X.Bytes()
	h.Write(b[:])
	b = transfer.receiverPubKey.A.Y.Bytes()
	h.Write(b[:])
	msg := h.Sum(nil)

	sigBytes, err := senderPrivKey.Sign(msg, h)
	if err != nil {
		log.Fatal(err)
	}

	if _, err := transfer.signature.SetBytes(sigBytes); err != nil {
		log.Fatal(err)
	}

	return transfer
}

// convertPublicKey converts crypto PublicKey to circuit PublicKey
func convertPublicKey(cryptoPubKey cryptoeddsa.PublicKey) eddsa.PublicKey {
	var circuitPubKey eddsa.PublicKey
	circuitPubKey.A.X = cryptoPubKey.A.X
	circuitPubKey.A.Y = cryptoPubKey.A.Y
	return circuitPubKey
}

// convertSignature converts crypto Signature to circuit Signature
func convertSignature(cryptoSig cryptoeddsa.Signature) eddsa.Signature {
	var circuitSig eddsa.Signature
	circuitSig.R.X = cryptoSig.R.X
	circuitSig.R.Y = cryptoSig.R.Y
	circuitSig.S = cryptoSig.S[:]
	return circuitSig
}

// prepareWitness creates the full circuit witness
func prepareWitness(
	senderBefore, receiverBefore Account,
	senderAfter, receiverAfter Account,
	transfer interface{},
	senderIdx, receiverIdx uint64,
	rootBefore, rootAfter []byte,
	senderProofBefore, receiverProofBefore [][]byte,
	senderProofAfter, receiverProofAfter [][]byte,
) *SingleTransferCircuit {

	t := transfer.(struct {
		amount         fr.Element
		nonce          uint64
		senderPubKey   cryptoeddsa.PublicKey
		receiverPubKey cryptoeddsa.PublicKey
		signature      cryptoeddsa.Signature
	})

	witness := &SingleTransferCircuit{
		// Accounts before
		SenderBefore: AccountConstraints{
			Index:   senderBefore.index,
			Nonce:   senderBefore.nonce,
			Balance: senderBefore.balance,
		},
		ReceiverBefore: AccountConstraints{
			Index:   receiverBefore.index,
			Nonce:   receiverBefore.nonce,
			Balance: receiverBefore.balance,
		},

		// Accounts after
		SenderAfter: AccountConstraints{
			Index:   senderAfter.index,
			Nonce:   senderAfter.nonce,
			Balance: senderAfter.balance,
		},
		ReceiverAfter: AccountConstraints{
			Index:   receiverAfter.index,
			Nonce:   receiverAfter.nonce,
			Balance: receiverAfter.balance,
		},

		// Public keys - convert from crypto types to circuit types
		SenderPubKey:   convertPublicKey(t.senderPubKey),
		ReceiverPubKey: convertPublicKey(t.receiverPubKey),

		// Transfer - convert signature from crypto type to circuit type
		Transfer: TransferConstraints{
			Amount:    t.amount,
			Signature: convertSignature(t.signature),
		},

		// Leaf indices
		LeafSender:   senderIdx,
		LeafReceiver: receiverIdx,

		// Public inputs
		RootBefore: rootBefore,
		RootAfter:  rootAfter,
	}

	// Set Merkle proofs
	witness.SenderProofBefore.Path = make([]frontend.Variable, len(senderProofBefore))
	witness.ReceiverProofBefore.Path = make([]frontend.Variable, len(receiverProofBefore))
	witness.SenderProofAfter.Path = make([]frontend.Variable, len(senderProofAfter))
	witness.ReceiverProofAfter.Path = make([]frontend.Variable, len(receiverProofAfter))

	witness.SenderProofBefore.RootHash = rootBefore
	witness.ReceiverProofBefore.RootHash = rootBefore
	witness.SenderProofAfter.RootHash = rootAfter
	witness.ReceiverProofAfter.RootHash = rootAfter

	for i := 0; i < len(senderProofBefore); i++ {
		witness.SenderProofBefore.Path[i] = senderProofBefore[i]
		witness.ReceiverProofBefore.Path[i] = receiverProofBefore[i]
		witness.SenderProofAfter.Path[i] = senderProofAfter[i]
		witness.ReceiverProofAfter.Path[i] = receiverProofAfter[i]
	}

	return witness
}
