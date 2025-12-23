package testing

import (
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/accumulator/merkle"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/signature/eddsa"
)

const (
	TreeDepth = 5 // supports 16 accounts
)

// ---------------------------------------------
// Circuit: SINGLE TRANSFER
// ---------------------------------------------
type SingleTransferCircuit struct {

	// -------- SECRET INPUTS --------

	// accounts before
	SenderBefore   AccountConstraints
	ReceiverBefore AccountConstraints

	// accounts after
	SenderAfter   AccountConstraints
	ReceiverAfter AccountConstraints

	// public keys
	SenderPubKey   eddsa.PublicKey
	ReceiverPubKey eddsa.PublicKey

	// transfer
	Transfer TransferConstraints

	// Merkle proofs
	SenderProofBefore   merkle.MerkleProof
	ReceiverProofBefore merkle.MerkleProof
	SenderProofAfter    merkle.MerkleProof
	ReceiverProofAfter  merkle.MerkleProof

	LeafSender   frontend.Variable
	LeafReceiver frontend.Variable

	// -------- PUBLIC INPUTS --------
	RootBefore frontend.Variable `gnark:",public"`
	RootAfter  frontend.Variable `gnark:",public"`
}

// ---------------------------------------------
// AccountConstraints
// ---------------------------------------------
type AccountConstraints struct {
	Index   frontend.Variable
	Nonce   frontend.Variable
	Balance frontend.Variable
	PubKey  eddsa.PublicKey `gnark:"-"`
}

// ---------------------------------------------
// TransferConstraints
// ---------------------------------------------
type TransferConstraints struct {
	Amount         frontend.Variable
	Nonce          frontend.Variable `gnark:"-"`
	SenderPubKey   eddsa.PublicKey   `gnark:"-"`
	ReceiverPubKey eddsa.PublicKey   `gnark:"-"`
	Signature      eddsa.Signature
}

// ---------------------------------------------
// Define
// ---------------------------------------------
func (c *SingleTransferCircuit) Define(api frontend.API) error {

	// bind pubkeys
	c.SenderBefore.PubKey = c.SenderPubKey
	c.SenderAfter.PubKey = c.SenderPubKey
	c.ReceiverBefore.PubKey = c.ReceiverPubKey
	c.ReceiverAfter.PubKey = c.ReceiverPubKey

	c.Transfer.Nonce = c.SenderBefore.Nonce
	c.Transfer.SenderPubKey = c.SenderPubKey
	c.Transfer.ReceiverPubKey = c.ReceiverPubKey

	hFunc, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}

	// ---------------------------------------------
	// Root consistency
	// ---------------------------------------------
	api.AssertIsEqual(c.RootBefore, c.SenderProofBefore.RootHash)
	api.AssertIsEqual(c.RootBefore, c.ReceiverProofBefore.RootHash)

	api.AssertIsEqual(c.RootAfter, c.SenderProofAfter.RootHash)
	api.AssertIsEqual(c.RootAfter, c.ReceiverProofAfter.RootHash)

	// ---------------------------------------------
	// Leaf consistency
	// ---------------------------------------------
	api.AssertIsEqual(c.SenderBefore.Index, c.LeafSender)
	api.AssertIsEqual(c.SenderAfter.Index, c.LeafSender)

	api.AssertIsEqual(c.ReceiverBefore.Index, c.LeafReceiver)
	api.AssertIsEqual(c.ReceiverAfter.Index, c.LeafReceiver)

	// ---------------------------------------------
	// Merkle proofs
	// ---------------------------------------------
	c.SenderProofBefore.VerifyProof(api, &hFunc, c.LeafSender)
	c.ReceiverProofBefore.VerifyProof(api, &hFunc, c.LeafReceiver)

	c.SenderProofAfter.VerifyProof(api, &hFunc, c.LeafSender)
	c.ReceiverProofAfter.VerifyProof(api, &hFunc, c.LeafReceiver)

	// ---------------------------------------------
	// Signature verification
	// ---------------------------------------------
	if err := verifyTransferSignature(api, c.Transfer, hFunc); err != nil {
		return err
	}

	// ---------------------------------------------
	// Account update rules
	// ---------------------------------------------
	verifyAccountUpdated(
		api,
		c.SenderBefore,
		c.ReceiverBefore,
		c.SenderAfter,
		c.ReceiverAfter,
		c.Transfer.Amount,
	)

	return nil
}

// ---------------------------------------------
// Signature verification (unchanged)
// ---------------------------------------------
func verifyTransferSignature(api frontend.API, t TransferConstraints, hFunc mimc.MiMC) error {

	hFunc.Reset()
	hFunc.Write(
		t.Nonce,
		t.Amount,
		t.SenderPubKey.A.X,
		t.SenderPubKey.A.Y,
		t.ReceiverPubKey.A.X,
		t.ReceiverPubKey.A.Y,
	)
	msg := hFunc.Sum()

	curve, err := twistededwards.NewEdCurve(api, tedwards.BN254)
	if err != nil {
		return err
	}

	hFunc.Reset()
	return eddsa.Verify(curve, t.Signature, msg, t.SenderPubKey, &hFunc)
}

// ---------------------------------------------
// Account update rules (unchanged)
// ---------------------------------------------
func verifyAccountUpdated(
	api frontend.API,
	from, to,
	fromUpdated, toUpdated AccountConstraints,
	amount frontend.Variable,
) {

	api.AssertIsEqual(api.Add(from.Nonce, 1), fromUpdated.Nonce)
	api.AssertIsEqual(to.Nonce, toUpdated.Nonce)

	api.AssertIsLessOrEqual(amount, from.Balance)

	api.AssertIsEqual(
		api.Sub(from.Balance, amount),
		fromUpdated.Balance,
	)

	api.AssertIsEqual(
		api.Add(to.Balance, amount),
		toUpdated.Balance,
	)
}
