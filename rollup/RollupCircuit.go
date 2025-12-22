package rollup

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/accumulator/merkle"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/signature/eddsa"
)

// this is the leaf data
type Account struct {
	Index     frontend.Variable
	Balance   frontend.Variable
	PublicKey eddsa.PublicKey
	Nonce     frontend.Variable
}

// TransferConstraints transfer encoded as constraints
type TransferConstraints struct {
	Amount         frontend.Variable
	Nonce          frontend.Variable `gnark:"-"`
	SenderPubKey   eddsa.PublicKey   `gnark:"-"`
	ReceiverPubKey eddsa.PublicKey   `gnark:"-"`
	Signature      eddsa.Signature
}

type RollupCircuit struct {

	// // list of accounts involved before the update and its publickey
	// SenderAccountsBefore   Account
	// ReceiverAccountsBefore Account
	// PublicKeySender        eddsa.PublicKey

	// // List of accounts involved after the update and its publickey
	// SenderAccountAfter   Account
	// ReceiverAccountAfter Account
	// PublicKeyReceiver    eddsa.PublicKey

	// Transfer from 1 accoun to another
	// Transfer TransferConstraints

	MerkleProofReceiverBefore merkle.MerkleProof
	// MerkleProofReceiverAfter  merkle.MerkleProof
	MerkleProofSenderBefore merkle.MerkleProof
	// MerkleProofSenderAfter    merkle.MerkleProof
	LeafReceiver frontend.Variable
	LeafSender   frontend.Variable

	RootHashesBefore frontend.Variable
	// RootHashesAfter  frontend.Variable
}

// func (c *RollupCircuit) postInit() {

// 	c.SenderAccountsBefore.PublicKey = c.PublicKeySender
// 	c.ReceiverAccountsBefore.PublicKey = c.PublicKeyReceiver

// 	c.ReceiverAccountAfter.PublicKey = c.PublicKeyReceiver
// 	c.SenderAccountAfter.PublicKey = c.PublicKeySender

//		c.Transfer.Nonce = c.SenderAccountsBefore.Nonce
//		c.Transfer.ReceiverPubKey = c.PublicKeyReceiver
//		c.Transfer.SenderPubKey = c.PublicKeySender
//	}
func (c *RollupCircuit) Define(api frontend.API) error {
	// c.postInit()
	//
	hFunc, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}

	// the root hashes of the Merkle path must match the public ones given in the circuit
	api.AssertIsEqual(c.RootHashesBefore, c.MerkleProofReceiverBefore.RootHash)
	api.AssertIsEqual(c.RootHashesBefore, c.MerkleProofSenderBefore.RootHash)

	// api.AssertIsEqual(c.RootHashesAfter, c.MerkleProofReceiverAfter.RootHash)
	// api.AssertIsEqual(c.RootHashesAfter, c.MerkleProofSenderAfter.RootHash)

	// // the leafs of the Merkle proofs must match the index of the accounts
	// api.AssertIsEqual(c.ReceiverAccountsBefore.Index, c.LeafReceiver)
	// api.AssertIsEqual(c.SenderAccountsBefore.Index, c.LeafSender)
	// api.AssertIsEqual(c.ReceiverAccountAfter.Index, c.LeafReceiver)
	// api.AssertIsEqual(c.SenderAccountAfter.Index, c.LeafSender)

	// //verify the inclusion proofs
	c.MerkleProofReceiverBefore.VerifyProof(api, &hFunc, c.LeafReceiver)
	c.MerkleProofSenderBefore.VerifyProof(api, &hFunc, c.LeafSender)
	// c.MerkleProofReceiverAfter.VerifyProof(api, &hFunc, c.LeafReceiver)
	// c.MerkleProofSenderAfter.VerifyProof(api, &hFunc, c.LeafSender)

	// err = verifySignature(api, c.Transfer, hFunc)
	// if err != nil {
	// 	return err
	// }

	// verifyAccountUpdated(api, c.SenderAccountsBefore, c.ReceiverAccountsBefore, c.SenderAccountAfter, c.ReceiverAccountAfter, c.Transfer.Amount)
	return nil
}

// func verifySignature(api frontend.API, transfer TransferConstraints, hfunc mimc.MiMC) error {
// 	hfunc.Reset()

// 	hfunc.Write(transfer.Nonce, transfer.Amount, transfer.SenderPubKey.A.X, transfer.SenderPubKey.A.Y, transfer.ReceiverPubKey.A.X, transfer.ReceiverPubKey.A.Y)
// 	htransfer := hfunc.Sum()
// 	curve, err := twistededwards.NewEdCurve(api, tedwards.BN254)
// 	if err != nil {
// 		return err
// 	}
// 	hfunc.Reset()

// 	err = eddsa.Verify(curve, transfer.Signature, htransfer, transfer.SenderPubKey, &hfunc)
// 	if err != nil {
// 		return err
// 	}
// 	return nil
// }

// func verifyAccountUpdated(api frontend.API, from, to, fromUpdated, toUpdated Account, amount frontend.Variable) {

// 	// ensure that nonce is correctly updated
// 	nonceUpdated := api.Add(from.Nonce, 1)
// 	api.AssertIsEqual(nonceUpdated, fromUpdated.Nonce)
// 	api.AssertIsEqual(to.Nonce, toUpdated.Nonce)

// 	// ensures that the amount is less than the balance
// 	api.AssertIsLessOrEqual(amount, from.Balance)

// 	// ensure that balance is correctly updated
// 	fromBalanceUpdated := api.Sub(from.Balance, amount)
// 	api.AssertIsEqual(fromBalanceUpdated, fromUpdated.Balance)

// 	toBalanceUpdated := api.Add(to.Balance, amount)
// 	api.AssertIsEqual(toBalanceUpdated, toUpdated.Balance)

// }
