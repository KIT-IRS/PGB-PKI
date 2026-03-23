package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"fmt"
	"math/big"

	"github.com/bnb-chain/tss-lib/v2/tss"
)

func main() {
	hexX := "6e54a2dbf5a9ca1f837892e187c11fba028ec1971c0a0a0af39eaf9dd8fb0e0d"
	hexY := "97f702449d721cc27b43d85e61ae2ab2c604d4d95d11e4ec1a9394292c852360"
	hexR := "1bbfb9c97d89a79c19935487fb17d0064d82af2a9ceb35f3d4d86c70a7f3cc01"
	hexS := "1fd57aa49cd463c1fb34ae4ca9525779ff86fe3204a97c542e370d187c0b6395"
	originalData := []byte("node5-public-key-placeholder")

	pub := ecdsa.PublicKey{
		Curve: tss.S256(),
		X:     new(big.Int).SetBytes(decodeHex(hexX)),
		Y:     new(big.Int).SetBytes(decodeHex(hexY)),
	}

	digest := sha256.Sum256(originalData)
	r := new(big.Int).SetBytes(decodeHex(hexR))
	s := new(big.Int).SetBytes(decodeHex(hexS))

	isValid := ecdsa.Verify(&pub, digest[:], r, s)
	fmt.Printf("Ist die dCA Signatur valide? %v\n", isValid)
}

func decodeHex(s string) []byte {
	b := new(big.Int)
	b.SetString(s, 16)
	return b.Bytes()
}
