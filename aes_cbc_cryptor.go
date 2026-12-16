// SPDX-FileCopyrightText: 2026 Thales Group and the gose Contributors
// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package gose

import (
	"crypto/cipher"

	"github.com/eclipse-keypont/gose/jose"
)

// AesCbcCryptor provides AES CBC encryption and decryption functions.
// It implements BlockEcryptionKey
type AesCbcCryptor struct {
	kid         string
	alg         jose.Alg
	blockCipher cipher.BlockMode
}

// NewAesCbcCryptor create a new instance of an AesCbcCryptor from the supplied parameters.
// It implements AeadEncryptionKey
func NewAesCbcCryptor(blockCipher cipher.BlockMode, kid string, alg jose.Alg) BlockEncryptionKey {
	return &AesCbcCryptor{
		kid:         kid,
		alg:         alg,
		blockCipher: blockCipher,
	}
}

func (cryptor *AesCbcCryptor) trimSize(input []byte) (res []byte) {
	// Bound before allocating: the padded buffer is larger than the input, so an
	// oversized plaintext would otherwise be copied into an even larger allocation.
	if len(input) > MaxPlaintextSize {
		return nil
	}
	blockSize := cryptor.blockCipher.BlockSize()
	if len(input)%blockSize != 0 {
		multiplier := len(input) / blockSize
		res = make([]byte, (multiplier+1)*blockSize)
		copy(res, input)
		return
	}
	return input
}

// Kid returns the identity of the key.
func (cryptor *AesCbcCryptor) Kid() string {
	return cryptor.kid
}

// Algorithm returns the algorithm this key can be used with.
func (cryptor *AesCbcCryptor) Algorithm() jose.Alg {
	return cryptor.alg
}

func getDestinationSize(inputLength int, blockSize int) int {
	var finalSize int
	if multiplier := inputLength / blockSize; multiplier > 0 {
		finalSize = multiplier*blockSize + blockSize
	} else {
		finalSize = blockSize
	}
	return finalSize
}

// Seal encrypts the given plaintext returning the ciphertext.
func (cryptor *AesCbcCryptor) Seal(plaintext []byte) []byte {
	// Bound before allocating: the destination is sized from the plaintext, and this
	// interface has no error return, so an oversized input yields nil.
	if len(plaintext) > MaxPlaintextSize {
		return nil
	}
	src := cryptor.trimSize(plaintext)
	dstSize := getDestinationSize(len(plaintext), cryptor.blockCipher.BlockSize())
	dst := make([]byte, dstSize)
	cryptor.blockCipher.CryptBlocks(dst, src)
	return dst
}

// Open decrypts the given ciphertext returning the plaintext.
//
// The ciphertext must be a whole number of blocks; cipher.BlockMode.CryptBlocks panics
// otherwise, and this interface has no error return, so a misaligned input yields nil.
// Callers decrypting a JWE never reach this: JweDirectDecryptorBlock verifies the tag
// and checks the alignment first.
func (cryptor *AesCbcCryptor) Open(ciphertext []byte) []byte {
	// Bound before allocating: the destination is at least as large as the input, and
	// this interface has no error return, so an oversized input yields nil.
	if len(ciphertext) > MaxPlaintextSize {
		return nil
	}
	if len(ciphertext)%cryptor.blockCipher.BlockSize() != 0 {
		return nil
	}
	dstSize := getDestinationSize(len(ciphertext), cryptor.blockCipher.BlockSize())
	dst := make([]byte, dstSize)
	cryptor.blockCipher.CryptBlocks(dst, ciphertext)
	return dst
}
