// SPDX-FileCopyrightText: 2026 Thales Group and the gose Contributors
// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package gose

import (
	"bytes"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"

	"log/slog"

	"github.com/eclipse-keypont/gose/jose"
)

// SigningKeyImpl implements a RSA signing key
type SigningKeyImpl struct {
	jwk   jose.Jwk
	key   crypto.Signer
	certs []*x509.Certificate
	// ops and alg are captured at construction. Authorization and algorithm selection
	// must not read the mutable JWK: jwk.Ops()/jwk.Alg() return the JWK's own fields, so
	// a caller holding the JWK could widen the key's key_ops or relabel its alg after
	// construction and turn the key into a signing oracle (CWE-471).
	ops []jose.KeyOps
	alg jose.Alg
}

// algToOptsMap maps each supported signing algorithm to its crypto.SignerOpts.
// Initialized once at package startup — treat as read-only; mutating it is a data race.
var algToOptsMap = map[jose.Alg]crypto.SignerOpts{
	jose.AlgPS256: &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256},
	jose.AlgPS384: &rsa.PSSOptions{SaltLength: 48, Hash: crypto.SHA384},
	jose.AlgPS512: &rsa.PSSOptions{SaltLength: 64, Hash: crypto.SHA512},
	jose.AlgRS256: crypto.SHA256,
	jose.AlgRS384: crypto.SHA384,
	jose.AlgRS512: crypto.SHA512,
	jose.AlgES256: &ECDSAOptions{Hash: crypto.SHA256, keySizeBytes: 32, curveBits: 256, curve: elliptic.P256()},
	jose.AlgES384: &ECDSAOptions{Hash: crypto.SHA384, keySizeBytes: 48, curveBits: 384, curve: elliptic.P384()},
	jose.AlgES512: &ECDSAOptions{Hash: crypto.SHA512, keySizeBytes: 66, curveBits: 521, curve: elliptic.P521()},
}

// signerOptsForAlg resolves the crypto.SignerOpts for a signing algorithm.
//
// LoadPrivateKey also admits the RSAES-OAEP algorithms, because decryption keys go
// through it too, but those have no entry in algToOptsMap. Indexing the map directly
// yields a nil interface whose HashFunc() panics, so a JWK labelled "RSA-OAEP" with a
// "sign" key_op used to crash Sign. Every lookup goes through here instead.
func signerOptsForAlg(alg jose.Alg) (crypto.SignerOpts, error) {
	opts, ok := algToOptsMap[alg]
	if !ok {
		return nil, ErrInvalidAlgorithm
	}
	return opts, nil
}

var validSignerOps = []jose.KeyOps{
	jose.KeyOpsSign,
}

var validEncryptionOps = []jose.KeyOps{
	jose.KeyOpsEncrypt,
}

var validDecryptionOps = []jose.KeyOps{
	jose.KeyOpsDecrypt,
}

const rsaPrivateKeyPemType = "RSA PRIVATE KEY"

// NewSigningKey returns a SignignKey for a jose.JWK with required jwk operations
func NewSigningKey(jwk jose.Jwk, required []jose.KeyOps) (SigningKey, error) {
	/* Check jwk can be used to sign */
	ops := intersection(validSignerOps, jwk.Ops())
	if len(ops) == 0 {
		return nil, ErrInvalidOperations
	}
	// Refuse algorithms that cannot sign (e.g. RSA-OAEP) here, not in Sign.
	if _, err := signerOptsForAlg(jwk.Alg()); err != nil {
		return nil, err
	}
	/* Load the jwk */
	k, err := LoadPrivateKey(jwk, required)
	if err != nil {
		return nil, err
	}

	switch jwk.(type) {
	case *jose.PrivateRsaKey:
		return &SigningKeyImpl{jwk: jwk, key: k, certs: jwk.X5C(), ops: cloneOps(jwk.Ops()), alg: jwk.Alg()}, nil
	case *jose.PrivateEcKey:
		return &ECDSASigningKey{jwk: jwk, key: k, certs: jwk.X5C(), ops: cloneOps(jwk.Ops()), alg: jwk.Alg()}, nil
	default:
		return nil, ErrInvalidKeyType
	}
}

// Key returns the crypto.Signer
func (signer *SigningKeyImpl) Key() crypto.Signer {
	return signer.key
}

// Operations returns the allowed operations for the SigningKey
func (signer *SigningKeyImpl) Operations() []jose.KeyOps {
	return cloneOps(signer.ops)
}

// Kid returns the jwk id
func (signer *SigningKeyImpl) Kid() string {
	/* JIT jwk load. */
	return signer.jwk.Kid()
}

// Jwk returns the JWK
func (signer *SigningKeyImpl) Jwk() (jose.Jwk, error) {
	return signer.jwk, nil
}

// Algorithm returns the Algorithm
func (signer *SigningKeyImpl) Algorithm() jose.Alg {
	return signer.alg
}

// Marshal marshal the key to a JWK string, or error
func (signer *SigningKeyImpl) Marshal() (string, error) {
	return JwkToString(signer.jwk)
}

// MarshalPem marshal the key to a PEM string, or error
func (signer *SigningKeyImpl) MarshalPem() (string, error) {
	var pemType string
	var derEncoded []byte
	switch k := signer.key.(type) {
	case *rsa.PrivateKey:
		pemType = rsaPrivateKeyPemType
		derEncoded = x509.MarshalPKCS1PrivateKey(k)
	default:
		return "", ErrUnsupportedKeyType
	}
	block := pem.Block{
		Type:  pemType,
		Bytes: derEncoded,
	}
	output := bytes.Buffer{}
	if err := pem.Encode(&output, &block); err != nil {
		return "", err
	}
	return output.String(), nil
}

// Sign perform signing operations on data, or error
func (signer *SigningKeyImpl) Sign(requested jose.KeyOps, data []byte) ([]byte, error) {
	/* Verify the operation being requested is supported by the captured policy. */
	ops := intersection(validSignerOps, signer.ops)
	if !isSubset(ops, []jose.KeyOps{requested}) {
		return nil, ErrInvalidOperations
	}
	opts, err := signerOptsForAlg(signer.alg)
	if err != nil {
		return nil, err
	}
	/* Calculate digest. */
	digester := opts.HashFunc().New()
	if _, err := digester.Write(data); err != nil {
		slog.Error("hash write error", "err", err)
		return nil, err
	}
	digest := digester.Sum(nil)
	return signer.key.Sign(rand.Reader, digest, opts)
}

// Certificates of signing key
func (signer *SigningKeyImpl) Certificates() []*x509.Certificate {
	return signer.certs
}

// Verifier verification key for signing jwk
func (signer *SigningKeyImpl) Verifier() (VerificationKey, error) {
	publicJwk, err := PublicFromPrivate(signer.jwk)
	if err != nil {
		return nil, err
	}
	return NewVerificationKey(publicJwk)
}
