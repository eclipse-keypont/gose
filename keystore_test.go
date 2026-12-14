// SPDX-FileCopyrightText: 2026 Thales Group and the gose Contributors
// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package gose

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/eclipse-keypont/gose/jose"
)

func BenchmarkNewTrustKeyStore(b *testing.B) {
	// Setup
	b.Helper()
	keys := map[string]jose.Jwk{
		"issuer": &jose.PublicRsaKey{},
	}
	for _, key := range keys {
		key.SetKid("123456")
	}
	for i := 0; i < b.N; i++ {
		_, _ = NewTrustKeyStore(keys)

	}
}

func TestNewTrustKeyStore(t *testing.T) {
	// Setup
	keys := map[string]jose.Jwk{
		"issuer": &jose.PublicRsaKey{},
	}
	for _, key := range keys {
		key.SetKid("123456")
	}
	// Act
	store, err := NewTrustKeyStore(keys)

	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, store)
}

func TestNewTrustKeyStoreNoKid(t *testing.T) {
	// Setup
	keys := map[string]jose.Jwk{
		"issuer": &jose.PublicRsaKey{},
	}

	// Act
	store, err := NewTrustKeyStore(keys)

	// Assert
	assert.Error(t, err, ErrInvalidKey)
	assert.Nil(t, store)
}

func TestAddExisting(t *testing.T) {
	// Setup
	keys := map[string]jose.Jwk{
		"issuer": &jose.PublicRsaKey{},
	}
	for _, key := range keys {
		key.SetKid("123456")
	}
	// Act
	store, err := NewTrustKeyStore(keys)

	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, store)

	for issuer, jwk := range keys {
		err = store.Add(issuer, jwk)
	}

	// Assert
	assert.NoError(t, err)

}

func TestRemove(t *testing.T) {
	// Setup
	keys := map[string]jose.Jwk{
		"issuer": &jose.PublicRsaKey{},
	}
	for _, key := range keys {
		key.SetKid("123456")
	}
	// Act
	store, err := NewTrustKeyStore(keys)

	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, store)

	for issuer, jwk := range keys {
		result := store.Remove(issuer, jwk.Kid())
		assert.True(t, result)
	}

}

func TestRemoveNoKey(t *testing.T) {
	// Setup
	keys := map[string]jose.Jwk{
		"issuer": &jose.PublicRsaKey{},
	}
	for _, key := range keys {
		key.SetKid("123456")
	}
	// Act
	store, err := NewTrustKeyStore(keys)

	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, store)

	result := store.Remove("invalid", "98765")
	assert.False(t, result)

}

func TestGet(t *testing.T) {
	// Setup: a real RSA public key, since Get now resolves it through NewVerificationKey,
	// which validates the modulus and exponent.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwk, err := JwkFromPublicKey(rsaKey.Public(), validVerificationOps, nil)
	require.NoError(t, err)
	jwk.SetKid("123456")
	jwk.SetAlg(jose.AlgRS512)
	keys := map[string]jose.Jwk{"issuer": jwk}

	// Act
	store, err := NewTrustKeyStore(keys)

	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, store)

	key, err := store.Get(context.Background(), "issuer", "123456")
	assert.NotNil(t, key)
	assert.Nil(t, err)

}

func TestGetFail(t *testing.T) {
	// Setup
	keys := map[string]jose.Jwk{
		"issuer": &jose.PublicRsaKey{},
	}
	for _, key := range keys {
		key.SetKid("123456")
		key.SetAlg(jose.AlgRS512)
		key.SetOps(validVerificationOps)
	}
	// Act
	store, err := NewTrustKeyStore(keys)

	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, store)

	key, err := store.Get(context.Background(), "unknown", "98765")
	assert.Nil(t, key)
	assert.Equal(t, ErrUnknownKey, err)
}
