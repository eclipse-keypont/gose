// SPDX-FileCopyrightText: 2026 Thales Group and the gose Contributors
// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package gose

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/eclipse-keypont/gose/jose"
)

const (
	/* The below jwt contains the following generated @ https://jwt.io/:
		header:
			- typ: JWT
		    - alg: PS256/ES256
			- kid: 12345
		claims:
			- sub: 1234567890,
	 		- aud: test,
	 		- jti: 31c8767d-6732-4db4-b488-21cf34e5412d,
			- iat: 1514977397,
	 		- exp: 1514980997,
		    - nbf: 1514980997
	*/
	rsaValidJwtPayload         = "eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCIsICJraWQiOiIxMjM0NSJ9Cg.eyJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjoidGVzdCIsImp0aSI6IjMxYzg3NjdkLTY3MzItNGRiNC1iNDg4LTIxY2YzNGU1NDEyZCIsImlhdCI6MTUxNDk3NzM5NywibmJmIjoxNTE0OTc3Mzk3LCJleHAiOjE1MTQ5ODA5OTd9Cg"
	rsaValidJwtSignature       = "q0BpUU1b3rMraJR0dWGdpEffEBjmDhwT9O1AnSjvDGM"
	rsaValidJwt                = rsaValidJwtPayload + "." + rsaValidJwtSignature
	rsaValidJwtAlg             = jose.AlgPS256
	validJwtKid                = "12345"
	validJwtSub                = "1234567890"
	validJwtAud                = "test"
	validJwtJti                = "31c8767d-6732-4db4-b488-21cf34e5412d"
	validJwtIat          int64 = 1514977397
	validJwtNbf          int64 = 1514977397
	validJwtExp          int64 = 1514980997
)

func unixStartTime() time.Time {
	return time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
}

func atUnix(ts int64) func() time.Time {
	return func() time.Time {
		return unixStartTime().Add(time.Duration(ts) * time.Second)
	}
}

type MockedTrustKeyStore struct {
	mock.Mock
}

func (store *MockedTrustKeyStore) Add(issuer string, jwk jose.Jwk) error {
	args := store.Called(issuer, jwk)
	return args.Error(0)
}

func (store *MockedTrustKeyStore) Remove(issuer, kid string) bool {
	args := store.Called(issuer, kid)
	return args.Bool(0)
}

func (store *MockedTrustKeyStore) Get(_ context.Context, issuer, kid string) (VerificationKey, error) {
	args := store.Called(issuer, kid)
	return args.Get(0).(VerificationKey), args.Error(1)
}

type MockedVerificationKey struct {
	mock.Mock
}

func (key *MockedVerificationKey) Algorithm() jose.Alg {
	return key.Called().Get(0).(jose.Alg)
}

func (key *MockedVerificationKey) Kid() string {
	return key.Called().Get(0).(string)
}

func (key *MockedVerificationKey) Jwk() (jose.Jwk, error) {
	args := key.Called()
	return args.Get(0).(jose.Jwk), args.Error(1)
}

func (key *MockedVerificationKey) Marshal() (string, error) {
	args := key.Called()
	return args.String(0), args.Error(1)
}

func (key *MockedVerificationKey) MarshalPem() (string, error) {
	args := key.Called()
	return args.String(0), args.Error(1)
}

func (key *MockedVerificationKey) Certificates() []*x509.Certificate {
	return key.Called().Get(0).([]*x509.Certificate)
}

func (key *MockedVerificationKey) Verify(operation jose.KeyOps, data []byte, signature []byte) bool {
	args := key.Called(operation, data, signature)
	return args.Bool(0)
}

func TestNewJwtVerifier(t *testing.T) {
	// Setup
	ks := MockedTrustKeyStore{}

	// Act
	verifier := NewJwtVerifier(&ks)

	// Assert
	require.NotNil(t, verifier)
	assert.Equal(t, &ks, verifier.store)
}

func TestJwtVerifierImpl_Verify(t *testing.T) {
	// Setup
	key := MockedVerificationKey{}
	signatureBytes, err := base64.RawURLEncoding.DecodeString(rsaValidJwtSignature)
	require.NoError(t, err)
	key.On("Verify", jose.KeyOpsVerify, []byte(rsaValidJwtPayload), signatureBytes).Return(true)
	key.On("Algorithm").Return(rsaValidJwtAlg)
	key.On("Kid").Return(validJwtKid)
	ks := MockedTrustKeyStore{}
	ks.On("Get", mock.Anything, validJwtKid).Return(&key, nil)
	verifier := NewJwtVerifier(&ks)
	verifier.now = atUnix(validJwtNbf)

	// Act
	kid, claimSet, err := verifier.Verify(rsaValidJwt, []string{"test"})

	// Assert
	require.NoError(t, err)
	require.NotNil(t, claimSet)
	assert.Equal(t, validJwtKid, kid)
	assert.Equal(t, validJwtAud, claimSet.Audiences.Aud[0])
	assert.Equal(t, validJwtSub, claimSet.Subject)
	assert.NotEmpty(t, validJwtJti, claimSet.JwtID)
	assert.Equal(t, validJwtIat, claimSet.IssuedAt)
	assert.Equal(t, validJwtExp, claimSet.Expiration)
	assert.Equal(t, validJwtNbf, claimSet.NotBefore)
}

func TestJwtVerifierImpl_Verify_FailsWithInvalidSignature(t *testing.T) {
	// Setup
	key := MockedVerificationKey{}
	signatureBytes, err := base64.RawURLEncoding.DecodeString(rsaValidJwtSignature)
	require.NoError(t, err)
	key.On("Verify", jose.KeyOpsVerify, []byte(rsaValidJwtPayload), signatureBytes).Return(false)
	key.On("Algorithm").Return(rsaValidJwtAlg)
	ks := MockedTrustKeyStore{}
	ks.On("Get", mock.Anything, validJwtKid).Return(&key, nil)
	verifier := NewJwtVerifier(&ks)
	verifier.now = atUnix(validJwtNbf)

	// Act
	_, claimSet, err := verifier.Verify(rsaValidJwt, []string{"test"})

	// Assert
	require.Equal(t, ErrInvalidSignature, err)
	require.Nil(t, claimSet)
}

func TestJwtVerifierImpl_Verify_FailsWithNbfViolation(t *testing.T) {
	// Setup
	key := MockedVerificationKey{}
	signatureBytes, err := base64.RawURLEncoding.DecodeString(rsaValidJwtSignature)
	require.NoError(t, err)
	key.On("Verify", jose.KeyOpsVerify, []byte(rsaValidJwtPayload), signatureBytes).Return(true)
	key.On("Algorithm").Return(rsaValidJwtAlg)
	ks := MockedTrustKeyStore{}
	ks.On("Get", mock.Anything, validJwtKid).Return(&key, nil)
	verifier := NewJwtVerifier(&ks)
	verifier.now = atUnix(validJwtNbf - 10)

	// Act
	kid, claimSet, err := verifier.Verify(rsaValidJwt, []string{"test"})

	// Assert
	require.Equal(t, ErrInvalidJwtTimeframe, err)
	require.Empty(t, kid)
	require.Nil(t, claimSet)
}

func TestJwtVerifierImpl_Verify_FailsWithExpViolation(t *testing.T) {
	// Setup
	key := MockedVerificationKey{}
	signatureBytes, err := base64.RawURLEncoding.DecodeString(rsaValidJwtSignature)
	require.NoError(t, err)
	key.On("Verify", jose.KeyOpsVerify, []byte(rsaValidJwtPayload), signatureBytes).Return(true)
	key.On("Algorithm").Return(rsaValidJwtAlg)
	ks := MockedTrustKeyStore{}
	ks.On("Get", mock.Anything, validJwtKid).Return(&key, nil)
	verifier := NewJwtVerifier(&ks)
	verifier.now = atUnix(validJwtExp + 10)

	// Act
	kid, claimSet, err := verifier.Verify(rsaValidJwt, []string{"test"})

	// Assert
	require.Equal(t, ErrInvalidJwtTimeframe, err)
	require.Empty(t, kid)
	require.Nil(t, claimSet)
}

func TestJwtVerifierImpl_Verify_FailsWithNoKnownAudience(t *testing.T) {
	// Setup: a correctly signed token for audience "test".
	key := MockedVerificationKey{}
	signatureBytes, err := base64.RawURLEncoding.DecodeString(rsaValidJwtSignature)
	require.NoError(t, err)
	key.On("Verify", jose.KeyOpsVerify, []byte(rsaValidJwtPayload), signatureBytes).Return(true)
	key.On("Algorithm").Return(rsaValidJwtAlg)
	ks := MockedTrustKeyStore{}
	ks.On("Get", mock.Anything, validJwtKid).Return(&key, nil)
	verifier := NewJwtVerifier(&ks)
	verifier.now = atUnix(validJwtNbf)

	for _, audiences := range [][]string{{"unknown"}, {}, nil} {
		// Act
		kid, claimSet, err := verifier.Verify(rsaValidJwt, audiences)

		// Assert: a sentinel that echoes neither the token's audiences nor the expected ones.
		require.ErrorIs(t, err, ErrNoExpectedAudience)
		assert.NotContains(t, err.Error(), validJwtAud)
		assert.Empty(t, kid)
		assert.Nil(t, claimSet)
	}
}

func TestJwtVerifierImpl_Verify_ChecksSignatureBeforeClaims(t *testing.T) {
	// An expired token for an unexpected audience with a bad signature: the signature is
	// what fails, because claims are only evaluated once the token is authenticated.
	key := MockedVerificationKey{}
	signatureBytes, err := base64.RawURLEncoding.DecodeString(rsaValidJwtSignature)
	require.NoError(t, err)
	key.On("Verify", jose.KeyOpsVerify, []byte(rsaValidJwtPayload), signatureBytes).Return(false)
	key.On("Algorithm").Return(rsaValidJwtAlg)
	ks := MockedTrustKeyStore{}
	ks.On("Get", mock.Anything, validJwtKid).Return(&key, nil)
	verifier := NewJwtVerifier(&ks)
	verifier.now = atUnix(validJwtExp + 10)

	_, claimSet, err := verifier.Verify(rsaValidJwt, []string{"unknown"})
	require.Equal(t, ErrInvalidSignature, err)
	require.Nil(t, claimSet)
}

func TestJwtVerifierImpl_Verify_RejectsOversizedAudienceBeforeKeyLookup(t *testing.T) {
	// An unsigned token whose "aud" array exceeds jose.MaxAudiences is rejected while
	// parsing, before the trust store or any key is consulted.
	auds := make([]string, jose.MaxAudiences+1)
	for i := range auds {
		auds[i] = "a"
	}
	claims, err := json.Marshal(map[string]interface{}{"aud": auds, "exp": validJwtExp})
	require.NoError(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	token := enc([]byte(`{"alg":"PS256","typ":"JWT","kid":"12345"}`)) + "." + enc(claims) + "." + enc([]byte("sig"))

	ks := MockedTrustKeyStore{} // no expectations: any Get call fails the test
	verifier := NewJwtVerifier(&ks)
	verifier.now = atUnix(validJwtNbf)

	_, claimSet, err := verifier.Verify(token, []string{"a"})
	require.ErrorIs(t, err, jose.ErrInputTooLarge)
	require.Nil(t, claimSet)
	ks.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
}
