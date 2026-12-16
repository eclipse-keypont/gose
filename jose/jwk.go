// SPDX-FileCopyrightText: 2026 Thales Group and the gose Contributors
// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
)

// Certificate leaf for JWK
type Certificate struct {
	Certificate *x509.Certificate
}

// MarshalJSON as byte slice or error
func (c *Certificate) MarshalJSON() (dst []byte, err error) {
	dst, err = marshalJSONBlob(c.Certificate.Raw, base64.StdEncoding)
	return
}

// UnmarshalJSON byte slice to certificate, or error
func (c *Certificate) UnmarshalJSON(src []byte) (err error) {
	var b []byte
	if b, err = unmarshalJSONBlob(src, base64.StdEncoding); err != nil {
		return
	}
	c.Certificate, err = x509.ParseCertificate(b)
	return err
}

// Fingerprint represents a SHA1 digest
type Fingerprint struct {
	digest []byte
}

// Bytes of blob in byte slice
func (f *Fingerprint) Bytes() []byte {
	return f.digest
}

// SetBytes of Fingerprint
func (f *Fingerprint) SetBytes(val []byte) *Fingerprint {
	f.digest = val
	return f
}

// UnmarshalJSON byte slice to Fingerprint, or error
func (f *Fingerprint) UnmarshalJSON(src []byte) error {
	var err error
	if f.digest, err = unmarshalJSONBlob(src, base64.RawURLEncoding); err != nil {
		return err
	}
	if len(f.digest) != 20 {
		return ErrJwkInvalidFingerprintfomat
	}
	return nil
}

// MarshalJSON Fingerprint to byte slice
func (f *Fingerprint) MarshalJSON() (dst []byte, err error) {
	if len(f.digest) != 20 {
		err = ErrJwkInvalidFingerprintfomat
		return
	}
	dst, err = marshalJSONBlob(f.digest, base64.RawURLEncoding)
	return
}

// Jwk provides an interface for setting and getting common fields
// irrespective of key type.
type Jwk interface {
	Kty() Kty
	Use() KeyUse
	SetUse(use KeyUse)
	Ops() []KeyOps
	SetOps(ops []KeyOps)
	Alg() Alg
	SetAlg(alg Alg)
	Kid() string
	SetKid(kid string)
	X5C() []*x509.Certificate
	SetX5C(x5c []*x509.Certificate)
	X5T() *Fingerprint
	SetX5T(hash *Fingerprint)
	// TODO: Add x5t#S256 handling including consistency checking
	// CheckConsistency verify the JWK is well formed.
	CheckConsistency() error
}

// Common Jwk fields
type jwkFields struct {
	KeyUse KeyUse        `json:"use,omitempty"`
	KeyOps []KeyOps      `json:"key_ops,omitempty"`
	KeyAlg Alg           `json:"alg,omitempty"`
	KeyKid string        `json:"kid,omitempty"`
	KeyX5C []Certificate `json:"x5c,omitempty"`
	KeyX5T *Fingerprint  `json:"x5t,omitempty"`
}

func (j *jwkFields) Use() KeyUse {
	return j.KeyUse
}

func (j *jwkFields) SetUse(use KeyUse) {
	j.KeyUse = use
}

func (j *jwkFields) Ops() []KeyOps {
	return j.KeyOps
}

func (j *jwkFields) SetOps(ops []KeyOps) {
	j.KeyOps = ops
}

func (j *jwkFields) Alg() Alg {
	return j.KeyAlg
}

func (j *jwkFields) SetAlg(alg Alg) {
	j.KeyAlg = alg
}

func (j *jwkFields) Kid() string {
	return j.KeyKid
}

func (j *jwkFields) SetKid(kid string) {
	j.KeyKid = kid
}

func (j *jwkFields) X5C() []*x509.Certificate {
	certs := make([]*x509.Certificate, 0, len(j.KeyX5C))
	for _, c := range j.KeyX5C {
		certs = append(certs, c.Certificate)
	}
	return certs
}

func (j *jwkFields) SetX5C(x5c []*x509.Certificate) {
	for _, c := range x5c {
		j.KeyX5C = append(j.KeyX5C, Certificate{
			Certificate: c,
		})
	}
}

func (j *jwkFields) X5T() *Fingerprint {
	return j.KeyX5T
}

func (j *jwkFields) SetX5T(blob *Fingerprint) {
	j.KeyX5T = blob
}

// maxKeyOps bounds the number of key_ops entries accepted on a JWK. RFC 7517 §4.3
// defines eight values and does not forbid others, so this is deliberately generous
// rather than an exact whitelist — it exists to stop a hostile JWKS body forcing
// unbounded validation work, not to reject unusual-but-legitimate documents.
const maxKeyOps = 64

func (j *jwkFields) CheckConsistency() error {
	// Check for duplicate KeyOps. A set keeps this linear: the previous pairwise scan
	// was quadratic, letting a sub-1MB JWKS body burn ~15s of CPU on one core.
	if len(j.KeyOps) > maxKeyOps {
		return ErrTooManyKeyOps
	}
	seen := make(map[KeyOps]struct{}, len(j.KeyOps))
	for _, op := range j.KeyOps {
		if _, duplicate := seen[op]; duplicate {
			return ErrDuplicateKeyOps
		}
		seen[op] = struct{}{}
	}
	// Check certificate and thumb-print matches

	if len(j.KeyX5C) > 0 {
		if j.KeyX5T != nil {
			digester := crypto.SHA1.New()
			if _, err := digester.Write(j.KeyX5C[0].Certificate.Raw); err != nil {
				return err
			}
			digest := digester.Sum(nil)
			if subtle.ConstantTimeCompare(digest, j.KeyX5T.digest) != 1 {
				return ErrJwkInconsistentCertificateFields
			}
		}
	}
	return nil
}

// x5cLeaf returns the first "x5c" certificate, or nil when the JWK carries none.
func (j *jwkFields) x5cLeaf() (*x509.Certificate, error) {
	if len(j.KeyX5C) == 0 {
		return nil, nil
	}
	leaf := j.KeyX5C[0].Certificate
	if leaf == nil {
		return nil, ErrJwkInconsistentCertificateFields
	}
	return leaf, nil
}

// checkX5CMatchesKey enforces RFC 7517 §4.7: when "x5c" is present, the key in its first
// certificate MUST match the public key the other JWK members represent. CheckConsistency
// only ties "x5t" to that certificate, so without this a JWK could carry a certificate
// issued for some other key and anything trusting Certificates() would vouch for a key
// the chain never certified.
func (k *PublicRsaKey) checkX5CMatchesKey() error {
	leaf, err := k.x5cLeaf()
	if leaf == nil {
		return err
	}
	certPub, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok {
		return ErrJwkCertificateKeyMismatch
	}
	// Compare as big.Int: E has not yet been bounded to a Go int at this point.
	if certPub.N.Cmp(k.N.Int()) != 0 || big.NewInt(int64(certPub.E)).Cmp(k.E.Int()) != 0 {
		return ErrJwkCertificateKeyMismatch
	}
	return nil
}

// checkX5CMatchesKey is the EC counterpart of PublicRsaKey.checkX5CMatchesKey.
func (k *PublicEcKey) checkX5CMatchesKey() error {
	leaf, err := k.x5cLeaf()
	if leaf == nil {
		return err
	}
	certPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || certPub.X.Cmp(k.X.Int()) != 0 || certPub.Y.Cmp(k.Y.Int()) != 0 {
		return ErrJwkCertificateKeyMismatch
	}
	// "crv" is optional in gose (the curve is normally taken from "alg"), but when it is
	// present it must name the certificate's curve.
	if k.Crv != "" && Crv(certPub.Curve.Params().Name) != k.Crv {
		return ErrJwkCertificateKeyMismatch
	}
	return nil
}

// PublicRsaKeyFields Public RSA specific fields.
type PublicRsaKeyFields struct {
	N BigNum `json:"n"`
	E BigNum `json:"e"`
}

// PublicRsaKey Public RSA JWK type.
type PublicRsaKey struct {
	jwkFields
	PublicRsaKeyFields
}

// Kty key type
func (k *PublicRsaKey) Kty() Kty {
	return KtyRSA
}

// MarshalJSON to byte slice or error
func (k *PublicRsaKey) MarshalJSON() (dst []byte, err error) {
	toMarshal := struct {
		*jwkFields
		*PublicRsaKeyFields
		Kty Kty `json:"kty"`
	}{
		jwkFields:          &k.jwkFields,
		PublicRsaKeyFields: &k.PublicRsaKeyFields,
		Kty:                KtyRSA,
	}
	dst, err = json.Marshal(&toMarshal)
	return
}

// UnmarshalJSON byte slice or error
func (k *PublicRsaKey) UnmarshalJSON(src []byte) (err error) {
	toUnmarshal := struct {
		*jwkFields
		*PublicRsaKeyFields
		Kty Kty `json:"kty"`
	}{
		jwkFields:          &k.jwkFields,
		PublicRsaKeyFields: &k.PublicRsaKeyFields,
		Kty:                "",
	}
	if err = json.Unmarshal(src, &toUnmarshal); err != nil {
		return
	}
	if toUnmarshal.Kty != KtyRSA {
		err = ErrUnexpectedKeyType
		return
	}
	if err = k.CheckConsistency(); err != nil {
		return
	}
	err = k.checkX5CMatchesKey()
	return
}

// PrivateRsaKeyFields Private RSA specific fields.
type PrivateRsaKeyFields struct {
	D  BigNum `json:"d"`
	P  BigNum `json:"p"`
	Q  BigNum `json:"q"`
	Dp BigNum `json:"dp"`
	Dq BigNum `json:"dq"`
	Qi BigNum `json:"qi"`
}

// PrivateRsaKey Private RSA JWK type.
type PrivateRsaKey struct {
	PublicRsaKey
	PrivateRsaKeyFields
}

// Kty key type
func (k *PrivateRsaKey) Kty() Kty {
	return KtyRSA
}

// MarshalJSON to byte slice or error
func (k *PrivateRsaKey) MarshalJSON() (dst []byte, err error) {
	toMarshal := struct {
		Kty Kty `json:"kty"`
		*jwkFields
		*PublicRsaKeyFields
		*PrivateRsaKeyFields
	}{
		Kty:                 KtyRSA,
		jwkFields:           &k.jwkFields,
		PublicRsaKeyFields:  &k.PublicRsaKeyFields,
		PrivateRsaKeyFields: &k.PrivateRsaKeyFields,
	}
	dst, err = json.Marshal(&toMarshal)
	return
}

// UnmarshalJSON byte slice or error
func (k *PrivateRsaKey) UnmarshalJSON(src []byte) (err error) {
	toUnmarshal := struct {
		Kty Kty `json:"kty"`
		*jwkFields
		*PublicRsaKeyFields
		*PrivateRsaKeyFields
	}{
		Kty:                 "",
		jwkFields:           &k.jwkFields,
		PublicRsaKeyFields:  &k.PublicRsaKeyFields,
		PrivateRsaKeyFields: &k.PrivateRsaKeyFields,
	}
	if err = json.Unmarshal(src, &toUnmarshal); err != nil {
		return
	}
	if toUnmarshal.Kty != KtyRSA {
		err = ErrUnexpectedKeyType
		return
	}
	if err = k.CheckConsistency(); err != nil {
		return
	}
	err = k.checkX5CMatchesKey()
	return
}

// PublicEcKeyFields Public EC specific fields.
type PublicEcKeyFields struct {
	Crv Crv    `json:"crv"`
	X   BigNum `json:"x"`
	Y   BigNum `json:"y"`
}

// PublicEcKey Public EC JWK type.
type PublicEcKey struct {
	jwkFields
	PublicEcKeyFields
}

// Kty key type
func (k *PublicEcKey) Kty() Kty {
	return KtyEC
}

// MarshalJSON to byte slice or error
func (k *PublicEcKey) MarshalJSON() (dst []byte, err error) {
	toMarshal := struct {
		*jwkFields
		*PublicEcKeyFields
		Kty Kty `json:"kty"`
	}{
		jwkFields:         &k.jwkFields,
		PublicEcKeyFields: &k.PublicEcKeyFields,
		Kty:               KtyEC,
	}
	dst, err = json.Marshal(&toMarshal)
	return
}

// UnmarshalJSON byte slice or error
func (k *PublicEcKey) UnmarshalJSON(src []byte) (err error) {
	toUnmarshal := struct {
		Kty Kty `json:"kty"`
		*jwkFields
		*PublicEcKeyFields
	}{
		Kty:               "",
		jwkFields:         &k.jwkFields,
		PublicEcKeyFields: &k.PublicEcKeyFields,
	}
	if err = json.Unmarshal(src, &toUnmarshal); err != nil {
		return
	}
	if toUnmarshal.Kty != KtyEC {
		err = ErrUnexpectedKeyType
		return
	}
	if err = k.CheckConsistency(); err != nil {
		return
	}
	err = k.checkX5CMatchesKey()
	return
}

// PrivateEcKeyFields Private EC specific fields.
type PrivateEcKeyFields struct {
	D BigNum `json:"d"`
}

// PrivateEcKey Private EC JWK type.
type PrivateEcKey struct {
	PublicEcKey
	PrivateEcKeyFields
}

// Kty key type
func (k *PrivateEcKey) Kty() Kty {
	return KtyEC
}

// MarshalJSON to byte slice or error
func (k *PrivateEcKey) MarshalJSON() (dst []byte, err error) {
	toMarshal := struct {
		Kty Kty `json:"kty"`
		*jwkFields
		*PublicEcKeyFields
		*PrivateEcKeyFields
	}{
		Kty:                KtyEC,
		jwkFields:          &k.jwkFields,
		PublicEcKeyFields:  &k.PublicEcKeyFields,
		PrivateEcKeyFields: &k.PrivateEcKeyFields,
	}
	dst, err = json.Marshal(&toMarshal)
	return
}

// UnmarshalJSON byte slice or error
func (k *PrivateEcKey) UnmarshalJSON(src []byte) (err error) {
	toUnmarshal := struct {
		Kty Kty `json:"kty"`
		*jwkFields
		*PublicEcKeyFields
		*PrivateEcKeyFields
	}{
		Kty:                "",
		jwkFields:          &k.jwkFields,
		PublicEcKeyFields:  &k.PublicEcKeyFields,
		PrivateEcKeyFields: &k.PrivateEcKeyFields,
	}
	if err = json.Unmarshal(src, &toUnmarshal); err != nil {
		return
	}
	if toUnmarshal.Kty != KtyEC {
		err = ErrUnexpectedKeyType
		return
	}
	if err = k.CheckConsistency(); err != nil {
		return
	}
	err = k.checkX5CMatchesKey()
	return
}

// OctSecretKeyFields Secret key specific fields.
type OctSecretKeyFields struct {
	K Blob `json:"k"`
}

// OctSecretKey Secret key JWK type.
type OctSecretKey struct {
	jwkFields
	OctSecretKeyFields
}

// Kty key type
func (k *OctSecretKey) Kty() Kty {
	return KtyOct
}

// MarshalJSON to byte slice or error
func (k *OctSecretKey) MarshalJSON() (dst []byte, err error) {
	toMarshal := struct {
		*jwkFields
		*OctSecretKeyFields
		Kty Kty `json:"kty"`
	}{
		jwkFields:          &k.jwkFields,
		OctSecretKeyFields: &k.OctSecretKeyFields,
		Kty:                KtyOct,
	}
	dst, err = json.Marshal(&toMarshal)
	return
}

// UnmarshalJSON to to byte slice or error
func (k *OctSecretKey) UnmarshalJSON(src []byte) (err error) {
	toUnmarshal := struct {
		*jwkFields
		*OctSecretKeyFields
		Kty Kty `json:"kty"`
	}{
		jwkFields:          &k.jwkFields,
		OctSecretKeyFields: &k.OctSecretKeyFields,
		Kty:                "",
	}
	if err = json.Unmarshal(src, &toUnmarshal); err != nil {
		return
	}
	if toUnmarshal.Kty != KtyOct {
		err = ErrUnexpectedKeyType
		return
	}
	err = k.CheckConsistency()
	return
}

// UnmarshalJwk serialization into a concrete type.
func UnmarshalJwk(reader io.ReadSeeker) (jwk Jwk, err error) {
	// Read the document once and unmarshal from the bytes. The previous version reused a
	// single json.Decoder across a Seek back to the start: the decoder keeps its own read
	// buffer, so a stream holding two JSON objects dispatched on the first object's "kty"
	// and then decoded the *second* object. json.Unmarshal also rejects anything after the
	// first value, which a JWK never legitimately has.
	//
	// The read is bounded: the reader may be a file or a network stream, and io.ReadAll
	// would otherwise grow the buffer to whatever the source supplies.
	var src []byte
	if src, err = io.ReadAll(io.LimitReader(reader, MaxJwksSize+1)); err != nil {
		return
	}
	if len(src) > MaxJwksSize {
		err = ErrInputTooLarge
		return
	}
	// First unmarshal Kty so that we can work out how to proceed.
	keyType := struct {
		Kty Kty `json:"kty"`
	}{}
	if err = json.Unmarshal(src, &keyType); err != nil {
		return
	}
	switch keyType.Kty {
	case KtyRSA:
		var rsa PrivateRsaKey
		if err = json.Unmarshal(src, &rsa); err != nil {
			return
		}
		// Look at D to assert whether this is a private or public RSA key.
		if rsa.D.Int().BitLen() == 0 {
			jwk = &rsa.PublicRsaKey
		} else {
			jwk = &rsa
		}
		return
	case KtyEC:
		var ec PrivateEcKey
		if err = json.Unmarshal(src, &ec); err != nil {
			return
		}
		if ec.D.Int().BitLen() == 0 {
			jwk = &ec.PublicEcKey
		} else {
			jwk = &ec
		}
		return
	case KtyOct:
		var oct OctSecretKey
		if err = json.Unmarshal(src, &oct); err != nil {
			return
		}
		jwk = &oct
	default:
		err = ErrUnsupportedKeyType
		return
	}
	return
}
