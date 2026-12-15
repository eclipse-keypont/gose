<!--
SPDX-FileCopyrightText: 2026 Thales Group and the gose Contributors
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Changelog

All notable changes to gose are documented in this file. For the full commit-level history see
[GitHub Releases](https://github.com/eclipse-keypont/gose/releases).

## v1.0.0 — first stable release: pkcs11-go, crypto11/v2 and a hardened JOSE core

gose has been on `v0.x` since its start, with no stability contract. v1.0.0 is its first stable
release, marking the move to the `pkcs11-go`/`crypto11/v2` stack (the same PKCS#11 binding swap as
[crypto11](https://github.com/eclipse-keypont/crypto11) and [pkcs11-go](https://github.com/eclipse-keypont/pkcs11-go))
plus a round of correctness and API fixes to the JOSE core. The module path stays
`github.com/eclipse-keypont/gose` (no `/v2` suffix — that convention only applies from a library's
second major version onward).

### Breaking changes (relative to the last v0.x release)

- **PKCS#11 binding replaced**: `miekg/pkcs11` is out, [`eclipse-keypont/pkcs11-go`](https://pkg.go.dev/github.com/eclipse-keypont/pkcs11-go)
  is in, via the move to `crypto11/v2`.
- Repository moved from `github.com/ThalesGroup/gose` to `github.com/eclipse-keypont/gose`.
- **ML-KEM support removed.** `draft-ietf-jose-pqc-kem-06` dropped JOSE from its scope (retitled
  "PQ KEMs for COSE"), leaving no standards-track way to express ML-KEM in JWE. Rather than ship a
  bespoke, non-interoperable envelope, `mlkem_private.go`, `mlkem_public.go`,
  `jwe_mlkem_encryptor.go`, `jwe_mlkem_decryptor.go`, `hsm/mlkem_key.go`, `hsm/mlkem_key_store.go`
  and the `EncapsPubMlKemKey` / `DecapsPrivMlKemKey` / `DecapsPrivMlKemKeyStore` interfaces are gone
  pending a JOSE-side draft.
- **`jose.AlgRSAOAEPSHA2` is now `"RSA-OAEP-256"`, not `"RSA-OAEP"`.** It previously shared a value
  with `AlgRSAOAEP` and `AlgRSAOAEPSHA1`, so the SHA-256 variant went out on the wire under the
  name RFC 7518 §4.3 reserves for the SHA-1 variant. JWEs produced with `crypto.SHA256` now carry
  `"alg":"RSA-OAEP-256"` and are readable by other RFC 7518 implementations. Peers pinned to the old
  mislabelled output will not interoperate until they are updated; see *Fixed* for reading
  previously written data.
- `TrustStore.Get` and `JwksTrustStore` now take a `context.Context`
  (`Get(issuer, kid string)` → `Get(ctx context.Context, issuer, kid string)`); the underlying
  `httpClient` interface moved from `Get(url)` to `Do(req *http.Request)`.
- Logging no longer goes through `logrus`; internal panics on malformed input were converted to
  returned errors, and remaining logging uses the standard `log/slog`.
- **`hsm.NewAsymmetricDecryptionKeyStore` takes the key IDs it may resolve**
  (`NewAsymmetricDecryptionKeyStore(ctx)` → `NewAsymmetricDecryptionKeyStore(ctx, kids ...string)`).
  The store passed the JWE header's `kid`, which the sender chooses, straight to
  `crypto11.FindKeyPair`. A JWE addressed to any RSA key pair on the token was therefore
  decrypted, including another application's key or a signing key (crypto11 generates RSA pairs
  with `CKA_DECRYPT` set). The lookup error also told the sender whether a key ID existed. `Get`
  now answers only for the listed key IDs, and returns `gose.ErrUnknownKey` for any other without
  touching the token. The existing call still compiles but lists no key IDs, so it resolves
  nothing: pass the CKA_IDs this service decrypts with.

### Fixed

- `make check-notices` no longer reports a module resolved at a pseudo-version as stale. `go-licenses`
  writes such a module's `LICENSE` URL at the commit, not at the pseudo-version, so the version check
  could never match — and a pseudo-version is exactly the state a dependency sits in between its
  release pull request and its tag. The check now accepts the 12-hex commit a pseudo-version ends
  with, which is the commit the URL names.
- Stale references. The twelve `tools.ietf.org` RFC links name `www.rfc-editor.org`, the host's
  replacement. `assets/cbom/README.md` linked `./jose/types.go` and `./assets/cbom/algo-list.csv` as
  if it sat at the repository root, so both resolved to nothing, and its four `xbom-manager` links
  used the host `wwww.github.com`. `scripts/check-notices.sh` cited a helper script the repository
  does not contain. The `go-licenses` notes no longer blame go1.27.4: the tool fails in its published
  form (v1.6.0, which is what `@latest` installs — v2 lives at `/v2`), as google/go-licenses#128
  reports.
- The module builds on 32-bit targets (`linux/386`, `linux/arm`). The minimum
  `pkcs11-go` is now
  [`v1.6.3`](https://github.com/eclipse-keypont/pkcs11-go/releases/tag/v1.6.3).
  The `v1.4.2` patch in that line fixed four `CK_ULONG`-to-`size_t` conversions in
  the binding's cgo shim that fail to compile under ILP32 only (`pkcs11-go#58`).
  gose has no cgo of its own; it inherited the break through crypto11.
- **`NewVerificationKey` now bounds the RSA modulus and exponent.** It built a verification key
  without the modulus floor and exponent bound that `LoadPublicKey` already enforces, and its
  exponent check used `Int64() > MaxInt32`, which an exponent larger than 2^63 wraps through
  `big.Int.Int64`. The same `BitLen`-based checks now apply, so a key reaches verification only
  if it would also pass import.
- **`TrustKeyStoreImpl.Get` returns the real error.** The lookup used
  `if key, err := NewVerificationKey(jwk); err == nil`, which scoped `err` to the `if`, so the
  following `return nil, err` reported the function's nil named return. `Get` answered
  `(nil, nil)` for a stored key it could not turn into a verifier, and a caller that checks
  `err` before using the key would dereference nil. The result is now assigned to a local and
  its error returned.
- **`loadSymmetricBytes` binds an oct key's length to its `alg`.** It accepted any length for a
  known AEAD algorithm, so a 16-byte key labelled `A256GCM` drove AES-128 while every artifact
  it produced still advertised `A256GCM`. The same `minLen`/`maxLen` bound `JwkFromSymmetric`
  already enforces now applies, returning `ErrInvalidKeyLength` on a mismatch, so the loaded key
  size always matches its `alg`.
- **A JWE with a non-empty `crit` header is rejected.** Neither `JweRfc7516Compact.Unmarshal`
  nor the legacy `Jwe.Unmarshal` checked the protected header's `crit` parameter, so a JWE
  marking an extension critical was decrypted even though gose implements no JWE extensions.
  RFC 7516 §4.1.13 requires rejecting such a token; a non-empty `crit` now returns
  `ErrCritHeaderNotSupported`, matching `jwt.Verify`'s handling for JWS.
- **A JWS signature segment must be canonical base64url.** `Jws.Unmarshal` decoded the signature
  with a plain `RawURLEncoding.DecodeString`, which accepts non-zero trailing bits and skips
  CR/LF, so two distinct token strings could carry the same signature bytes and both verify.
  The header and payload are covered by the signature; only the signature segment was malleable.
  It is now decoded strictly — re-encoding the result must reproduce the segment exactly,
  otherwise `ErrJwtFormat` — so a verified token has one canonical serialisation.
- **`NewRsaPublicKeyImpl` rejected every RSA key.** It asserted `LoadPublicKey`'s result to the
  value type `rsa.PublicKey`, but `LoadPublicKey` returns a `*rsa.PublicKey`, so the assertion
  always failed and the constructor returned `ErrInvalidKeyType` for any RSA JWK.
- **A key labelled `RSA-OAEP` verified PKCS#1 v1.5 signatures.** `RsaPublicKeyImpl.Verify` fell
  through to `rsa.VerifyPKCS1v15` for any algorithm that was not in the PSS set, and
  `NewRsaPublicKeyImpl` admits the RSAES-OAEP algorithms, so a verification key whose `alg` named
  an encryption algorithm accepted signatures under an algorithm it does not name. The algorithm's
  options are now resolved through a checked lookup and a key whose `alg` is not an RSA signature
  algorithm verifies nothing.
- **`NewHmacShaCryptor` accepted a bare digest as the JWE authentication tag.** The constructor took
  any `hash.Hash`, so `sha256.New()` — an unkeyed digest anyone can recompute — could be installed
  where a keyed MAC is required, authenticating nothing. It now requires a `crypto/hmac` MAC and
  panics on anything else.
- **The shared HMAC secret can now be released** (CWE-226). `HmacKey` gains `Destroy`, implemented by
  `HmacShaCryptor`: it drops the keyed MAC and marks the cryptor unusable, so a caller that is done
  with a key can make its material unreachable instead of leaving it live for the process lifetime.
  `crypto/hmac` keeps the key in an internal, unexported state that cannot be zeroized in place, so
  `Destroy` drops the reference rather than overwriting it; a later `Hash` panics. It is idempotent.
  This is a breaking interface change for any out-of-tree `HmacKey` implementation.
- **`TrustKeyStoreImpl.Remove` did not invalidate an already-returned verifier.** Deleting the map
  entry left a `VerificationKey` handed out earlier holding its own copy of the key material, so a
  revoked key kept verifying. Removals are now recorded and `Get` treats a removed key as unknown.
- **Key objects no longer read their authorization policy or algorithm from the mutable JWK.**
  `SigningKeyImpl`, `ECDSASigningKey`, `RsaPrivateKeyImpl`, `RsaPublicKeyImpl` and
  `ECVerificationKeyImpl` called `jwk.Ops()`/`jwk.Alg()` on every operation, and `AesGcmCryptor`
  aliased the caller's `key_ops` slice. A caller holding the JWK — or the slice it was built from —
  could widen `key_ops` or relabel `alg` after construction and turn a sign-only key into a signing
  oracle, or change the digest and signature scheme in use (CWE-471, mutable JWK metadata). The
  policy and algorithm are now captured and cloned at construction, and `Operations()` returns a
  copy. The key generators clone the caller-supplied `operations` slice for the same reason, and
  `RsaPrivateKeyImpl.publicKey` clones the RSA modulus rather than sharing the `*big.Int` with the
  private key (CWE-347).
- **A JWT with no `exp` no longer lives forever.** `jose.Jwt.Unmarshal` defaulted a missing
  `Expiration` to `math.MaxInt64`, so the verifier's `Expiration <= now` check could never fail and
  a token without an expiry was accepted indefinitely (CWE-613/CWE-1188). The default is removed;
  a zero `Expiration` is in the past and the verifier rejects the token with `ErrInvalidJwtTimeframe`.
- **A compact JWE's protected header is validated at parse time.** `JweRfc7516Compact.Unmarshal`
  parsed `alg`/`enc` and handed them to consumers unchecked. RFC 7516 §4.1.1/§4.1.2 require both,
  and a header naming an algorithm gose cannot perform must not be acted on, so an absent or
  unsupported `alg`/`enc` is now rejected with `jose.ErrInvalidAlgorithm`/`jose.ErrInvalidEncryption`
  (CWE-807).
- **`PublicFromPrivate` derives an EC public point from `d`.** It copied the private JWK's `x`/`y`
  members, so a JWK whose `x`/`y` disagreed with `d` produced a public key unrelated to the private
  key it came from (CWE-325). The point is now computed with `ScalarBaseMult` and `crv` is set from
  the curve.
- **The direct-AEAD encryptor checks the backend tag length before trimming the external IV.** With
  an externally-generated IV the nonce is appended to the tag and then sliced off; a backend
  returning a tag shorter than the nonce made the slice expressions panic (CWE-248). The length is
  checked first and `ErrInvalidAuthenticationTag` is returned.
- **Concurrent use of one `HmacShaCryptor` crashed the process.** `Hash` ran `Reset`/`Write`/`Sum`
  on a shared `hash.Hash` with no lock. The same instance is deliberately shared between an
  encryptor and a verifier, and a server hands it to every request goroutine, so two callers
  routinely interleaved — and `crypto/sha256` panics (`d.nx != 0`) when `Sum` finds the block buffer
  another writer left half-full. Access is now serialised; the `HmacKey` interface is unchanged.
- **JWK loading hardened against crafted documents.** `jose.UnmarshalJwk` reused one `json.Decoder`
  across a `Seek`, so a stream of two JSON objects dispatched on the first `kty` and decoded the
  *second* object; it now reads once and rejects anything after the first value. `LoadJwk` evaluated
  its `required` key_ops and then returned the key with a nil error regardless; it returns
  `ErrInvalidOperations`. `LoadPrivateKey` panicked on an RSA JWK whose `p`/`q` were missing, `0` or
  `1`; the CRT parameters are now required together (RFC 7518 §6.3.2) and `rsa.PrivateKey.Validate`
  runs before anything is derived from them. A JWK's `x5c[0]` must now certify the JWK's own key
  (RFC 7517 §4.7) — previously only `x5t` was checked against it, so a certificate for a different
  key was accepted (`jose.ErrJwkCertificateKeyMismatch`). A signing key labelled `RSA-OAEP` was
  accepted by `NewSigningKey` and panicked in `Sign` on a nil `algToOptsMap` entry; it is refused at
  construction and `Sign` returns `ErrInvalidAlgorithm`.
- **RSA-OAEP JWE decryption no longer reveals whether the CEK unwrapped** (RFC 7516 §11.5,
  RFC 3218). An unwrap failure returned the RSA error immediately while a bad tag surfaced later as
  a GCM error, a chosen-ciphertext oracle on the OAEP layer. On unwrap failure — or a CEK whose
  length does not match `enc`, which previously selected a different AES key size silently — a
  random CEK of the right length is substituted and GCM fails exactly as it does for a corrupted tag.
  The encryptor draws its CEK and IV with `io.ReadFull` (a short read from an HSM RNG used to leave
  the tail of the key as zeros) and clears the plaintext CEK once used.
- **Compact JWE AAD is the protected header as received**, not a re-serialisation of the parsed
  struct (RFC 7516 §5.2 step 14). A conformant producer's member order, or members gose does not
  model, no longer fails verification, and the tag covers what was actually sent.
  `jose.JweRfc7516Compact` gains `RawProtectedHeader` and `AAD()`. The AES-CBC path also checks
  block alignment before calling into the `cipher.BlockMode` (which panics rather than errors),
  `AesCbcCryptor.Open` returns nil instead of panicking on misaligned input, and the padded
  plaintext buffer is cleared.
- **`JwksTrustStore` refreshes on a schedule, rate-limits misses and keeps its lock off the
  network.** The mutex was held across the HTTP round trip, so one slow fetch stalled every JWT
  verification in the process; it now guards only the cache, and concurrent misses share a single
  fetch. A fetched key set is re-fetched by the next lookup once older than
  `DefaultJwksRefreshInterval` (5 min) so a key the issuer withdrew stops verifying — previously it
  stayed trusted until some unrelated lookup missed. If that refresh fails the stale key is withheld
  (`ErrJwksStale`) rather than served. Lookups of unknown kids trigger at most one fetch per
  `DefaultJwksMinRefreshInterval` (30 s); every unknown kid used to cost one HTTP round trip.
  Both intervals are configurable via `WithJwksRefreshInterval` / `WithJwksMinRefreshInterval`
  options on `NewJwksKeyStore`.
- **`jose.Jwt.Unmarshal` resets the receiver.** `JwtClaims.UnmarshalJSON` assigns only the members
  the token carries, so a `Jwt` reused across tokens kept the previous token's `iss`, `sub`, `aud`
  and header wherever the new one omitted them; an audience check on such a struct passed on the
  earlier token's audience. gose's own `JwtVerifierImpl` allocates a fresh `Jwt` per call and was
  not affected.
- The `examples/jwt` and `examples/jwe` programs printed the private signing JWK and the symmetric
  key's JWK to stdout; they print the key identifier.
- **RSAES-OAEP JWEs advertised the wrong `alg`.** RFC 7518 §4.3 defines `RSA-OAEP` as OAEP with
  SHA-1 and `RSA-OAEP-256` as the SHA-256 variant, but gose emitted `RSA-OAEP` for both: the three
  constants `AlgRSAOAEP`, `AlgRSAOAEPSHA1` and `AlgRSAOAEPSHA2` all held `"RSA-OAEP"`. The output
  round-tripped against itself but a conformant recipient would derive SHA-1 and fail to unwrap the
  CEK, so these JWEs were not portable. The header now names the digest actually used, and
  `JweRsaKeyEncryptionEncryptorImpl.Encrypt` rejects digests RFC 7518 registers no OAEP algorithm
  for (previously e.g. SHA-512 was accepted and labelled `RSA-OAEP`).
  `JweRsaKeyEncryptionDecryptorImpl.Decrypt` now derives the OAEP digest from the header when
  passed `crypto.Hash(0)`. Passing a non-zero `crypto.Hash` still overrides the header, which is how
  JWEs written by earlier versions — `RSA-OAEP` in the header, SHA-256 on the wire — stay readable;
  data at rest does not need re-encrypting. `hsm.AsymmetricDecryptionKey` and generated JWKs keep
  `RSA-OAEP` as their `alg`, naming the OAEP family: the per-message digest comes from the JWE
  header, so one key still serves both variants (SoftHSMv2 implements only SHA-1).
- **AES-CBC + HMAC integrity bug**: `HmacShaCryptor.Hash` called `hash.Sum(input)`, which appends
  the digest to `input` instead of hashing it — since `Write` was never called, this computed the
  HMAC of the empty string rather than of the message. Masked by a PKCS#11 binding that silently
  accepted it; a stricter binding surfaced it as decrypt-time integrity failures.
- **AES-CBC + HMAC AAD mismatch**: `JweDirectEncryptorBlock.Encrypt` marshalled the protected header
  for the HMAC before setting `OtherAad` to the plaintext length, so the encrypted JWE and the
  HMAC'd header disagreed on `OtherAad`. `OtherAad` is now set before marshalling.
- JWK `UnmarshalJSON` (`PublicRsaKey`, `PrivateRsaKey`, `PublicEcKey`, `PrivateEcKey`,
  `OctSecretKey`) silently discarded a genuine `kty` type-mismatch error whenever
  `CheckConsistency()` happened to pass afterwards, instead of propagating it.
- Denial-of-service fix equivalent to CVE-2025-27144: compact-encoded JWTs/JWEs with excessive
  `.` separators could cause excessive memory use via unbounded `strings.Split`; the internal JWKS
  fetcher also gained a request timeout instead of relying on the Go default HTTP client's
  unbounded one.
- **Parser input bounds.** Every parser decoded attacker-supplied bytes before it could decide the
  input was invalid, so a single document could force an allocation proportional to its own size.
  `jose.MaxCompactSize` (1 MiB) now bounds a compact JWS/JWE/JWT before it is split and decoded
  (`jose.Jws.Unmarshal`, `jose.Jwe.Unmarshal`, `jose.JweRfc7516Compact.Unmarshal`), `jose.MaxJwksSize`
  (1 MiB) bounds a JWKS body and a JWK read through `jose.UnmarshalJwk`, and `jose.MaxBlobSize`
  (64 KiB) bounds a single base64url member — an RSA modulus, a symmetric key, an `x5c` certificate —
  in `unmarshalJSONBlob`, the one choke point they all pass through. The `gose` entry points that
  parse a compact string (`JwtVerifierImpl.Verify`, all three JWE decryptors) apply the same bound.
  Oversized input returns `ErrInputTooLarge` / `jose.ErrInputTooLarge`.
- **Undersized RSA keys are refused on import** (RFC 7518 §3.5). `LoadPublicKey` and `LoadPrivateKey`
  accepted any modulus, so a 1024-bit key from a JWK was used for verification, signing and
  decryption. Both now require at least `MinRsaModulusBits` (2048) and return `ErrInvalidKeySize`.
- **`NewTrustKeyStoreFromFile` bounds the file it reads.** It used `os.ReadFile`, which allocates
  whatever size the file reports; it now stats the file and rejects anything over `MaxKeyFileSize`
  (1 MiB) with `ErrInputTooLarge` before reading.
- **The CBC and GCM cryptors bound their allocations.** `AesCbcCryptor.trimSize` padded the input
  into a buffer larger than the input itself, and `Seal`/`Open` sized their destination from the
  input, with no bound; `AesGcmCryptor.Open` copied the attacker-supplied ciphertext into a fresh
  buffer before authenticating it. All now reject input over `MaxPlaintextSize` (64 MiB) —
  `ErrInputTooLarge` where the method returns an error, nil where the interface has no error return.
- **`AesGcmCryptor.Seal` returns an error instead of panicking.** `cipher.AEAD.Seal` has no error
  return, so an HSM-backed AEAD (crypto11) panics when the token fails, and the standard library
  panics on a nonce it cannot use (a nil nonce, which asks the AEAD to supply one). That panic went
  through `Seal` and every JWE encryptor built on it. `Seal` now recovers it and returns
  `ErrSealFailed`, wrapping the panic value when it is an error. It also returns `ErrSealFailed`
  when the AEAD output is not exactly ciphertext, tag and, for a nil nonce, the supplied nonce, rather
  than splitting a malformed buffer into the returned ciphertext and tag.
- **A cancelled lookup no longer aborts the shared `JwksTrustStore` refresh.** The fetch that
  every concurrent lookup waits on ran under the context of whichever lookup triggered it, and
  counted as an attempt before the request was sent. A caller whose context was already
  cancelled (a client that hung up, with a request-scoped context passed to `Get`) therefore
  failed the fetch at once and started the 30 s cool-down. A key rotated in upstream stayed
  unknown for that time, and once the cached set was older than the refresh interval, every
  lookup failed with `ErrJwksStale` while the endpoint was healthy; repeating it kept JWT
  verification down. The fetch now runs on a context detached from the caller's cancellation
  (the HTTP client's timeout bounds it). Each lookup waits for it only as long as its own
  context allows, and a lookup arriving while a fetch is in progress waits for that fetch
  instead of being answered from the set it is about to replace.
- **`JwtVerifierImpl.Verify` authenticates a token before evaluating its claims.** It checked
  `nbf`, `exp` and `aud` first. For `aud` it compared every expected audience with every audience
  in the token, collecting the token's audiences once per expected one, and formatted the lot
  into the error. An unsigned token just under `MaxCompactSize` holding a large `aud` array cost
  about 160 MB of allocation and 0.4 s per call with five expected audiences, and grew with each
  one added, before any key was consulted. `Verify` now looks up the key and checks the
  signature first, then the time window, then the audience against a set. A mismatch returns
  `ErrNoExpectedAudience`, which no longer echoes the token's or the expected audiences.
  `jose.Audiences` reads an `aud` array member by member and rejects one over the new
  `jose.MaxAudiences` (256) with `jose.ErrInputTooLarge`, so such a token now costs about
  1.5 MB and 17 ms. A token that is both badly signed and expired or for another audience now
  reports `ErrInvalidSignature`.
- **`hsm.AsymmetricDecryptionKey.Certificates` returns a certificate only if it certifies the
  key.** A certificate object is tied to a key only by sharing its `CKA_ID` or `CKA_LABEL`, and
  certificates are public objects that a session need not be logged in to create on many tokens.
  `Certificates` returned whatever `FindCertificate` found, and `Encryptor` published it in the
  `x5c` of the JWK it built, so a certificate for another key was served under this key. The
  certificate's public key is now compared with the key's; a mismatch, or a missing certificate,
  yields no certificate.

### Added

- **REUSE compliance.** Every file now declares its copyright holder and licence with
  `SPDX-FileCopyrightText`/`SPDX-License-Identifier` tags; the licence text is in `LICENSES/MIT.txt`,
  and the files that cannot carry a comment — `go.sum`, `.go-version` and the two CBOM
  assets — are declared in `REUSE.toml`, as is `go-licenses.tpl`, whose SPDX block is template body
  emitted into `NOTICE.md` rather than a header of its own. `make reuse` lints it locally and a new
  REUSE workflow runs it, and the `NOTICE.md` drift check, on every push. 21 files gained a header,
  including `.github/`, where the templates carry YAML front matter and the header goes below it.
- `scripts/check-notices.sh` and `make check-notices`: `NOTICE.md` can no longer drift from the
  module graph. `make notices` still regenerates it, but the released `go-licenses` (v1.6.0, what `@latest`
  installs) fails when the package graph reaches the standard library's `weak` package
  (google/go-licenses#128), so the check uses only the go command and works on the toolchain this
  repository pins.
- RSA-OAEP support for asymmetric encryption and decryption (SHA-1 and SHA-2 variants).
- AES-CBC-then-HMAC direct encryption support.
- A Cryptography Bill of Materials (CBOM) under `assets/cbom/`.
- `make release VERSION=x.y.z`, `make lint`, `make lint-fix`, `make notices`, `make version` and
  `make govulncheck` Makefile targets.
- `go-licenses`-generated `NOTICE.md` third-party license report.

### Changed

- `LICENSE` gained a second holder line, `Copyright (c) 2026 Contributors to the Eclipse KeyPont
  project`, and every file that already named Thales Group now carries the Eclipse KeyPont line as
  well. gose spans two eras — work Thales Group wrote before contributing the project to the Eclipse
  Foundation, and work since — and both are real holders. `README.md` gained a Licence section
  stating that (eclipse-keypont/pkcs11-go#80).
- `crypto11/v2` moved to
  [`v2.0.4`](https://github.com/eclipse-keypont/crypto11/releases/tag/v2.0.4), which raises its own
  `pkcs11-go` floor to
  [`v1.6.3`](https://github.com/eclipse-keypont/pkcs11-go/releases/tag/v1.6.3), the version `go.mod`
  names directly, so one `go get` of gose resolves a single binding. `v1.6.3` fixes the loader
  reading a function list as a `CK_FUNCTION_LIST_3_2` whenever it reported 3.2 *or later*: a module
  whose default interface was 3.3 or 4.0 had every call, the common 2.x entry points included, sent
  through a layout nothing guarantees starts with the 3.2 one. A list is now used as 3.2 only when
  it reports exactly 3.2, `C_GetInterfaceList` is tried after `C_GetInterface("PKCS 11", {3, 2})` and
  the default interface, and a module offering only a newer interface reports `SupportsV32() ==
  false`. No public API changed in either dependency, so gose's own API is untouched. The
  test-only indirect `github.com/stretchr/objx` moved v0.5.3 → v0.9.0, so every module in `go.mod`
  is at its newest tag.
- `NOTICE.md` was regenerated after those bumps. The previous report still named `crypto11/v2
  v2.0.3` and `pkcs11-go v1.6.2`.
- The build and test toolchain moved from go1.27.4 to go1.27.5. go1.27.5 is a
  security release that fixes four standard-library vulnerabilities `govulncheck`
  reports on go1.27.4 through gose's reachable code: `GO-2026-7038` (excessive
  memory consumption from unused JSON errors in `encoding/json`), `GO-2026-7049`
  and `GO-2026-7051` (connection pooling and IDNA handling in `net/http`), and
  `GO-2026-7052` (excessive CPU usage forwarding trailers in `net/http`'s reverse
  proxy).
- `crypto11/v2` moved to `v2.0.3`, which raises its own minimum `pkcs11-go`
  to [`v1.6.2`](https://github.com/eclipse-keypont/pkcs11-go/releases/tag/v1.6.2),
  the version `go.mod` now names, so the stack resolves one binding. No public
  API changed: the release adds REUSE 3.3 headers and `LICENSES/`, folds the
  local checks into `make precommit`, and adds a Debian repack check.
  `internal/pool` stays Apache-2.0 and the module stays MIT. `go.mod` requires
  both modules directly, so a single `go get` of gose resolves the fixed binding.
- `NOTICE.md` was regenerated after those bumps. It still named
  `crypto11/v2 v2.0.0-rc10` and `pkcs11-go v1.2.0`.
- The `toolchain` directive is gone from `go.mod`. The toolchain is pinned by
  [`.go-version`](.go-version) — go1.27.5 — for local builds and for the CI jobs
  that need one version, and CI runs the suite on a Go matrix: the `go` directive's
  minimum (`1.25`), oldstable and stable, each with `GOTOOLCHAIN=local` so a matrix
  entry cannot quietly build with another version.
- The vulnerability gate is clean again. It resolves its toolchain from
  `.go-version`, and go1.27.5 carries the `net/http` fix for GO-2026-6859 and the
  four advisories above.
- Build and test toolchain bumped from `go1.27.2` to `go1.27.3` (`toolchain` directive in
  `go.mod` and `.go-version`). go1.27.3 is a patch release that fixes the `crypto/x509`
  standard-library vulnerability `GO-2026-6809` ("distrust compromised intermediate
  certificates") flagged by `govulncheck` on go1.27.2.
- `JweDirectEncryptorBlock` documents that its IV is fixed for the instance's lifetime — the
  `cipher.BlockMode` it wraps carries its own chaining state — so one encryptor must be built per
  message with a fresh IV, as k8s-kms-plugin does. A per-operation IV needs a `BlockEncryptionKey`
  API change and is tracked as open.
- `JweHeader` and `Jwe` are marked `// Deprecated` in favor of `JweProtectedHeader` and
  `JweRfc7516Compact`.
- Full `golangci-lint` cleanup across the codebase (`gofmt`/`goimports` comment conventions,
  ineffassign, and related findings).
- Build and test toolchain bumped from `go1.27.1` to `go1.27.2` (`toolchain` directive in
  `go.mod` and `.go-version`). go1.27.2 is a patch release that fixes the `net/http` and
  `net/http/internal/http2` standard-library vulnerabilities flagged by `govulncheck` on
  go1.27.1.
- **`gosec` pinned to a `master` commit** (`7157726`, `x/tools` v0.52.0) in
  `.github/workflows/gosec.yml` and the `Makefile`, instead of the v2.29.0 release. The
  v2.29.0 release links `golang.org/x/tools` v0.49.0, which cannot decode the go1.27.2
  export data (version 5 is greater than the maximum supported version 4) and fails the
  scan with an import error. Move back to a tagged release once one ships
  `x/tools` >= v0.50.0.

### CI/CD & supply chain

- CI builds `linux/386` and `linux/arm` (armv7) in addition to amd64, so the
  layer underneath this module cannot regress to amd64-only again.
- Unified security/quality pipeline shared across the pkcs11-go / crypto11 / gose projects:
  CodeQL, govulncheck, OpenSSF Scorecard, dependency review, and golangci-lint gate every push
  (replacing Travis CI).
- Secret scanning is provided by GitHub native secret scanning and push protection rather than an
  in-CI Gitleaks workflow — see [`.github/SECRET_SCANNING.md`](./.github/SECRET_SCANNING.md).
- All third-party GitHub Actions pinned to commit SHAs.
- Tagged releases now produce a signed, **SLSA level 3**-attested source archive
  (via [slsa-github-generator](https://github.com/slsa-framework/slsa-github-generator) and
  keyless [cosign](https://github.com/sigstore/cosign)) — see
  [Releases & verification](./README.md#releases--verification) in the README.

## Pre-1.0 (ThalesGroup/ThalesIgnite era, v0.x)

Originally maintained at `github.com/ThalesIgnite/gose`, later `github.com/ThalesGroup/gose`, built
on `miekg/pkcs11` and `crypto11` v1, and released as `v0.7.3` – `v0.13.0-rc1` with no stability
guarantee. Notable milestones:

- Core JOSE/JWT/JWK/JWS/JWKS implementation with HSM-backed keys via `crypto11`.
- Context support added to `TrustStore.Get` and the JWKS HTTP client.
- RSA-OAEP encryption/decryption, AES-CBC+HMAC direct encryption.
- CVE-2025-27144-equivalent DoS fix (unbounded compact-JWT/JWE splitting, unbounded JWKS fetch
  timeout).
- `logrus` removed in favor of the standard library and `log/slog`.
- Repository moved to `github.com/eclipse-keypont/gose`.
- Experimental ML-KEM (post-quantum) support was added against `draft-ietf-jose-pqc-kem-05`, then
  removed in v1.0.0 once the draft dropped JOSE from its scope.

Full commit history for this era is available via `git log v0.7.3..v0.13.0-rc1` or the
[GitHub Releases](https://github.com/eclipse-keypont/gose/releases) page.
