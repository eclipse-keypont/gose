// SPDX-FileCopyrightText: 2026 Thales Group and the gose Contributors
// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package jose

import (
	"bytes"
	"encoding/json"
)

// Jwks key store
type Jwks struct {
	Keys []Jwk `json:"keys"`
}

// UnmarshalJSON byte slice into key store, or error
func (j *Jwks) UnmarshalJSON(data []byte) error {
	// Bound the document before decoding: a JWKS body is remote input and the loop
	// below materialises every key it names.
	if len(data) > MaxJwksSize {
		return ErrInputTooLarge
	}
	var unmarshalTo struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &unmarshalTo); err != nil {
		return err
	}
	for _, blob := range unmarshalTo.Keys {
		jwk, err := UnmarshalJwk(bytes.NewReader(blob))
		if err != nil {
			return err
		}
		j.Keys = append(j.Keys, jwk)
	}
	return nil
}
