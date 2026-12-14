package qauth

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4/jwt"
)

// VerifySigned checks a signed token that is NOT an access token (an ID token
// or a back-channel logout token): signature (public-key algorithms the issuer
// publishes), exact issuer, audience and expiry. types lists the header typ
// values accepted (lower case; "" = no typ at all). It answers the claims
// (numbers as json.Number); the caller checks the claims that are its own
// (nonce, events, ...). A refused token is an *Error as for Verify.
func (v *Verifier) VerifySigned(ctx context.Context, token, audience string, types []string) (map[string]any, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, tokenErr(CodeTokenMissing, "No token was sent.", nil)
	}
	alg, kid, typ, err := peekHeader(token)
	if err != nil {
		return nil, tokenErr(CodeTokenMalformed, "The token is not a signed token.", err)
	}
	if !asymmetric[alg] || (v.narrow != nil && !slices.Contains(v.narrow, alg)) {
		return nil, tokenErr(CodeBadSignature, fmt.Sprintf("The token's algorithm %q is not accepted.", alg), nil)
	}
	if !slices.Contains(types, strings.ToLower(typ)) {
		return nil, tokenErr(CodeNotAccessToken, "This is not the kind of token expected here.", nil)
	}
	tok, err := jwt.ParseSigned(token, allAsymmetric)
	if err != nil {
		return nil, tokenErr(CodeTokenMalformed, "The token is not a signed token.", err)
	}
	var unsafe json.RawMessage
	if err := tok.UnsafeClaimsWithoutVerification(&unsafe); err != nil {
		return nil, tokenErr(CodeTokenMalformed, "The token's claims cannot be read.", err)
	}
	pre, err := decodeClaims(unsafe)
	if err != nil {
		return nil, err
	}
	iss, _ := pre["iss"].(string)
	if iss == "" || !slices.Contains(v.cfg.Issuers, iss) { // exact match BEFORE any fetch
		return nil, tokenErr(CodeWrongIssuer, "The token is from an issuer this service does not accept.", nil)
	}
	keys, err := v.keysFor(ctx, iss, alg, kid)
	if err != nil {
		return nil, err
	}
	var payload json.RawMessage
	verified := false
	for _, k := range keys {
		if err := tok.Claims(k.Key, &payload); err == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, tokenErr(CodeBadSignature, "The token's signature is not valid.", nil)
	}
	all, err := decodeClaims(payload)
	if err != nil {
		return nil, err
	}
	now := v.now()
	exp, ok, err := numericDate(all, "exp")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, tokenErr(CodeTokenMalformed, "The token has no expiry.", nil)
	}
	if now.After(exp.Add(v.leeway)) {
		return nil, tokenErr(CodeTokenExpired, "The token has expired.", nil)
	}
	if _, ok, err := numericDate(all, "iat"); err != nil {
		return nil, err
	} else if !ok {
		return nil, tokenErr(CodeTokenMalformed, "The token has no issue time (iat).", nil)
	}
	if t, ok, err := numericDate(all, "nbf"); err != nil {
		return nil, err
	} else if ok && t.After(now.Add(v.leeway)) {
		return nil, tokenErr(CodeNotYetValid, "The token is not valid yet.", nil)
	}
	aud, err := audiences(all)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(aud, audience) {
		return nil, tokenErr(CodeWrongAudience, "The token is not meant for this service.", nil)
	}
	return all, nil
}
