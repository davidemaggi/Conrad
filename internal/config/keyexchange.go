package config

import (
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
)

// DefaultKeyExchange is the TLS key exchange allowlist used when
// tls_key_exchange is not set: hybrid post-quantum groups first, then
// classical ECDHE for clients without ML-KEM support.
var DefaultKeyExchange = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

// keyExchangeNames maps accepted tls_key_exchange names (lower case) to
// groups. Canonical names are the IANA TLS Supported Groups names.
var keyExchangeNames = map[string]tls.CurveID{
	"x25519mlkem768":     tls.X25519MLKEM768,
	"secp256r1mlkem768":  tls.SecP256r1MLKEM768,
	"secp384r1mlkem1024": tls.SecP384r1MLKEM1024,
	"x25519":             tls.X25519,
	"secp256r1":          tls.CurveP256,
	"p-256":              tls.CurveP256,
	"p256":               tls.CurveP256,
	"secp384r1":          tls.CurveP384,
	"p-384":              tls.CurveP384,
	"p384":               tls.CurveP384,
	"secp521r1":          tls.CurveP521,
	"p-521":              tls.CurveP521,
	"p521":               tls.CurveP521,
}

// IsPostQuantumKeyExchange reports whether g is a hybrid ML-KEM group.
func IsPostQuantumKeyExchange(g tls.CurveID) bool {
	switch g {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	}
	return false
}

// KeyExchangeGroups returns the TLS key exchange allowlist for Conrad's own
// listener, in the configured order (crypto/tls applies its own preference
// order, always choosing a hybrid group when the client supports one).
func (c *Config) KeyExchangeGroups() ([]tls.CurveID, error) {
	if len(c.TLSKeyExchange) == 0 {
		return slices.Clone(DefaultKeyExchange), nil
	}
	var out []tls.CurveID
	for _, name := range c.TLSKeyExchange {
		g, ok := keyExchangeNames[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			return nil, fmt.Errorf("tls_key_exchange: unknown group %q (supported: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1, secp521r1)", name)
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	return out, nil
}
