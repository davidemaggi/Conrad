package api

import (
	"crypto/fips140"
	"net/http"
	"time"

	"github.com/davidemaggi/conrad/internal/ca"
	"github.com/davidemaggi/conrad/internal/crypto/signer"
)

// TLSInventory describes Conrad's own TLS listener for the crypto inventory.
type TLSInventory struct {
	// Mode is the tls_mode ("self" or "off").
	Mode string `json:"mode"`
	// ConfiguredKeyExchange is the tls_key_exchange allowlist.
	ConfiguredKeyExchange []string `json:"configuredKeyExchange"`
	// EffectiveKeyExchange is what this process can actually negotiate,
	// after GODEBUG and FIPS 140-3 mode (verified by in-memory handshakes).
	EffectiveKeyExchange []string `json:"effectiveKeyExchange"`
	// PostQuantumKeyExchange is true when a hybrid ML-KEM group is effective.
	PostQuantumKeyExchange bool `json:"postQuantumKeyExchange"`
	// HandshakesByKeyExchange counts handshakes since start by negotiated group.
	HandshakesByKeyExchange map[string]uint64 `json:"handshakesByKeyExchange"`
}

type cryptoAuthority struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	Status   string    `json:"status"`
	NotAfter time.Time `json:"notAfter"`
	// KeyAlgorithm is the CA's own key; SignsWith is the algorithm it uses for
	// certificates, CRLs and OCSP; SignedWith is how its certificate is signed.
	KeyAlgorithm string `json:"keyAlgorithm"`
	SignsWith    string `json:"signsWith"`
	SignedWith   string `json:"signedWith"`
	PostQuantum  bool   `json:"postQuantum"`
}

// pqSignatureStatus is reported verbatim so the inventory never implies
// post-quantum certificates exist.
const pqSignatureStatus = "not supported: Go's crypto/x509 has no ML-DSA or SLH-DSA, there is no public ML-DSA API in Go, " +
	"the PKCS#11 provider has no ML-DSA mechanism, and mainstream TLS and ACME clients do not accept such certificates"

// cryptoInventory lists where cryptography lives in this Conrad instance
// and which algorithms are in use.
func (a *API) cryptoInventory(w http.ResponseWriter, r *http.Request) {
	auths, err := a.Store.ListAuthorities(r.Context())
	if err != nil {
		a.failErr(w, err)
		return
	}
	byAlg, err := a.Store.CountByKeyAlgorithm(r.Context())
	if err != nil {
		a.failErr(w, err)
		return
	}
	cas := make([]cryptoAuthority, 0, len(auths))
	for _, x := range auths {
		v := cryptoAuthority{ID: x.ID, Name: x.Name, Kind: x.Kind, Status: x.Status, NotAfter: x.NotAfter}
		if cs, err := ca.ParseCertificatesPEM([]byte(x.CertPEM)); err == nil && len(cs) > 0 {
			c := cs[0]
			v.KeyAlgorithm = keyAlgorithm(c.PublicKey)
			v.SignsWith = signer.SignatureAlgorithm(c.PublicKey).String()
			v.SignedWith = c.SignatureAlgorithm.String()
		}
		cas = append(cas, v)
	}
	tlsInfo := TLSInventory{Mode: "off"}
	if a.TLSInventory != nil {
		tlsInfo = a.TLSInventory()
	}
	writeJSON(w, 200, map[string]any{
		"tls":         tlsInfo,
		"fips140":     fips140.Enabled(),
		"keyProvider": a.CA.Provider().Name(),
		"authorities": cas,
		"certificates": map[string]any{
			"activeByKeyAlgorithm": byAlg,
		},
		"postQuantumSignatures": map[string]any{
			"supported": false,
			"status":    pqSignatureStatus,
		},
	})
}
