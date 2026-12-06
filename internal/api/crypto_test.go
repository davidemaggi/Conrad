package api

import "testing"

func TestCryptoInventory(t *testing.T) {
	c, tok, _ := setupAPI(t)
	if code := c.do("GET", "/api/v1/system/crypto", nil, nil); code != 401 {
		t.Fatalf("inventory without session: %d", code)
	}
	doSetup(t, c, tok.Value())

	var inv struct {
		TLS struct {
			Mode                   string `json:"mode"`
			PostQuantumKeyExchange bool   `json:"postQuantumKeyExchange"`
		} `json:"tls"`
		KeyProvider string `json:"keyProvider"`
		Authorities []struct {
			Kind         string `json:"kind"`
			KeyAlgorithm string `json:"keyAlgorithm"`
			SignsWith    string `json:"signsWith"`
			SignedWith   string `json:"signedWith"`
			PostQuantum  bool   `json:"postQuantum"`
		} `json:"authorities"`
		Certificates struct {
			ActiveByKeyAlgorithm map[string]int `json:"activeByKeyAlgorithm"`
		} `json:"certificates"`
		PostQuantumSignatures struct {
			Supported bool   `json:"supported"`
			Status    string `json:"status"`
		} `json:"postQuantumSignatures"`
	}
	if code := c.do("GET", "/api/v1/system/crypto", nil, &inv); code != 200 {
		t.Fatalf("inventory: %d", code)
	}
	if inv.TLS.Mode != "off" || inv.TLS.PostQuantumKeyExchange {
		t.Errorf("tls without a listener = %+v, want mode off and no PQ claim", inv.TLS)
	}
	if inv.KeyProvider != "software" {
		t.Errorf("keyProvider = %q", inv.KeyProvider)
	}
	if len(inv.Authorities) != 2 {
		t.Fatalf("authorities = %+v, want root and issuer", inv.Authorities)
	}
	for _, a := range inv.Authorities {
		if a.KeyAlgorithm != "ecdsa-p256" || a.SignsWith != "ECDSA-SHA256" || a.SignedWith != "ECDSA-SHA256" || a.PostQuantum {
			t.Errorf("%s = %+v", a.Kind, a)
		}
	}
	if inv.Certificates.ActiveByKeyAlgorithm == nil {
		t.Error("activeByKeyAlgorithm missing")
	}
	if inv.PostQuantumSignatures.Supported || inv.PostQuantumSignatures.Status == "" {
		t.Errorf("postQuantumSignatures = %+v", inv.PostQuantumSignatures)
	}
}
