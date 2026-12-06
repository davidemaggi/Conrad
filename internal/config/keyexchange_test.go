package config

import (
	"crypto/tls"
	"slices"
	"testing"
)

func TestKeyExchangeGroups(t *testing.T) {
	c := Default()
	got, err := c.KeyExchangeGroups()
	if err != nil || !slices.Equal(got, DefaultKeyExchange) {
		t.Fatalf("default = %v, %v; want %v", got, err, DefaultKeyExchange)
	}
	got[0] = tls.CurveP521
	if DefaultKeyExchange[0] != tls.X25519MLKEM768 {
		t.Fatal("KeyExchangeGroups must not alias DefaultKeyExchange")
	}

	c.TLSKeyExchange = []string{"SecP384r1MLKEM1024", " x25519mlkem768 ", "P-384", "secp384r1"}
	got, err = c.KeyExchangeGroups()
	want := []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.CurveP384}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("parsed = %v, %v; want %v (aliases, case and duplicates)", got, err, want)
	}

	c.TLSKeyExchange = []string{"X25519", "kyber768"}
	if _, err := c.KeyExchangeGroups(); err == nil {
		t.Fatal("unknown group must be rejected")
	}
	if err := c.Validate(); err == nil {
		t.Fatal("Validate must report an unknown tls_key_exchange group")
	}
}

func TestKeyExchangeFromEnv(t *testing.T) {
	t.Setenv("CONRAD_TLS_KEY_EXCHANGE", "SecP384r1MLKEM1024, secp384r1")
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := c.KeyExchangeGroups()
	if want := []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}; !slices.Equal(got, want) {
		t.Fatalf("groups = %v, want %v", got, want)
	}
}

func TestIsPostQuantumKeyExchange(t *testing.T) {
	for _, g := range DefaultKeyExchange {
		want := g == tls.X25519MLKEM768 || g == tls.SecP256r1MLKEM768 || g == tls.SecP384r1MLKEM1024
		if IsPostQuantumKeyExchange(g) != want {
			t.Errorf("IsPostQuantumKeyExchange(%v) = %v", g, !want)
		}
	}
}
