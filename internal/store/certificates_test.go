package store

import (
	"context"
	"testing"
	"time"
)

func TestCountByKeyAlgorithm(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := s.Now()
	key := &CAKey{Provider: "software", Algorithm: "ecdsa-p256", Blob: []byte("x")}
	if err := s.InsertKey(ctx, key); err != nil {
		t.Fatal(err)
	}
	iss := &Authority{Slug: "homelab", Name: "Homelab", Kind: "issuer", Status: "active", KeyID: key.ID, Serial: "a", NotAfter: now.Add(time.Hour)}
	if err := s.InsertAuthority(ctx, iss); err != nil {
		t.Fatal(err)
	}
	certs := []*Certificate{
		{Serial: "1", KeyAlgorithm: "ecdsa-p256", NotAfter: now.Add(time.Hour)},
		{Serial: "2", KeyAlgorithm: "ecdsa-p256", NotAfter: now.Add(time.Hour)},
		{Serial: "3", KeyAlgorithm: "rsa-3072", NotAfter: now.Add(time.Hour)},
		{Serial: "4", KeyAlgorithm: "rsa-2048", NotAfter: now.Add(-time.Hour)},                    // expired
		{Serial: "5", KeyAlgorithm: "ed25519", NotAfter: now.Add(time.Hour), Status: CertRevoked}, // revoked
	}
	for _, c := range certs {
		c.SANs = []string{}
		c.IssuerID, c.IssuerSlug = iss.ID, iss.Slug
		if err := s.InsertCertificate(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.CountByKeyAlgorithm(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"ecdsa-p256": 2, "rsa-3072": 1}
	if len(got) != len(want) || got["ecdsa-p256"] != 2 || got["rsa-3072"] != 1 {
		t.Fatalf("counts = %v, want %v", got, want)
	}
}
