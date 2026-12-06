package server

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"slices"
	"testing"

	"github.com/davidemaggi/conrad/internal/ca"
	"github.com/davidemaggi/conrad/internal/config"
	"github.com/davidemaggi/conrad/internal/crypto/signer"
	"github.com/davidemaggi/conrad/internal/store"
)

func TestTLSConfigSupportsHybridAndClassicalKeyExchange(t *testing.T) {
	cert, err := selfSigned([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	manager := &tlsManager{}
	manager.cert.Store(cert)

	tests := []struct {
		name        string
		version     uint16        // client min/max version
		groups      []tls.CurveID // client groups; nil = Go client defaults
		wantGroup   tls.CurveID
		wantVersion uint16
	}{
		{name: "hybrid X25519MLKEM768", version: tls.VersionTLS13, groups: []tls.CurveID{tls.X25519MLKEM768}, wantGroup: tls.X25519MLKEM768, wantVersion: tls.VersionTLS13},
		{name: "hybrid SecP256r1MLKEM768", version: tls.VersionTLS13, groups: []tls.CurveID{tls.SecP256r1MLKEM768}, wantGroup: tls.SecP256r1MLKEM768, wantVersion: tls.VersionTLS13},
		{name: "hybrid SecP384r1MLKEM1024", version: tls.VersionTLS13, groups: []tls.CurveID{tls.SecP384r1MLKEM1024}, wantGroup: tls.SecP384r1MLKEM1024, wantVersion: tls.VersionTLS13},
		// A client offering both hybrid and classical groups must get the hybrid.
		{name: "client defaults prefer hybrid", version: tls.VersionTLS13, wantGroup: tls.X25519MLKEM768, wantVersion: tls.VersionTLS13},
		{name: "hybrid preferred over classical", version: tls.VersionTLS13, groups: []tls.CurveID{tls.CurveP256, tls.SecP256r1MLKEM768}, wantGroup: tls.SecP256r1MLKEM768, wantVersion: tls.VersionTLS13},
		{name: "classical fallback X25519", version: tls.VersionTLS13, groups: []tls.CurveID{tls.X25519}, wantGroup: tls.X25519, wantVersion: tls.VersionTLS13},
		{name: "classical fallback P-256", version: tls.VersionTLS13, groups: []tls.CurveID{tls.CurveP256}, wantGroup: tls.CurveP256, wantVersion: tls.VersionTLS13},
		// Hybrid groups are TLS 1.3 only; TLS 1.2 clients must still connect.
		{name: "TLS 1.2 classical", version: tls.VersionTLS12, wantGroup: tls.X25519, wantVersion: tls.VersionTLS12},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			defer serverConn.Close()
			defer clientConn.Close()

			serverTLS := tls.Server(serverConn, manager.config())
			clientTLS := tls.Client(clientConn, &tls.Config{
				MinVersion:         tt.version,
				MaxVersion:         tt.version,
				CurvePreferences:   tt.groups,
				InsecureSkipVerify: true,
			})
			serverHandshake := make(chan error, 1)
			go func() {
				serverHandshake <- serverTLS.Handshake()
			}()
			if err := clientTLS.Handshake(); err != nil {
				t.Fatal(err)
			}
			if err := <-serverHandshake; err != nil {
				t.Fatal(err)
			}
			for side, cs := range map[string]tls.ConnectionState{
				"client": clientTLS.ConnectionState(),
				"server": serverTLS.ConnectionState(),
			} {
				if cs.Version != tt.wantVersion {
					t.Errorf("%s: version = %s, want %s", side, tls.VersionName(cs.Version), tls.VersionName(tt.wantVersion))
				}
				if cs.CurveID != tt.wantGroup {
					t.Errorf("%s: negotiated group = %v, want %v", side, cs.CurveID, tt.wantGroup)
				}
			}
		})
	}
}

// Hybrid groups exist only in TLS 1.3: a TLS 1.2 client that offers nothing
// else must be refused, not silently downgraded to something unexpected.
func TestTLSConfigRejectsHybridOnlyTLS12Client(t *testing.T) {
	cert, err := selfSigned([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	manager := &tlsManager{}
	manager.cert.Store(cert)

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	serverTLS := tls.Server(serverConn, manager.config())
	clientTLS := tls.Client(clientConn, &tls.Config{
		MaxVersion:         tls.VersionTLS12,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		InsecureSkipVerify: true,
	})
	go func() {
		_ = serverTLS.Handshake()
		serverConn.Close()
	}()
	if err := clientTLS.Handshake(); err == nil {
		t.Fatalf("handshake succeeded with group %v, want failure", clientTLS.ConnectionState().CurveID)
	}
}

func TestServerCertificateFollowsHostsAndConstraints(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	// The setup scenario from the field: external URL outside the root's constraint.
	s := &Server{
		Cfg:     &config.Config{TLSMode: config.TLSSelf, Hostnames: []string{"ca.dm.lab"}},
		Log:     log,
		Store:   st,
		BaseURL: "https://ca.example.casa",
	}
	s.CA = ca.New(st, signer.NewSoftware(), s.BaseURL, log)
	if _, _, err := s.CA.Init(ctx, ca.InitRequest{
		Secret:          "a very long passphrase",
		Subject:         ca.Subject{CommonName: "DM Lab Root CA"},
		NameConstraints: []string{"dm.lab"},
		Issuer:          ca.IssuerRequest{Slug: "default", Name: "DM Lab Issuer"},
	}); err != nil {
		t.Fatal(err)
	}
	s.tls = tlsManager{s: s, dir: t.TempDir()}

	names := func() []string {
		t.Helper()
		c := s.tls.cert.Load()
		if c == nil || c.Leaf == nil {
			t.Fatal("no certificate loaded")
		}
		return leafNames(c.Leaf)
	}

	if err := s.tls.refresh(ctx, true); err != nil {
		t.Fatal(err)
	}
	if got := names(); !slices.Equal(got, []string{"ca.dm.lab"}) {
		t.Fatalf("names = %v, want only ca.dm.lab (the external host violates the constraint)", got)
	}

	// Restart with an extra allowed hostname: the persisted certificate must be replaced.
	s.Cfg.Hostnames = []string{"ca.dm.lab", "conrad.dm.lab"}
	s.tls = tlsManager{s: s, dir: s.tls.dir}
	if err := s.tls.refresh(ctx, false); err != nil {
		t.Fatal(err)
	}
	if got := names(); !sameNames(got, []string{"ca.dm.lab", "conrad.dm.lab"}) {
		t.Fatalf("names = %v after adding a hostname", got)
	}

	// Restart with a hostname removed: the extra name must disappear too.
	s.Cfg.Hostnames = []string{"ca.dm.lab"}
	s.tls = tlsManager{s: s, dir: s.tls.dir}
	if err := s.tls.refresh(ctx, false); err != nil {
		t.Fatal(err)
	}
	if got := names(); !slices.Equal(got, []string{"ca.dm.lab"}) {
		t.Fatalf("names = %v after removing a hostname", got)
	}

	// Unchanged config: the certificate on disk is reused, not re-issued.
	before := s.tls.cert.Load().Leaf.SerialNumber
	s.tls = tlsManager{s: s, dir: s.tls.dir}
	if err := s.tls.refresh(ctx, false); err != nil {
		t.Fatal(err)
	}
	if s.tls.cert.Load().Leaf.SerialNumber.Cmp(before) != 0 {
		t.Fatal("certificate re-issued although the hostnames did not change")
	}
}
