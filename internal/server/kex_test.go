package server

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/davidemaggi/conrad/internal/config"
)

func testManager(t *testing.T, groups ...tls.CurveID) *tlsManager {
	t.Helper()
	cert, err := selfSigned([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	m := &tlsManager{s: &Server{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, groups: groups}
	m.cert.Store(cert)
	return m
}

// handshake runs a client handshake against m over loopback TCP and returns
// the negotiated group, or an error. TCP rather than net.Pipe: after a
// HelloRetryRequest both sides write a compatibility ChangeCipherSpec at the
// same time, which deadlocks an unbuffered pipe.
func handshake(m *tlsManager, version uint16, groups ...tls.CurveID) (tls.CurveID, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	go func() {
		sc, err := ln.Accept()
		if err != nil {
			return
		}
		defer sc.Close()
		_ = tls.Server(sc, m.config()).Handshake()
	}()
	cc, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		return 0, err
	}
	defer cc.Close()
	_ = cc.SetDeadline(time.Now().Add(10 * time.Second))
	cli := tls.Client(cc, &tls.Config{MinVersion: version, MaxVersion: version, CurvePreferences: groups, InsecureSkipVerify: true})
	if err := cli.Handshake(); err != nil {
		return 0, err
	}
	return cli.ConnectionState().CurveID, nil
}

func TestKeyExchangeAllowlist(t *testing.T) {
	tests := []struct {
		name     string
		allow    []tls.CurveID
		version  uint16
		client   []tls.CurveID // nil = Go client defaults
		want     tls.CurveID   // 0 = handshake must fail
		minTLS13 bool
	}{
		{name: "highest level only: matching client", allow: []tls.CurveID{tls.SecP384r1MLKEM1024}, version: tls.VersionTLS13, client: nil, want: tls.SecP384r1MLKEM1024, minTLS13: true},
		{name: "highest level only: weaker hybrid refused", allow: []tls.CurveID{tls.SecP384r1MLKEM1024}, version: tls.VersionTLS13, client: []tls.CurveID{tls.X25519MLKEM768}, minTLS13: true},
		{name: "hybrid only: classical client refused", allow: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768}, version: tls.VersionTLS13, client: []tls.CurveID{tls.X25519, tls.CurveP256}, minTLS13: true},
		{name: "hybrid only: TLS 1.2 refused", allow: []tls.CurveID{tls.X25519MLKEM768}, version: tls.VersionTLS12, minTLS13: true},
		{name: "mixed: TLS 1.2 still allowed", allow: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}, version: tls.VersionTLS12, want: tls.CurveP384},
		{name: "classical only: hybrid-only client refused", allow: []tls.CurveID{tls.X25519}, version: tls.VersionTLS13, client: []tls.CurveID{tls.X25519MLKEM768}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := testManager(t, tt.allow...)
			if got := m.config().MinVersion == tls.VersionTLS13; got != tt.minTLS13 {
				t.Errorf("MinVersion TLS 1.3 = %v, want %v", got, tt.minTLS13)
			}
			got, err := handshake(m, tt.version, tt.client...)
			if tt.want == 0 {
				if err == nil {
					t.Fatalf("handshake succeeded with %v, want failure", got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("negotiated %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestKeyExchangeHandshakeCounters(t *testing.T) {
	m := testManager(t)
	for _, g := range []tls.CurveID{tls.X25519MLKEM768, tls.X25519MLKEM768, tls.CurveP256} {
		if _, err := handshake(m, tls.VersionTLS13, g); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := handshake(m, tls.VersionTLS12); err != nil {
		t.Fatal(err)
	}
	m.effectiveKeyExchange() // probes must not be counted
	got := m.stats.snapshot()
	want := map[tls.CurveID]uint64{tls.X25519MLKEM768: 2, tls.CurveP256: 1, tls.X25519: 1}
	if len(got) != len(want) {
		t.Fatalf("counters = %v, want %v", got, want)
	}
	for g, n := range want {
		if got[g] != n {
			t.Errorf("%v = %d, want %d", g, got[g], n)
		}
	}

	inv := m.inventory()
	if !inv.PostQuantumKeyExchange || inv.HandshakesByKeyExchange["X25519MLKEM768"] != 2 || inv.HandshakesByKeyExchange["SecP384r1MLKEM1024"] != 0 {
		t.Fatalf("inventory = %+v", inv)
	}
	if _, ok := inv.HandshakesByKeyExchange["SecP384r1MLKEM1024"]; !ok {
		t.Error("effective groups with no handshakes must be listed with 0")
	}
}

func TestEffectiveKeyExchange(t *testing.T) {
	if got := testManager(t).effectiveKeyExchange(); !slices.Equal(got, config.DefaultKeyExchange) {
		t.Fatalf("effective = %v, want %v", got, config.DefaultKeyExchange)
	}
	// GODEBUG is re-read when changed, so the probe must notice hybrids being
	// disabled even though they are in the allowlist.
	t.Setenv("GODEBUG", "tlsmlkem=0")
	m := testManager(t)
	got := m.effectiveKeyExchange()
	if slices.ContainsFunc(got, config.IsPostQuantumKeyExchange) || !slices.Contains(got, tls.X25519) {
		t.Fatalf("effective with tlsmlkem=0 = %v, want classical groups only", got)
	}
	if m.inventory().PostQuantumKeyExchange {
		t.Fatal("inventory must not claim post-quantum key exchange with tlsmlkem=0")
	}
}
