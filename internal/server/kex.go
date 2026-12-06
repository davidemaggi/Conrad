package server

import (
	"crypto/tls"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/davidemaggi/conrad/internal/api"
	"github.com/davidemaggi/conrad/internal/config"
)

// kexStats counts TLS handshakes by negotiated key exchange group.
type kexStats struct {
	mu     sync.Mutex
	counts map[tls.CurveID]uint64
}

func (s *kexStats) record(g tls.CurveID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counts == nil {
		s.counts = map[tls.CurveID]uint64{}
	}
	s.counts[g]++
}

func (s *kexStats) snapshot() map[tls.CurveID]uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[tls.CurveID]uint64, len(s.counts))
	for g, n := range s.counts {
		out[g] = n
	}
	return out
}

// effectiveKeyExchange returns the configured groups that a handshake can
// actually negotiate in this process. It runs one in-memory TLS 1.3
// handshake per group, so it reflects GODEBUG (tlsmlkem, tlssecpmlkem) and
// FIPS 140-3 mode, which silently remove groups from the allowlist.
func (m *tlsManager) effectiveKeyExchange() []tls.CurveID {
	m.effOnce.Do(func() {
		cert, err := selfSigned([]string{"localhost"})
		if err != nil {
			return
		}
		for _, g := range m.keyExchange() {
			if probeKeyExchange(m.config(), cert, g) {
				m.eff = append(m.eff, g)
			}
		}
	})
	return slices.Clone(m.eff)
}

func probeKeyExchange(server *tls.Config, cert *tls.Certificate, g tls.CurveID) bool {
	server.GetCertificate = nil
	server.VerifyConnection = nil // keep probes out of the handshake counters
	server.Certificates = []tls.Certificate{*cert}

	sc, cc := net.Pipe()
	defer sc.Close()
	defer cc.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = sc.SetDeadline(deadline)
	_ = cc.SetDeadline(deadline)

	srv := tls.Server(sc, server)
	go func() {
		_ = srv.Handshake()
		sc.Close()
	}()
	cli := tls.Client(cc, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{g},
		InsecureSkipVerify: true, //nolint:gosec // in-memory probe against our own ephemeral certificate
	})
	return cli.Handshake() == nil && cli.ConnectionState().CurveID == g
}

// logKeyExchange reports the effective key exchange groups at startup and
// warns when configured groups are unavailable or no hybrid group is left.
func (m *tlsManager) logKeyExchange() {
	configured := m.keyExchange()
	effective := m.effectiveKeyExchange()
	log := m.s.Log
	log.Info("tls key exchange", "groups", groupNames(effective),
		"post_quantum", slices.ContainsFunc(effective, config.IsPostQuantumKeyExchange))
	var missing []tls.CurveID
	for _, g := range configured {
		if !slices.Contains(effective, g) {
			missing = append(missing, g)
		}
	}
	if len(missing) > 0 {
		log.Warn("tls key exchange groups unavailable in this process (check GODEBUG tlsmlkem/tlssecpmlkem and FIPS 140-3 mode)",
			"groups", groupNames(missing))
	}
	if len(effective) == 0 {
		log.Error("no tls key exchange group is usable: clients will not be able to connect")
	} else if !slices.ContainsFunc(effective, config.IsPostQuantumKeyExchange) {
		log.Warn("no hybrid post-quantum key exchange is enabled: session keys are exposed to harvest-now-decrypt-later attacks")
	}
}

func groupNames(gs []tls.CurveID) []string {
	out := make([]string, len(gs))
	for i, g := range gs {
		out[i] = g.String()
	}
	return out
}

// inventory describes the listener for GET /api/v1/system/crypto.
func (m *tlsManager) inventory() api.TLSInventory {
	effective := m.effectiveKeyExchange()
	counts := map[string]uint64{}
	for _, g := range effective {
		counts[g.String()] = 0
	}
	for g, n := range m.stats.snapshot() {
		counts[g.String()] = n
	}
	return api.TLSInventory{
		Mode:                    string(config.TLSSelf),
		ConfiguredKeyExchange:   groupNames(m.keyExchange()),
		EffectiveKeyExchange:    groupNames(effective),
		PostQuantumKeyExchange:  slices.ContainsFunc(effective, config.IsPostQuantumKeyExchange),
		HandshakesByKeyExchange: counts,
	}
}
