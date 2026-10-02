package writers

import (
	"path/filepath"
	"testing"

	"github.com/helviojunior/certcrawler/pkg/models"
)

// The same host is written by several DbWriters (control DB + user DB). IDs
// assigned by the first database must not leak into the second one.
func TestDbWriterMultipleDatabases(t *testing.T) {
	dir := t.TempDir()

	w1, err := NewDbWriter("sqlite:///"+filepath.Join(dir, "a.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	w2, err := NewDbWriter("sqlite:///"+filepath.Join(dir, "b.db"), false)
	if err != nil {
		t.Fatal(err)
	}

	newHost := func(sni string) *models.Host {
		h := &models.Host{
			Ip:   "10.0.0.1",
			Port: 443,
			SNI:  sni,
			Certificates: []*models.Certificate{{
				Fingerprint: "fp-" + sni,
				Names:       []*models.CertNames{{Type: "DNS", Name: sni}},
			}},
		}
		h.AddFQDN(sni)
		return h
	}

	// Pad the first database so its IDs run ahead of the second one's.
	for _, sni := range []string{"pad1.example.com", "pad2.example.com"} {
		if err := w1.Write(newHost(sni)); err != nil {
			t.Fatal(err)
		}
	}

	// Seed the second database so the IDs from the first one clash with an existing row.
	if err := w2.Write(newHost("other.example.com")); err != nil {
		t.Fatal(err)
	}
	if err := w2.Write(newHost("other2.example.com")); err != nil {
		t.Fatal(err)
	}
	if err := w2.Write(newHost("other3.example.com")); err != nil {
		t.Fatal(err)
	}

	h := newHost("www.example.com")
	if err := w1.Write(h); err != nil {
		t.Fatal(err)
	}
	if err := w2.Write(h); err != nil {
		t.Fatalf("second database write failed: %v", err)
	}

	var count int64
	w2.conn.Model(&models.Host{}).Count(&count)
	if count != 4 {
		t.Fatalf("expected 4 hosts in second database, got %d", count)
	}
}
