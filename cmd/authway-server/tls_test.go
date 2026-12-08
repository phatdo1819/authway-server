package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writePair writes a certificate of a name, valid until notAfter, signed by itself
func writePair(t *testing.T, dir, name string, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: notAfter.AddDate(-1, 0, 0), NotAfter: notAfter, DNSNames: []string{name},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

type testClock struct{ now time.Time }

func (c *testClock) Now() time.Time { return c.now }

// serving is the certificate a handshake gets now
func serving(t *testing.T, c *certificates) *x509.Certificate {
	t.Helper()
	pair, err := c.get(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// A self-signed certificate is made the first time, and made again 30 days before its end; a pair of your own is
// loaded without a restart, never replaced, and one that doesn't load leaves the one before in use.
func TestCertificates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	clock := &testClock{now: time.Now()}
	certs, created, err := loadCertificates(dir, []string{"vpn.example.com", "10.0.0.5"}, nil, clock.Now)
	if err != nil || !created {
		t.Fatalf("first start: %v %v", created, err)
	}
	first := serving(t, certs)
	info := certs.info()
	if !info.SelfSigned || first.NotAfter.Before(clock.now.AddDate(1, 11, 0)) || len(info.Names) != 4 || info.Error != "" {
		t.Fatalf("self-signed: %+v", info)
	}
	// the SHA-256 of the certificate served, as the browsers show it
	sum := sha256.Sum256(first.Raw)
	if len(info.Fingerprint) != 32*3-1 || strings.Count(info.Fingerprint, ":") != 31 || info.Fingerprint != strings.ToUpper(info.Fingerprint) {
		t.Errorf("fingerprint: %q", info.Fingerprint)
	}
	if strings.ReplaceAll(info.Fingerprint, ":", "") != strings.ToUpper(hex.EncodeToString(sum[:])) {
		t.Errorf("fingerprint %q isn't the SHA-256 of the certificate", info.Fingerprint)
	}
	// a restart keeps it
	again, created, err := loadCertificates(dir, nil, nil, clock.Now)
	if err != nil || created || serving(t, again).SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatalf("second start: %v %v", created, err)
	}

	// near its end: a new one, at the next reading of the files
	clock.now = first.NotAfter.Add(-20 * 24 * time.Hour)
	renewed := serving(t, certs)
	if renewed.SerialNumber.Cmp(first.SerialNumber) == 0 || renewed.NotAfter.Before(clock.now.AddDate(1, 11, 0)) {
		t.Fatalf("not renewed: until %v", renewed.NotAfter)
	}
	// the files have it too, for the next start
	if reloaded, created, _ := loadCertificates(dir, nil, nil, clock.Now); created || serving(t, reloaded).SerialNumber.Cmp(renewed.SerialNumber) != 0 {
		t.Error("the new certificate isn't in the files")
	}

	// a pair of your own: loaded within certCheckEvery, without a restart
	writePair(t, dir, "vpn.example.com", clock.now.AddDate(0, 0, 20))
	if serving(t, certs).SerialNumber.Cmp(renewed.SerialNumber) != 0 {
		t.Error("read again before certCheckEvery")
	}
	clock.now = clock.now.Add(certCheckEvery)
	own := serving(t, certs)
	if own.Subject.CommonName != "vpn.example.com" {
		t.Fatalf("own certificate not loaded: %s", own.Subject.CommonName)
	}
	// near its end too, but never replaced
	clock.now = clock.now.Add(certCheckEvery)
	if serving(t, certs).SerialNumber.Cmp(own.SerialNumber) != 0 {
		t.Error("own certificate replaced")
	}
	if info := certs.info(); info.SelfSigned || info.Names[0] != "vpn.example.com" || info.Error != "" {
		t.Errorf("own: %+v", info)
	}

	// a broken file: the one before stays, and the error is said
	os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("not a certificate"), 0o644)
	clock.now = clock.now.Add(certCheckEvery)
	if serving(t, certs).SerialNumber.Cmp(own.SerialNumber) != 0 || certs.info().Error == "" {
		t.Errorf("broken file: %+v", certs.info())
	}
	// both deleted: a new self-signed one
	os.Remove(filepath.Join(dir, "cert.pem"))
	os.Remove(filepath.Join(dir, "key.pem"))
	clock.now = clock.now.Add(certCheckEvery)
	if leaf := serving(t, certs); !selfSigned(leaf) || certs.info().Error != "" {
		t.Errorf("after the files were deleted: %s %+v", leaf.Subject.CommonName, certs.info())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("files left: %v", entries)
	}
}

// A new self-signed pair that a stop interrupted is finished at the next start, from the files written next to the
// pair; written in part, the pair of before stays. A pair of the administrator's is never touched.
func TestInterruptedCertificate(t *testing.T) {
	clock := &testClock{now: time.Now()}
	// two pairs made by Authway Server: a, then b
	files := func() (cert, key []byte) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "tls")
		if _, _, err := loadCertificates(dir, nil, nil, clock.Now); err != nil {
			t.Fatal(err)
		}
		cert, err1 := os.ReadFile(filepath.Join(dir, "cert.pem"))
		key, err2 := os.ReadFile(filepath.Join(dir, "key.pem"))
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		return cert, key
	}
	certA, keyA := files()
	certB, keyB := files()
	serialOf := func(certPEM []byte) string {
		block, _ := pem.Decode(certPEM)
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return leaf.SerialNumber.String()
	}
	cases := []struct {
		name  string
		files map[string][]byte
		want  []byte
	}{
		{"stopped between the renames of a renewal",
			map[string][]byte{"key.pem": keyB, "cert.pem": certA, "cert.pem.new": certB}, certB},
		{"stopped between the renames of the first start",
			map[string][]byte{"key.pem": keyB, "cert.pem.new": certB}, certB},
		{"stopped before the renames",
			map[string][]byte{"key.pem": keyA, "cert.pem": certA, "key.pem.new": keyB, "cert.pem.new": certB}, certB},
		{"stopped while writing",
			map[string][]byte{"key.pem": keyA, "cert.pem": certA, "key.pem.new": keyB, "cert.pem.new": certB[:40]}, certA},
		{"a new certificate that isn't of the key",
			map[string][]byte{"key.pem": keyA, "cert.pem": certA, "cert.pem.new": certB}, certA},
	}
	for _, c := range cases {
		dir := filepath.Join(t.TempDir(), "tls")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, data := range c.files {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		certs, _, err := loadCertificates(dir, nil, nil, clock.Now)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := serving(t, certs).SerialNumber.String(); got != serialOf(c.want) {
			t.Errorf("%s: serves %s, want %s", c.name, got, serialOf(c.want))
		}
		for _, name := range []string{"cert.pem.new", "key.pem.new"} {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				t.Errorf("%s: %s left", c.name, name)
			}
		}
	}
}
