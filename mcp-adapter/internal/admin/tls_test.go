package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTLSFixture(t *testing.T, before, after time.Time, names bool) (string, string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: before, NotAfter: after, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if names {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "admin.crt")
	keyPath := filepath.Join(dir, "admin.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, leaf
}

func TestAdminTLSConfigurationFailsClosed(t *testing.T) {
	now := time.Now()
	cert, key, _ := writeTLSFixture(t, now.Add(-time.Hour), now.Add(time.Hour), true)
	_, other, _ := writeTLSFixture(t, now.Add(-time.Hour), now.Add(time.Hour), true)
	expired, expiredKey, _ := writeTLSFixture(t, now.Add(-2*time.Hour), now.Add(-time.Hour), true)
	future, futureKey, _ := writeTLSFixture(t, now.Add(time.Hour), now.Add(2*time.Hour), true)
	noSAN, noSANKey, _ := writeTLSFixture(t, now.Add(-time.Hour), now.Add(time.Hour), false)
	if cfg, err := LoadTLSConfig("", ""); err != nil || cfg != nil {
		t.Fatal("default HTTP changed")
	}
	for _, tc := range []struct{ c, k string }{{cert, ""}, {"", key}, {cert, other}, {expired, expiredKey}, {future, futureKey}, {noSAN, noSANKey}, {cert, key + ".missing"}} {
		if cfg, err := LoadTLSConfig(tc.c, tc.k); err == nil || cfg != nil {
			t.Fatal("invalid pair accepted")
		}
	}
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadTLSConfig(cert, key); err == nil || cfg != nil {
		t.Fatal("publicly readable private key accepted")
	}
	if err := os.Chmod(key, 0600); err != nil {
		t.Fatal(err)
	}
	link := key + ".link"
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadTLSConfig(cert, link); err == nil || cfg != nil {
		t.Fatal("symlink key accepted")
	}
	if cfg, err := LoadTLSConfig(cert, key); err != nil || cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("valid configuration: %v", err)
	}
}

func TestAdminNativeTLSConnectionAndPublicMetadata(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	now := time.Now()
	cert, key, leaf := writeTLSFixture(t, now.Add(-time.Hour), now.Add(time.Hour), true)
	cfg, err := LoadTLSConfig(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	srv.cfg.TLSConfig = cfg
	// Even direct handler invocation cannot enter the TLS-configured UI as HTTP.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/login", nil))
	if rec.Code != http.StatusBadRequest || rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("TLS-configured handler served HTTP")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := srv.HTTPServer()
	done := make(chan error, 1)
	go func() { done <- srv.ServeHTTPServer(httpServer, listener) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
		_ = listener.Close()
		<-done
	}()
	origin := "https://" + listener.Addr().String()
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(res *http.Response) string {
		t.Helper()
		defer res.Body.Close()
		b, e := io.ReadAll(io.LimitReader(res.Body, 2<<20))
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	res, err := client.Get(origin + "/login")
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
		t.Fatal("trusted HTTPS failed")
	}
	secure := false
	for _, c := range res.Cookies() {
		if c.Name == DefaultSessionCookie && c.Secure && c.HttpOnly {
			secure = true
		}
	}
	if !secure {
		t.Fatal("session cookie not secure")
	}
	csrf := extractCSRFToken(read(res))
	if csrf == "" {
		t.Fatal("missing login CSRF")
	}
	res, err = client.PostForm(origin+"/login", url.Values{"username": {"admin"}, "password": {"testpass"}, "csrf_token": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	read(res)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("TLS login status=%d", res.StatusCode)
	}
	res, err = client.Get(origin + "/system")
	if err != nil {
		t.Fatal(err)
	}
	body := read(res)
	digest := sha256.Sum256(leaf.Raw)
	if res.StatusCode != 200 || !strings.Contains(body, hex.EncodeToString(digest[:])) || !strings.Contains(body, "Current request: direct HTTPS") || strings.Contains(body, "BEGIN PRIVATE KEY") {
		t.Fatal("public TLS metadata missing or unsafe")
	}
	// A client without the fixture's explicit trust must reject it.
	untrusted := &http.Client{Timeout: 3 * time.Second}
	if res, err := untrusted.Get(origin + "/login"); err == nil {
		res.Body.Close()
		t.Fatal("untrusted certificate accepted")
	}
	// Secret form remains available over verified HTTPS, not just loopback HTTP.
	res, err = client.Get(origin + "/connections/chatgpt")
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || !strings.Contains(read(res), "Save tunnel credentials") {
		t.Fatal("confidential form unavailable")
	}
}

func TestAdminWarnsAboutUnverifiedLANHTTP(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	f := &adminHTTPFixture{srv: srv}
	rec := f.request(http.MethodGet, "/login", nil, "192.0.2.2:1234", map[string]string{"X-Forwarded-Proto": "https"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "This connection is not verified confidential") {
		t.Fatal("spoofed HTTPS hid warning")
	}
	rec = f.local(http.MethodGet, "/login", nil)
	if strings.Contains(rec.Body.String(), "This connection is not verified confidential") {
		t.Fatal("trusted local access warning incorrect")
	}
}
