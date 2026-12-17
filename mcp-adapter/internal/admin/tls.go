package admin

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// LoadTLSConfig enables native HTTPS only with an explicitly provisioned pair.
// Invalid or partial configuration must never fall back to HTTP.
func LoadTLSConfig(certPath, keyPath string) (*tls.Config, error) {
	certPath, keyPath = strings.TrimSpace(certPath), strings.TrimSpace(keyPath)
	if certPath == "" && keyPath == "" {
		return nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, errors.New("both Admin TLS certificate and key are required")
	}
	certPEM, err := readTLSFile(certPath, false)
	if err != nil {
		return nil, errors.New("Admin TLS certificate is unavailable or invalid")
	}
	keyPEM, err := readTLSFile(keyPath, true)
	if err != nil {
		return nil, errors.New("Admin TLS key must be a readable private regular file")
	}
	defer clear(keyPEM)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, errors.New("Admin TLS certificate and key do not form a valid pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, errors.New("Admin TLS certificate cannot be parsed")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("Admin TLS certificate is not currently valid")
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		return nil, errors.New("Admin TLS certificate must contain a DNS or IP subject alternative name")
	}
	pair.Leaf = leaf
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, nil
}

func readTLSFile(path string, private bool) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 128*1024 {
		return nil, errors.New("invalid TLS file")
	}
	if private && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("TLS key is accessible to group or other users")
	}
	data, err := io.ReadAll(io.LimitReader(f, 128*1024+1))
	if err != nil || len(data) > 128*1024 {
		return nil, errors.New("invalid TLS file content")
	}
	return data, nil
}

func tlsPublicMetadata(cfg *tls.Config) map[string]any {
	if cfg == nil || len(cfg.Certificates) != 1 || cfg.Certificates[0].Leaf == nil {
		return nil
	}
	leaf := cfg.Certificates[0].Leaf
	digest := sha256.Sum256(leaf.Raw)
	names := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return map[string]any{"fingerprint": hex.EncodeToString(digest[:]), "not_before": leaf.NotBefore.UTC().Format(time.RFC3339), "not_after": leaf.NotAfter.UTC().Format(time.RFC3339), "names": strings.Join(names, ", "), "currently_valid": !time.Now().Before(leaf.NotBefore) && time.Now().Before(leaf.NotAfter)}
}
