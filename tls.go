package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type certInfo struct {
	Generated   bool
	Fingerprint string
	DNSNames    []string
	IPs         []net.IP
	NotAfter    time.Time
}

// lanIPv4s returns the non-loopback, non-link-local IPv4 addresses of all
// interfaces that are up.
func lanIPv4s() []net.IP {
	var out []net.IP
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
				out = append(out, ip4)
			}
		}
	}
	return out
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// ensureCert loads the cert/key pair, generating a self-signed one when both
// files are missing.
func ensureCert(certPath, keyPath string) (*certInfo, error) {
	certOK, keyOK := fileExists(certPath), fileExists(keyPath)
	switch {
	case certOK && keyOK:
		return loadCert(certPath, keyPath)
	case certOK != keyOK:
		return nil, fmt.Errorf("only one of %s / %s exists; remove it to regenerate or provide both", certPath, keyPath)
	}
	return generateCert(certPath, keyPath)
}

func loadCert(certPath, keyPath string) (*certInfo, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load key pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	ci := &certInfo{Fingerprint: fingerprint(leaf.Raw), DNSNames: leaf.DNSNames, IPs: leaf.IPAddresses, NotAfter: leaf.NotAfter}
	if time.Now().After(leaf.NotAfter) {
		log.Printf("warning: certificate %s expired on %s; delete cert/key to regenerate", certPath, leaf.NotAfter.Format(time.DateOnly))
	}
	for _, ip := range lanIPv4s() {
		found := false
		for _, c := range leaf.IPAddresses {
			if c.Equal(ip) {
				found = true
				break
			}
		}
		if !found {
			log.Printf("note: LAN IP %s is not in the certificate SANs; delete %s and %s to regenerate", ip, certPath, keyPath)
		}
	}
	return ci, nil
}

func generateCert(certPath, keyPath string) (*certInfo, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate RSA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	hostname, _ := os.Hostname()
	hostname = strings.ToLower(strings.TrimSpace(hostname))

	dnsSeen := map[string]bool{}
	var dnsNames []string
	addDNS := func(n string) {
		if n != "" && !dnsSeen[n] {
			dnsSeen[n] = true
			dnsNames = append(dnsNames, n)
		}
	}
	addDNS("localhost")
	if hostname != "" {
		addDNS(hostname)
		if !strings.HasSuffix(hostname, ".local") {
			addDNS(hostname + ".local")
		}
	}

	ips := []net.IP{net.ParseIP("127.0.0.1").To4()}
	ips = append(ips, lanIPv4s()...)

	cn := "Deckmem"
	if hostname != "" {
		cn = "Deckmem (" + hostname + ")"
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Deckmem self-signed"}},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write key: %w", err)
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("write cert: %w", err)
	}

	ipStrs := make([]string, len(ips))
	for i, ip := range ips {
		ipStrs[i] = ip.String()
	}
	log.Printf("generated self-signed certificate %s (SANs: %s, %s)", certPath, strings.Join(dnsNames, ", "), strings.Join(ipStrs, ", "))
	return &certInfo{Generated: true, Fingerprint: fingerprint(der), DNSNames: dnsNames, IPs: ips, NotAfter: tmpl.NotAfter}, nil
}

// writeFileAtomic writes data to a temp file in the same directory and
// renames it over path, so readers never observe a partial file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(perm); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
