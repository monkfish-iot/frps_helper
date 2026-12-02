// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Monkfish
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certmgr

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// selfSigned 生成自签证书与私钥 PEM。bits=0 时使用 ECDSA P-256。
func selfSigned(t *testing.T, isCA bool, sans []string, notBefore, notAfter time.Time, bits int) (string, string) {
	t.Helper()

	var signer crypto.Signer
	var err error
	if bits == 0 {
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		signer, err = rsa.GenerateKey(rand.Reader, bits)
	}
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "certmgr-test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func hasIssueCode(res *Result, code string) bool {
	for _, is := range res.Issues {
		if is.Code == code {
			return true
		}
	}
	return false
}

func TestValidateCAValid(t *testing.T) {
	now := time.Now()
	certPEM, keyPEM := selfSigned(t, true, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour), 2048)

	res := Validate(PurposeCA, certPEM, "", keyPEM, Options{})
	if !res.Valid() {
		t.Fatalf("expected valid, got issues: %+v", res.Issues)
	}
	if res.Material == nil || res.Material.Leaf == nil {
		t.Fatal("expected parsed material")
	}
	if res.Material.Meta.KeyType != "RSA" || res.Material.Meta.KeyBits != 2048 {
		t.Fatalf("unexpected key meta: %s %d", res.Material.Meta.KeyType, res.Material.Meta.KeyBits)
	}
	if res.Material.Meta.FingerprintSHA256 == "" || res.Material.Meta.SPKISHA256 == "" {
		t.Fatal("expected fingerprints")
	}
}

func TestValidateKeyMismatch(t *testing.T) {
	now := time.Now()
	certPEM, _ := selfSigned(t, true, nil, now.Add(-time.Hour), now.Add(24*time.Hour), 2048)
	_, otherKey := selfSigned(t, true, nil, now.Add(-time.Hour), now.Add(24*time.Hour), 2048)

	res := Validate(PurposeCA, certPEM, "", otherKey, Options{})
	if !hasIssueCode(res, CodeKeyCertMismatch) {
		t.Fatalf("expected %s, got %+v", CodeKeyCertMismatch, res.Issues)
	}
}

func TestValidateRSAKeyTooSmall(t *testing.T) {
	now := time.Now()
	certPEM, keyPEM := selfSigned(t, true, nil, now.Add(-time.Hour), now.Add(24*time.Hour), 1024)

	res := Validate(PurposeCA, certPEM, "", keyPEM, Options{})
	if !hasIssueCode(res, CodeKeyAlgoUnsup) {
		t.Fatalf("expected %s, got %+v", CodeKeyAlgoUnsup, res.Issues)
	}
}

func TestValidateExpiredAndMissingSAN(t *testing.T) {
	now := time.Now()

	expired, expiredKey := selfSigned(t, false, []string{"localhost"}, now.Add(-48*time.Hour), now.Add(-24*time.Hour), 0)
	res := Validate(PurposeHTTPS, expired, "", expiredKey, Options{})
	if !hasIssueCode(res, CodeCertExpired) {
		t.Fatalf("expected %s, got %+v", CodeCertExpired, res.Issues)
	}

	noSAN, noSANKey := selfSigned(t, false, nil, now.Add(-time.Hour), now.Add(24*time.Hour), 0)
	res = Validate(PurposeHTTPS, noSAN, "", noSANKey, Options{})
	if !hasIssueCode(res, CodeSANMissing) {
		t.Fatalf("expected %s, got %+v", CodeSANMissing, res.Issues)
	}
}

func TestValidateEncryptedKeyRejected(t *testing.T) {
	now := time.Now()
	certPEM, _ := selfSigned(t, true, nil, now.Add(-time.Hour), now.Add(24*time.Hour), 2048)
	encKey := "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----"

	res := Validate(PurposeCA, certPEM, "", encKey, Options{})
	if !hasIssueCode(res, CodeKeyEncrypted) {
		t.Fatalf("expected %s, got %+v", CodeKeyEncrypted, res.Issues)
	}
}

func TestGenerateRoundTrip(t *testing.T) {
	for _, purpose := range []string{PurposeCA, PurposeHTTPS} {
		mat, issues, warnings, err := Generate(purpose, GenerateOptions{Days: 30})
		if err != nil {
			t.Fatalf("%s generate: %v", purpose, err)
		}
		if len(issues) > 0 {
			t.Fatalf("%s generate issues: %+v", purpose, issues)
		}
		res := Validate(purpose, string(mat.CertPEM), string(mat.ChainPEM), string(mat.KeyPEM), Options{})
		if !res.Valid() {
			t.Fatalf("%s generated material rejected: %+v", purpose, res.Issues)
		}
		if purpose == PurposeHTTPS && !containsString(warnings, WarnSelfSigned) && !containsString(res.Warnings, WarnSelfSigned) {
			t.Fatalf("expected %s warning, got %v / %v", WarnSelfSigned, warnings, res.Warnings)
		}
	}
}

func TestGenerateRejectsServerAuth(t *testing.T) {
	_, issues, _, err := Generate(PurposeServerAuth, GenerateOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(issues) == 0 {
		t.Fatal("expected issue for server-auth generation")
	}
}

func TestNormalizePEM(t *testing.T) {
	in := "\ufeff  line1\r\nline2\r  "
	if got := NormalizePEM(in); got != "line1\nline2\n" {
		t.Fatalf("unexpected normalize result: %q", got)
	}
	if got := NormalizePEM("   \n"); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}

func TestCoverHost(t *testing.T) {
	now := time.Now()
	certPEM, _ := selfSigned(t, false, []string{"localhost", "192.168.1.10"}, now.Add(-time.Hour), now.Add(24*time.Hour), 0)
	leaf := parseLeafForTest(t, certPEM)
	if !CoverHost(leaf, "localhost:6999") {
		t.Fatal("expected localhost covered")
	}
	if !CoverHost(leaf, "192.168.1.10") {
		t.Fatal("expected IP covered")
	}
	if CoverHost(leaf, "example.com") {
		t.Fatal("unexpected coverage")
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func parseLeafForTest(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("invalid cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}
