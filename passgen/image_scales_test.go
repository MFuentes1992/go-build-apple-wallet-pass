package passgen

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"testing"
	"time"
)

// signedPassFiles builds a pass with a throwaway certificate and returns the
// files inside the .pkpass.
func signedPassFiles(t *testing.T, configure func(*PassConfig)) map[string][]byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	pc := NewPassService("serial", "pass.test", "TEAM", "https://example.test", "token", cert, key)
	pc.AppleWWDRCAPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	configure(pc)
	pass, err := pc.BuildAndSignPass()
	if err != nil {
		t.Fatal(err)
	}

	zr, err := zip.NewReader(bytes.NewReader(pass), int64(len(pass)))
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string][]byte)
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[zf.Name] = data
	}
	return files
}

func TestPassIncludesEveryImageScale(t *testing.T) {
	files := signedPassFiles(t, func(pc *PassConfig) {
		pc.SetImgIcon([]byte("icon.png"))
		pc.SetImgIcon2x([]byte("icon@2x.png"))
		pc.SetImgIcon3x([]byte("icon@3x.png"))
		pc.SetImgLogo([]byte("logo.png"))
		pc.SetImgLogo2x([]byte("logo@2x.png"))
		pc.SetImgLogo3x([]byte("logo@3x.png"))
		pc.SetImgStrip([]byte("strip.png"))
		pc.SetImgStrip2x([]byte("strip@2x.png"))
		pc.SetImgStrip3x([]byte("strip@3x.png"))
	})

	var manifest map[string]string
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	for _, img := range []string{"icon", "logo", "strip"} {
		for _, scale := range []string{"", "@2x", "@3x"} {
			name := img + scale + ".png"
			// Each blob is its own file name, so a swapped scale fails here.
			if got := string(files[name]); got != name {
				t.Errorf("%s in pass = %q, want %q", name, got, name)
			}
			if want := fmt.Sprintf("%x", sha1.Sum([]byte(name))); manifest[name] != want {
				t.Errorf("manifest[%s] = %q, want %q", name, manifest[name], want)
			}
		}
	}
}

func TestPassOmitsUnsetImageScales(t *testing.T) {
	files := signedPassFiles(t, func(pc *PassConfig) {
		pc.SetImgIcon([]byte("icon"))
		pc.SetImgLogo2x(nil)
		pc.SetImgStrip3x([]byte("strip"))
		pc.SetImgStrip3x([]byte{})
	})
	for _, name := range []string{"icon@2x.png", "icon@3x.png", "logo@2x.png", "logo@3x.png", "strip@2x.png", "strip@3x.png"} {
		if _, ok := files[name]; ok {
			t.Errorf("%s is in the pass but was not set", name)
		}
		if bytes.Contains(files["manifest.json"], []byte(name)) {
			t.Errorf("%s is in the manifest but was not set", name)
		}
	}
}
