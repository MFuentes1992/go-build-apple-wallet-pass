// Package passgen implements the logic of building and signing pass
package passgen

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"

	"github.com/MFuentes1992/go-build-apple-wallet-pass/domain"
	"go.mozilla.org/pkcs7"
)

type PassService interface {
	BuildAndSignPass() ([]byte, error)
	buildPassJSON() error
	buildManifest() error
	signManifest() ([]byte, error)
	buildZip() ([]byte, error)
}

type Signature struct {
	cert       *x509.Certificate
	privateKey crypto.PrivateKey
}

type PassConfig struct {
	formatVersion         int
	passTypeIdentifier    string
	serialNumber          string
	teamIdentifier        string
	webServiceURL         string
	authenticationToken   string
	storeCard             map[string]any
	barCodes              []any
	customPrimaryFields   []map[string]any
	customSecondaryFields []map[string]any
	customAuxiliaryFields []map[string]any
	customHeaderFields    []map[string]any
	customBackFields      []map[string]any
	files                 map[string][]byte
	signature             *Signature
	// -- Public facing fields
	Description     string
	LogoText        string
	ForegroundColor string
	BackgroundColor string
	LabelColor      string
	OrgName         string
	AppleWWDRCAPEM  string
}

func NewPassService(serialNumber, passTypeID, teamID, webServiceURL, authToken string, cert *x509.Certificate, privateKey crypto.PrivateKey) *PassConfig {
	return &PassConfig{
		formatVersion:         1,
		serialNumber:          serialNumber,
		passTypeIdentifier:    passTypeID,
		teamIdentifier:        teamID,
		webServiceURL:         webServiceURL,
		authenticationToken:   authToken,
		customPrimaryFields:   make([]map[string]any, 0),
		customSecondaryFields: make([]map[string]any, 0),
		customAuxiliaryFields: make([]map[string]any, 0),
		customHeaderFields:    make([]map[string]any, 0),
		customBackFields:      make([]map[string]any, 0),

		signature: &Signature{
			cert:       cert,
			privateKey: privateKey,
		},
		files: map[string][]byte{
			"icon.png":      make([]byte, 0),
			"logo.png":      make([]byte, 0),
			"strip.png":     make([]byte, 0),
			"manifest.json": make([]byte, 0),
			"pass.json":     make([]byte, 0),
		},
	}
}

func (p *PassConfig) SetCustomPrimaryFields(primaryFields []map[string]any) {
	p.customPrimaryFields = primaryFields
}

func (p *PassConfig) SetCustomSecondaryFields(secondaryFields []map[string]any) {
	p.customSecondaryFields = secondaryFields
}

func (p *PassConfig) SetCustomAuxiliaryFields(auxiliaryFields []map[string]any) {
	p.customAuxiliaryFields = auxiliaryFields
}

func (p *PassConfig) SetCustomHeaderFields(headerFields []map[string]any) {
	p.customHeaderFields = headerFields
}

func (p *PassConfig) SetCustomBackFields(backFields []map[string]any) {
	p.customBackFields = backFields
}

// SetImgLogo sets the 1x logo. Use SetImgLogo2x and SetImgLogo3x for Retina screens.
func (p *PassConfig) SetImgLogo(blob []byte) {
	p.files["logo.png"] = blob
}

func (p *PassConfig) SetImgLogo2x(blob []byte) {
	p.setScaledImg("logo@2x.png", blob)
}

func (p *PassConfig) SetImgLogo3x(blob []byte) {
	p.setScaledImg("logo@3x.png", blob)
}

// SetImgIcon sets the 1x icon. Use SetImgIcon2x and SetImgIcon3x for Retina screens.
func (p *PassConfig) SetImgIcon(blob []byte) {
	p.files["icon.png"] = blob
}

func (p *PassConfig) SetImgIcon2x(blob []byte) {
	p.setScaledImg("icon@2x.png", blob)
}

func (p *PassConfig) SetImgIcon3x(blob []byte) {
	p.setScaledImg("icon@3x.png", blob)
}

// SetImgStrip sets the 1x strip. Use SetImgStrip2x and SetImgStrip3x for Retina screens.
func (p *PassConfig) SetImgStrip(blob []byte) {
	p.files["strip.png"] = blob
}

func (p *PassConfig) SetImgStrip2x(blob []byte) {
	p.setScaledImg("strip@2x.png", blob)
}

func (p *PassConfig) SetImgStrip3x(blob []byte) {
	p.setScaledImg("strip@3x.png", blob)
}

// setScaledImg adds an optional image. An empty blob removes it, so the pass
// never ships an empty file that Wallet would pick over a usable scale.
func (p *PassConfig) setScaledImg(name string, blob []byte) {
	if len(blob) == 0 {
		delete(p.files, name)
		return
	}
	p.files[name] = blob
}

func (p *PassConfig) BuildStandardBarCode(value, altText string) {
	object := map[string]string{
		"message":         value,
		"altText":         altText,
		"format":          "PKBarcodeFormatQR",
		"messageEncoding": "iso-8859-1",
	}
	p.barCodes = []any{object}
}

func (p *PassConfig) BuildCustomBarCodes(codes []map[string]string) {
	barCodes := make([]any, len(codes))
	for i, code := range codes {
		barCodes[i] = code
	}
	p.barCodes = barCodes
}

func (p *PassConfig) BuildAndSignPass() ([]byte, error) {
	p.buildPassJSON()
	p.buildManifest()
	signedMan, error := p.signManifest()
	if error != nil {
		return nil, fmt.Errorf("error signing manifest %v", error.Error())
	}
	return p.buildZip(p.files, signedMan)
}

func (p *PassConfig) buildPassJSON() error {
	jsonPass := new(domain.JSONPass)
	jsonPass.FormatVersion = p.formatVersion
	jsonPass.SerialNumber = p.serialNumber
	jsonPass.PassTypeIdentifier = p.passTypeIdentifier
	jsonPass.TeamIdentifier = p.teamIdentifier
	jsonPass.WebServiceURL = p.webServiceURL
	jsonPass.AuthenticationToken = p.authenticationToken
	jsonPass.BarCodes = p.barCodes

	jsonPass.Description = p.Description
	jsonPass.LogoText = p.LogoText
	jsonPass.BackgroundColor = p.BackgroundColor
	jsonPass.ForegroundColor = p.ForegroundColor
	jsonPass.LabelColor = p.LabelColor
	jsonPass.OrganizationName = p.OrgName

	jsonPass.StoreCard = map[string]any{
		"primaryFields":   p.customPrimaryFields,
		"secondaryFields": p.customSecondaryFields,
		"auxiliaryFields": p.customAuxiliaryFields,
		"headerFields":    p.customHeaderFields,
		"backFields":      p.customBackFields,
	}
	jsonBytes, error := json.MarshalIndent(jsonPass, "", "	")
	if error != nil {
		return fmt.Errorf("%v", error.Error())
	}
	p.files["pass.json"] = jsonBytes
	return nil
}

func (p *PassConfig) buildManifest() error {
	hashes := make(map[string]string, len(p.files))
	for name, data := range p.files {
		if name != "manifest.json" {
			sum := sha1.Sum(data)
			hashes[name] = fmt.Sprintf("%x", sum)
		}
	}
	manifestBytes, error := json.MarshalIndent(hashes, "", "  ")
	if error != nil {
		return fmt.Errorf("%v", error.Error())
	}
	p.files["manifest.json"] = manifestBytes
	return nil
}

func (p *PassConfig) signManifest() ([]byte, error) {
	wwdrBlock, _ := pem.Decode([]byte(p.AppleWWDRCAPEM))
	if wwdrBlock == nil {
		return nil, fmt.Errorf("failed to decode WWDR PEM block")
	}
	wwdrCert, err := x509.ParseCertificate(wwdrBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse WWDR certificate: %w", err)
	}
	manifest := p.files["manifest.json"]
	signedData, err := pkcs7.NewSignedData(manifest)
	if err != nil {
		return nil, fmt.Errorf("failed to create signed data: %w", err)
	}

	if err := signedData.AddSigner(p.signature.cert, p.signature.privateKey, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, fmt.Errorf("failed to add signer: %w", err)
	}

	// Include the WWDR intermediate cert in the bundle so Wallet can verify the chain.
	signedData.AddCertificate(wwdrCert)

	// Detach removes the content from the signature — Apple requires this.
	signedData.Detach()

	sig, err := signedData.Finish()
	if err != nil {
		return nil, fmt.Errorf("failed to finish signing: %w", err)
	}
	return sig, nil
}

func (p *PassConfig) buildZip(files map[string][]byte, signature []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)

	for name, data := range files {
		f, err := w.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(data); err != nil {
			return nil, err
		}
	}

	sig, err := w.Create("signature")
	if err != nil {
		return nil, err
	}
	if _, err := sig.Write(signature); err != nil {
		return nil, err
	}

	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
