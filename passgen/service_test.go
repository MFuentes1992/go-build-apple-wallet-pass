package passgen

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/MFuentes1992/go-build-apple-wallet-pass/domain"
	"github.com/stretchr/testify/assert"
)

func newTestPassConfig() *PassConfig {
	return NewPassService(
		"SERIAL-001",
		"pass.com.example.test",
		"TEAM123",
		"https://api.example.com/v1/",
		"auth-token-abc",
		nil,
		nil,
	)
}

func TestNewPassService(t *testing.T) {
	pc := newTestPassConfig()

	if pc.formatVersion != 1 {
		t.Errorf("expected formatVersion 1, got %d", pc.formatVersion)
	}
	if pc.serialNumber != "SERIAL-001" {
		t.Errorf("expected serialNumber SERIAL-001, got %s", pc.serialNumber)
	}
	if pc.passTypeIdentifier != "pass.com.example.test" {
		t.Errorf("expected passTypeIdentifier pass.com.example.test, got %s", pc.passTypeIdentifier)
	}
	if pc.teamIdentifier != "TEAM123" {
		t.Errorf("expected teamIdentifier TEAM123, got %s", pc.teamIdentifier)
	}
	if pc.webServiceURL != "https://api.example.com/v1/" {
		t.Errorf("expected webServiceURL https://api.example.com/v1/, got %s", pc.webServiceURL)
	}
	if pc.authenticationToken != "auth-token-abc" {
		t.Errorf("expected authenticationToken auth-token-abc, got %s", pc.authenticationToken)
	}

	expectedFiles := []string{"icon.png", "logo.png", "strip.png", "manifest.json", "pass.json"}
	for _, name := range expectedFiles {
		if _, ok := pc.files[name]; !ok {
			t.Errorf("expected files map to contain key %q", name)
		}
	}
	if len(pc.files) != len(expectedFiles) {
		t.Errorf("expected %d file entries, got %d", len(expectedFiles), len(pc.files))
	}

	if len(pc.customPrimaryFields) != 0 {
		t.Errorf("expected empty customPrimaryFields, got %d items", len(pc.customPrimaryFields))
	}
	if len(pc.customSecondaryFields) != 0 {
		t.Errorf("expected empty customSecondaryFields, got %d items", len(pc.customSecondaryFields))
	}
	if len(pc.customAuxiliaryFields) != 0 {
		t.Errorf("expected empty customAuxiliaryFields, got %d items", len(pc.customAuxiliaryFields))
	}
	if len(pc.customHeaderFields) != 0 {
		t.Errorf("expected empty customHeaderFields, got %d items", len(pc.customHeaderFields))
	}
	if len(pc.customBackFields) != 0 {
		t.Errorf("expected empty customBackFields, got %d items", len(pc.customBackFields))
	}
}

func TestSetCustomFields(t *testing.T) {
	pc := newTestPassConfig()

	primary := []map[string]any{{"key": "points", "label": "Points", "value": "100"}}
	secondary := []map[string]any{{"key": "name", "label": "Name", "value": "John"}}
	auxiliary := []map[string]any{{"key": "level", "label": "Level", "value": "Gold"}}
	header := []map[string]any{{"key": "stamps", "label": "Stamps", "value": "5/10"}}
	back := []map[string]any{{"key": "terms", "label": "Terms", "value": "Some terms"}}

	pc.SetCustomPrimaryFields(primary)
	pc.SetCustomSecondaryFields(secondary)
	pc.SetCustomAuxiliaryFields(auxiliary)
	pc.SetCustomHeaderFields(header)
	pc.SetCustomBackFields(back)

	if len(pc.customPrimaryFields) != 1 || pc.customPrimaryFields[0]["key"] != "points" {
		t.Error("SetCustomPrimaryFields did not set correctly")
	}
	if len(pc.customSecondaryFields) != 1 || pc.customSecondaryFields[0]["key"] != "name" {
		t.Error("SetCustomSecondaryFields did not set correctly")
	}
	if len(pc.customAuxiliaryFields) != 1 || pc.customAuxiliaryFields[0]["key"] != "level" {
		t.Error("SetCustomAuxiliaryFields did not set correctly")
	}
	if len(pc.customHeaderFields) != 1 || pc.customHeaderFields[0]["key"] != "stamps" {
		t.Error("SetCustomHeaderFields did not set correctly")
	}
	if len(pc.customBackFields) != 1 || pc.customBackFields[0]["key"] != "terms" {
		t.Error("SetCustomBackFields did not set correctly")
	}
}

func TestSetImages(t *testing.T) {
	pc := newTestPassConfig()

	icon := []byte("fake-icon-png")
	logo := []byte("fake-logo-png")
	strip := []byte("fake-strip-png")

	pc.SetImgIcon(icon)
	pc.SetImgLogo(logo)
	pc.SetImgStrip(strip)

	if !bytes.Equal(pc.files["icon.png"], icon) {
		t.Error("SetImgIcon did not set icon.png correctly")
	}
	if !bytes.Equal(pc.files["logo.png"], logo) {
		t.Error("SetImgLogo did not set logo.png correctly")
	}
	if !bytes.Equal(pc.files["strip.png"], strip) {
		t.Error("SetImgStrip did not set strip.png correctly")
	}
}

func TestBuildStandardBarCode(t *testing.T) {
	pc := newTestPassConfig()
	pc.BuildStandardBarCode("https://example.com/pass/123", "Pass 123")

	if len(pc.barCodes) != 1 {
		t.Fatalf("expected 1 barcode entry, got %d", len(pc.barCodes))
	}

	bc, ok := pc.barCodes[0].(map[string]string)
	if !ok {
		t.Fatal("barcode entry is not map[string]string")
	}
	if bc["message"] != "https://example.com/pass/123" {
		t.Errorf("expected message https://example.com/pass/123, got %s", bc["message"])
	}
	if bc["altText"] != "Pass 123" {
		t.Errorf("expected altText Pass 123, got %s", bc["altText"])
	}
	if bc["format"] != "PKBarcodeFormatQR" {
		t.Errorf("expected format PKBarcodeFormatQR, got %s", bc["format"])
	}
	if bc["messageEncoding"] != "iso-8859-1" {
		t.Errorf("expected messageEncoding iso-8859-1, got %s", bc["messageEncoding"])
	}
}

func TestBuildCustomBarCodes(t *testing.T) {
	pc := newTestPassConfig()
	codes := []map[string]string{
		{"message": "code1", "format": "PKBarcodeFormatPDF417"},
	}
	pc.BuildCustomBarCodes(codes)

	if len(pc.barCodes) != 1 {
		t.Fatalf("expected 1 barcode entry, got %d", len(pc.barCodes))
	}
}

func TestBuildPassJSON(t *testing.T) {
	pc := newTestPassConfig()
	pc.Description = "Test Rewards Card"
	pc.LogoText = "TestBrand"
	pc.ForegroundColor = "rgb(255,255,255)"
	pc.BackgroundColor = "rgb(0,0,0)"
	pc.LabelColor = "rgb(128,128,128)"
	pc.OrgName = "TestOrg"

	header := []map[string]any{{"key": "stamps", "label": "Stamps", "value": "3/10"}}
	pc.SetCustomHeaderFields(header)

	err := pc.buildPassJSON()
	if err != nil {
		t.Fatalf("buildPassJSON returned error: %v", err)
	}

	passData := pc.files["pass.json"]
	if len(passData) == 0 {
		t.Fatal("pass.json is empty after buildPassJSON")
	}

	var parsed domain.JSONPass
	if err := json.Unmarshal(passData, &parsed); err != nil {
		t.Fatalf("failed to unmarshal pass.json: %v", err)
	}

	if parsed.FormatVersion != 1 {
		t.Errorf("expected formatVersion 1, got %d", parsed.FormatVersion)
	}
	if parsed.SerialNumber != "SERIAL-001" {
		t.Errorf("expected serialNumber SERIAL-001, got %s", parsed.SerialNumber)
	}
	if parsed.PassTypeIdentifier != "pass.com.example.test" {
		t.Errorf("expected passTypeIdentifier pass.com.example.test, got %s", parsed.PassTypeIdentifier)
	}
	if parsed.TeamIdentifier != "TEAM123" {
		t.Errorf("expected teamIdentifier TEAM123, got %s", parsed.TeamIdentifier)
	}
	if parsed.Description != "Test Rewards Card" {
		t.Errorf("expected description Test Rewards Card, got %s", parsed.Description)
	}
	if parsed.OrganizationName != "TestOrg" {
		t.Errorf("expected organizationName TestOrg, got %s", parsed.OrganizationName)
	}

	// Verify storeCard contains headerFields
	storeCard := parsed.StoreCard
	headerRaw, ok := storeCard["headerFields"]
	if !ok {
		t.Fatal("storeCard missing headerFields")
	}
	headerArr, ok := headerRaw.([]any)
	if !ok || len(headerArr) != 1 {
		t.Fatal("headerFields should have 1 entry")
	}
	firstHeader := headerArr[0].(map[string]any)
	if firstHeader["key"] != "stamps" {
		t.Errorf("expected header key stamps, got %v", firstHeader["key"])
	}
}

func TestBuildManifest(t *testing.T) {
	pc := newTestPassConfig()

	// Populate files with known content
	pc.files["pass.json"] = []byte(`{"test": true}`)
	pc.files["icon.png"] = []byte("icon-data")
	pc.files["logo.png"] = []byte("logo-data")
	pc.files["strip.png"] = []byte("strip-data")

	err := pc.buildManifest()
	if err != nil {
		t.Fatalf("buildManifest returned error: %v", err)
	}

	manifestData := pc.files["manifest.json"]
	if len(manifestData) == 0 {
		t.Fatal("manifest.json is empty after buildManifest")
	}

	var manifest map[string]string
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatalf("failed to unmarshal manifest.json: %v", err)
	}

	// Verify manifest does not include itself
	if _, ok := manifest["manifest.json"]; ok {
		t.Error("manifest.json should not include a hash of itself")
	}

	// Verify SHA1 hashes are correct
	for name, data := range pc.files {
		if name == "manifest.json" {
			continue
		}
		expectedHash := fmt.Sprintf("%x", sha1.Sum(data))
		got, ok := manifest[name]
		if !ok {
			t.Errorf("manifest missing entry for %s", name)
			continue
		}
		if got != expectedHash {
			t.Errorf("hash mismatch for %s: expected %s, got %s", name, expectedHash, got)
		}
	}
}

func TestBuildZip(t *testing.T) {
	pc := newTestPassConfig()

	files := map[string][]byte{
		"pass.json":     []byte(`{"formatVersion":1}`),
		"manifest.json": []byte(`{"pass.json":"abc123"}`),
		"icon.png":      []byte("icon"),
		"logo.png":      []byte("logo"),
		"strip.png":     []byte("strip"),
	}
	signature := []byte("fake-signature")

	zipData, err := pc.buildZip(files, signature)
	if err != nil {
		t.Fatalf("buildZip returned error: %v", err)
	}

	// Verify it's a valid ZIP
	reader, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		t.Fatalf("failed to read ZIP: %v", err)
	}

	// Collect file names from the ZIP
	zipFiles := make(map[string]bool)
	for _, f := range reader.File {
		zipFiles[f.Name] = true
	}

	// All input files + signature should be present
	expectedFiles := []string{"pass.json", "manifest.json", "icon.png", "logo.png", "strip.png", "signature"}
	for _, name := range expectedFiles {
		if !zipFiles[name] {
			t.Errorf("ZIP missing expected file %q", name)
		}
	}
	if len(reader.File) != len(expectedFiles) {
		t.Errorf("expected %d files in ZIP, got %d", len(expectedFiles), len(reader.File))
	}

	// Verify signature content
	for _, f := range reader.File {
		if f.Name == "signature" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("failed to open signature in ZIP: %v", err)
			}
			var buf bytes.Buffer
			buf.ReadFrom(rc)
			rc.Close()
			if !bytes.Equal(buf.Bytes(), signature) {
				t.Error("signature content in ZIP does not match input")
			}
		}
	}
}

func TestSignManifest_InvalidPEM(t *testing.T) {
	pc := newTestPassConfig()
	pc.files["manifest.json"] = []byte(`{"pass.json":"abc"}`)
	pc.AppleWWDRCAPEM = "not-a-valid-pem"

	_, err := pc.signManifest()
	if err == nil {
		t.Fatal("expected error for invalid PEM, got nil")
	}
}

func TestSignManifest_EmptyPEM(t *testing.T) {
	pc := newTestPassConfig()
	pc.files["manifest.json"] = []byte(`{"pass.json":"abc"}`)
	pc.AppleWWDRCAPEM = ""

	_, err := pc.signManifest()
	if err == nil {
		t.Fatal("expected error for empty PEM, got nil")
	}
}

func TestBuildAndSignPass_FailsWithoutCerts(t *testing.T) {
	pc := newTestPassConfig()
	pc.Description = "Test"
	pc.AppleWWDRCAPEM = "invalid"

	_, err := pc.BuildAndSignPass()
	if err == nil {
		t.Fatal("expected BuildAndSignPass to fail without valid certs")
	}
}

func TestBuildManifest_ExcludesManifestFromHash(t *testing.T) {
	pc := newTestPassConfig()
	// Pre-populate manifest with stale data to ensure it gets excluded
	pc.files["manifest.json"] = []byte(`{"old": "data"}`)
	pc.files["pass.json"] = []byte(`{"new": "pass"}`)

	err := pc.buildManifest()
	if err != nil {
		t.Fatalf("buildManifest returned error: %v", err)
	}

	var manifest map[string]string
	json.Unmarshal(pc.files["manifest.json"], &manifest)

	if _, exists := manifest["manifest.json"]; exists {
		t.Error("manifest should not hash itself")
	}
}

func TestBuildPassJSON_StoreCardStructure(t *testing.T) {
	pc := newTestPassConfig()
	pc.Description = "Card"
	pc.OrgName = "Org"

	primary := []map[string]any{{"key": "p1", "value": "v1"}}
	secondary := []map[string]any{{"key": "s1", "value": "v1"}}
	auxiliary := []map[string]any{{"key": "a1", "value": "v1"}}
	back := []map[string]any{{"key": "b1", "value": "v1"}}

	pc.SetCustomPrimaryFields(primary)
	pc.SetCustomSecondaryFields(secondary)
	pc.SetCustomAuxiliaryFields(auxiliary)
	pc.SetCustomBackFields(back)

	pc.buildPassJSON()

	var parsed domain.JSONPass
	json.Unmarshal(pc.files["pass.json"], &parsed)

	storeCard := parsed.StoreCard
	keys := []string{"primaryFields", "secondaryFields", "auxiliaryFields", "headerFields", "backFields"}
	for _, k := range keys {
		if _, ok := storeCard[k]; !ok {
			t.Errorf("storeCard missing key %q", k)
		}
	}
}

func TestCustomerTierConversion(t *testing.T) {
	pc := newTestPassConfig()
	tests := map[string]struct {
		cycle        int
		expectedTier string
	}{
		"Initial cycle maps to Insider": {
			cycle:        1,
			expectedTier: "Insider",
		},
		"Second cycle maps to Insider": {
			cycle:        2,
			expectedTier: "Insider",
		},
		"Third cycle maps to VIM": {
			cycle:        3,
			expectedTier: "VIM",
		},
		"fourth cycle maps to VIM": {
			cycle:        4,
			expectedTier: "VIM",
		},
		"fifth cycle maps to VIM": {
			cycle:        5,
			expectedTier: "VIM",
		},
		"10th cycle maps to Ad Astra": {
			cycle:        10,
			expectedTier: "Ad Astra",
		},

		"Zero cycles maps to hyphen": {
			cycle:        0,
			expectedTier: "--",
		},
		"Non valid cycle returns hyphen": {
			cycle:        -1,
			expectedTier: "--",
		},
	}

	for tName, test := range tests {
		t.Run(tName, func(t *testing.T) {
			level := pc.GetCustomerTier(test.cycle)
			assert.Equal(t, test.expectedTier, level)
		})
	}
}
