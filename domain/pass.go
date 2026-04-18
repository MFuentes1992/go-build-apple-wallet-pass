// Package domain implements the apple wallet definition
package domain

type JSONPass struct {
	FormatVersion       int            `json:"formatVersion"`
	PassTypeIdentifier  string         `json:"passTypeIdentifier"`
	SerialNumber        string         `json:"serialNumber"`
	TeamIdentifier      string         `json:"teamIdentifier"`
	WebServiceURL       string         `json:"webServiceURL"`
	AuthenticationToken string         `json:"authenticationToken"`
	LogoText            string         `json:"logoText"`
	OrganizationName    string         `json:"organizationName"`
	Description         string         `json:"description"`
	ForegroundColor     string         `json:"foregroundColor"`
	BackgroundColor     string         `json:"backgroundColor"`
	LabelColor          string         `json:"labelColor"`
	BarCodes            []any          `json:"barcodes"`
	StoreCard           map[string]any `json:"storeCard"`
}
