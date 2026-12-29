# go-build-apple-wallet-pass

Builds and signs Apple Wallet store card passes (`.pkpass`).

```sh
go get github.com/MFuentes1992/go-build-apple-wallet-pass@v1.1.0
```

## Usage

```go
pass := passgen.NewPassService(serialNumber, passTypeID, teamID, webServiceURL, authToken, cert, privateKey)

pass.AppleWWDRCAPEM = wwdrPEM // Apple's intermediate certificate
pass.OrgName = "My Store"
pass.Description = "Loyalty card"
pass.BackgroundColor = "rgb(94, 22, 90)"

pass.BuildStandardBarCode(email, "")
pass.SetCustomSecondaryFields([]map[string]any{
	{"key": "tier", "label": "Level", "value": "Insider"},
})

// Images: see below

pkpass, err := pass.BuildAndSignPass()
```

Create a new `pass` for each customer.

## Images

Set all three scales, or the pass looks blurry on iPhone.

```go
pass.SetImgIcon(icon1x)
pass.SetImgIcon2x(icon2x)
pass.SetImgIcon3x(icon3x)

pass.SetImgLogo(logo1x)
pass.SetImgLogo2x(logo2x)
pass.SetImgLogo3x(logo3x)

pass.SetImgStrip(strip1x)
pass.SetImgStrip2x(strip2x)
pass.SetImgStrip3x(strip3x)
```

| Rule | Why |
|---|---|
| Match each file to its scale | A 3x file passed to `SetImgLogo` is treated as 1x |
| Use the same picture at every scale | Each phone picks one scale, so customers could see different images |
| Always set the 1x image | 2x and 3x are optional and left out when empty |
