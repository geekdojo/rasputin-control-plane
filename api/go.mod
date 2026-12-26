module github.com/geekdojo/rasputin-control-plane/api

go 1.26.0

require (
	github.com/chromedp/cdproto v0.161.1
	github.com/chromedp/chromedp v0.24.3
	github.com/coder/websocket v1.8.15
	github.com/coreos/go-oidc/v3 v3.22.0
	github.com/geekdojo/rasputin-control-plane/artifactsig v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/backupxfer v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/logkit v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/netlinkwatch v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/proto v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/secret v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/tileschema v0.0.0-00010101000000-000000000000
	github.com/go-webauthn/webauthn v0.18.2
	github.com/google/uuid v1.6.0
	github.com/klauspost/compress v1.20.5
	github.com/makiuchi-d/gozxing v0.1.1
	github.com/miekg/dns v1.1.74
	github.com/nats-io/jwt/v2 v2.8.3
	github.com/nats-io/nats-server/v2 v2.15.3
	github.com/nats-io/nats.go v1.56.0
	github.com/nats-io/nkeys v0.4.18
	github.com/oklog/ulid/v2 v2.1.2
	github.com/russellhaering/gosaml2 v0.12.0
	github.com/russellhaering/goxmldsig v1.6.1
	golang.org/x/crypto v0.59.0
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.50.0
	golang.org/x/tools v0.53.0
	gopkg.in/yaml.v3 v3.0.1
	layeh.com/radius v0.0.0-20231213012653-1006025d24f8
	modernc.org/sqlite v1.64.0
	software.sslmate.com/src/go-pkcs12 v0.8.0
)

require (
	github.com/antithesishq/antithesis-sdk-go v0.9.0-default-no-op // indirect
	github.com/beevik/etree v1.7.0 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/fxamacker/cbor/v2 v2.9.4 // indirect
	github.com/go-jose/go-jose/v4 v4.1.8 // indirect
	github.com/go-json-experiment/json v0.0.0-20260213210345-44df1a37e875 // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/go-webauthn/x v0.3.1 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/jonboulle/clockwork v0.5.0 // indirect
	github.com/mattermost/xml-roundtrip-validator v0.1.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/minio/highwayhash v1.0.4 // indirect
	github.com/nats-io/nuid v1.0.1 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/smallstep/pkcs7 v0.2.3 // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/time v0.16.0 // indirect
	golang.org/x/xerrors v0.0.0-20200804184101-5ec99f83aff1 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

replace github.com/geekdojo/rasputin-control-plane/proto => ../proto

replace github.com/geekdojo/rasputin-control-plane/tileschema => ../tileschema

replace github.com/geekdojo/rasputin-control-plane/artifactsig => ../artifactsig

replace github.com/geekdojo/rasputin-control-plane/backupxfer => ../backupxfer

replace github.com/geekdojo/rasputin-control-plane/logkit => ../logkit

replace github.com/geekdojo/rasputin-control-plane/netlinkwatch => ../netlinkwatch

replace github.com/geekdojo/rasputin-control-plane/secret => ../secret
