module github.com/geekdojo/rasputin-control-plane/runnerpool

go 1.27.3

require (
	github.com/actions/scaleset v0.5.0
	github.com/geekdojo/rasputin-control-plane/logkit v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/proto v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/secret v0.0.0-00010101000000-000000000000
)

require (
	github.com/geekdojo/rasputin-control-plane/tileschema v0.0.0-00010101000000-000000000000 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
)

replace (
	github.com/geekdojo/rasputin-control-plane/logkit => ../logkit
	github.com/geekdojo/rasputin-control-plane/proto => ../proto
	github.com/geekdojo/rasputin-control-plane/secret => ../secret
	github.com/geekdojo/rasputin-control-plane/tileschema => ../tileschema
)
