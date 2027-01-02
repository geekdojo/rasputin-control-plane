module github.com/geekdojo/rasputin-control-plane/backupxfer

go 1.27.0

require (
	github.com/geekdojo/rasputin-control-plane/logkit v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/proto v0.0.0-00010101000000-000000000000
	golang.org/x/crypto v0.62.0
	golang.org/x/sys v0.51.0
)

require github.com/geekdojo/rasputin-control-plane/tileschema v0.0.0-00010101000000-000000000000 // indirect

replace github.com/geekdojo/rasputin-control-plane/proto => ../proto

replace github.com/geekdojo/rasputin-control-plane/logkit => ../logkit

replace github.com/geekdojo/rasputin-control-plane/tileschema => ../tileschema
