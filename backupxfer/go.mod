module github.com/geekdojo/rasputin-control-plane/backupxfer

go 1.26.0

require (
	github.com/geekdojo/rasputin-control-plane/logkit v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/proto v0.0.0-00010101000000-000000000000
	github.com/geekdojo/rasputin-control-plane/tileschema v0.0.0-00010101000000-000000000000 // indirect
	golang.org/x/crypto v0.59.0
)

require golang.org/x/sys v0.50.0

replace github.com/geekdojo/rasputin-control-plane/proto => ../proto

replace github.com/geekdojo/rasputin-control-plane/logkit => ../logkit

replace github.com/geekdojo/rasputin-control-plane/tileschema => ../tileschema
