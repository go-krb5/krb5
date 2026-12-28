module github.com/go-krb5/krb5/test/interop

go 1.26.0

toolchain go1.27.5

replace github.com/go-krb5/krb5 => ../..

require (
	github.com/go-krb5/krb5 v0.1.0
	github.com/go-krb5/x v0.4.1
	github.com/stretchr/testify v1.12.1
)

require (
	github.com/go-crypt/x v0.5.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.62.0 // indirect
)
