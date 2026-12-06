# laravel-go-r2-uploads

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-r2-uploads.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-r2-uploads)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Pure-Go Cloudflare R2 and S3 AWS SigV4 presigned direct uploads, verified HEAD checks, and HTTP Range private streaming proxy for Laravel for Go.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-r2-uploads
```

## Key Features

- Zero-bloat pure-Go AWS SigV4 signing for Cloudflare R2 and S3-compatible buckets (no heavy AWS SDK).
- Presigned PUT and GET URL generation plus direct PUT, HEAD verification, and DELETE operations.
- Private bucket streaming proxy supporting HTTP `Range` requests, ETag, and cache headers.
- Built-in artwork/upload helpers and clean Laravel package registration via `r2uploads.New()`.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-r2-uploads"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			r2uploads.New(),
		},
	}
}

// Retrieve inside any handler:
// r2 := r2uploads.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
