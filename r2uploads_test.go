package r2uploads_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-r2-uploads"
)

func TestAWSSigV4KnownAnswerVectors(t *testing.T) {
	t.Parallel()

	// 1. Official AWS S3 SigV4 Query String Authentication example vector:
	// https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
	canonicalRequest := "GET\n" +
		"/test.txt\n" +
		"X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20130524T000000Z" +
		"&X-Amz-Expires=86400" +
		"&X-Amz-SignedHeaders=host\n" +
		"host:examplebucket.s3.amazonaws.com\n\n" +
		"host\n" +
		"UNSIGNED-PAYLOAD"

	sig := r2uploads.ComputeSigV4Signature(
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"20130524",
		"us-east-1",
		"20130524T000000Z",
		"20130524/us-east-1/s3/aws4_request",
		canonicalRequest,
	)
	const wantAWS = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	if sig != wantAWS {
		t.Fatalf("AWS vector sig = %s, want %s", sig, wantAWS)
	}

	// 2. Exact laravel-rust-r2-uploads header PUT known-answer vectors.
	cfg := r2uploads.DefaultConfig()
	cfg.Enabled = true
	cfg.Endpoint = "https://acct.r2.cloudflarestorage.com"
	cfg.Bucket = "media"
	cfg.Region = "auto"
	cfg.AccessKeyID = "AKIDEXAMPLE"
	cfg.SecretAccessKey = "test-only-secret"

	webp := []byte("RIFF\x00\x00\x00\x00WEBP\x01\x02\x03\x04")
	ts := time.Unix(1792670400, 0).UTC()

	signed, err := r2uploads.SignHeaderPutAt(cfg, "media", "k", webp, "image/webp", "", ts)
	if err != nil {
		t.Fatalf("SignHeaderPutAt: %v", err)
	}
	if signed.Signature != "3ccd0b0947dfb46ef352c42c930090e56597afa378edede4614dc1ea237304ca" {
		t.Fatalf("PUT sig = %s", signed.Signature)
	}

	key := "sponsors/a64d7eaa25b43ee5a36ef8f5/4eed87ecd90a4098e233e620e164b1d3b7f787d4dedda665141721ed84cd4443.webp"
	signedCC, err := r2uploads.SignHeaderPutAt(cfg, "media", key, webp, "image/webp", "public, max-age=31536000, immutable", ts)
	if err != nil {
		t.Fatalf("SignHeaderPutAt with Cache-Control: %v", err)
	}
	if signedCC.Signature != "aac1d6d97068cbfadbf2117d3f570bfdd450b85457b0fee258a12d687af2b80c" {
		t.Fatalf("PUT+CC sig = %s", signedCC.Signature)
	}
}

func TestKeyValidationAndArtworkHelpers(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"", "/lead", "trail/", "a/../b", "a//b", "a\\b", "bad\nkey"} {
		if err := r2uploads.ValidateObjectKey(bad); err == nil {
			t.Fatalf("ValidateObjectKey(%q) unexpectedly succeeded", bad)
		}
	}
	if err := r2uploads.ValidateObjectKey("avatars/2026/12/photo.png"); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}

	webp := []byte{
		'R', 'I', 'F', 'F', 22, 0, 0, 0,
		'W', 'E', 'B', 'P',
		'V', 'P', '8', 'L', 10, 0, 0, 0,
		0x2f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	fmtDetected, ok := r2uploads.DetectArtworkFormat(webp)
	if !ok || fmtDetected != r2uploads.ArtworkWebP {
		t.Fatalf("DetectArtworkFormat webp = (%v, %v)", fmtDetected, ok)
	}
	artKey := r2uploads.SponsorArtworkKey("kitze.io:1", webp, fmtDetected)
	if !r2uploads.IsSponsorArtworkKey(artKey) {
		t.Fatalf("IsSponsorArtworkKey(%q) = false", artKey)
	}
}

func TestR2ClientEndToEndAndPrivateProxy(t *testing.T) {
	t.Parallel()

	type obj struct {
		data        []byte
		contentType string
		etag        string
	}
	var mu sync.Mutex
	store := map[string]obj{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify SigV4 authorization or query signature is present.
		if r.Header.Get("Authorization") == "" && r.URL.Query().Get("X-Amz-Signature") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		path := r.URL.Path
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			store[path] = obj{data: body, contentType: r.Header.Get("Content-Type"), etag: `"etag-123"`}
			mu.Unlock()
			w.Header().Set("ETag", `"etag-123"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			mu.Lock()
			o, ok := store[path]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", o.contentType)
			w.Header().Set("ETag", o.etag)
			w.Header().Set("Content-Length", "11")
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			mu.Lock()
			o, ok := store[path]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.Header.Get("If-None-Match") == o.etag {
				w.Header().Set("ETag", o.etag)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", o.contentType)
			w.Header().Set("ETag", o.etag)
			w.Header().Set("Accept-Ranges", "bytes")
			if r.Header.Get("Range") == "bytes=0-4" {
				w.Header().Set("Content-Range", "bytes 0-4/11")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(o.data[:5])
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(o.data)
		case http.MethodDelete:
			mu.Lock()
			delete(store, path)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	env := config.NewEnv(map[string]string{
		"APP_ENV":                            "testing",
		"APP_KEY":                            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":                     "memory",
		"CACHE_STORE":                        "memory",
		"R2_UPLOADS_ENABLED":                 "true",
		"R2_UPLOADS_ENDPOINT":                srv.URL,
		"R2_UPLOADS_BUCKET":                  "media",
		"R2_UPLOADS_PRIVATE_BUCKET":          "media-private",
		"R2_UPLOADS_ACCESS_KEY_ID":           "AKIDTEST",
		"R2_UPLOADS_SECRET_ACCESS_KEY":       "SECRETTEST",
		"R2_UPLOADS_PUBLIC_BASE_URL":         "https://cdn.example.com",
		"R2_UPLOADS_ALLOW_INSECURE_ENDPOINT": "true",
	})

	pkg := r2uploads.New()
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/private/{key...}", func(r *web.Request) *web.Response {
					return r2uploads.From(r).ServePrivate(r, r.PathValue("key"), r2uploads.ProxyOptions{
						ForceAttachmentForActive: true,
					})
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	client := pkg.Client()
	ctx := context.Background()

	// 1. Direct PUT upload to primary bucket.
	putRes, err := client.PutObject(ctx, "uploads/hello.txt", []byte("hello world"), "text/plain", "public, max-age=60")
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if putRes.PublicURL != "https://cdn.example.com/uploads/hello.txt" || putRes.ETag != `"etag-123"` {
		t.Fatalf("unexpected PutObjectResult: %+v", putRes)
	}

	// 2. HEAD existence + size + content-type verification.
	meta, err := client.VerifyObject(ctx, "uploads/hello.txt", 11, "text/plain")
	if err != nil || !meta.Exists {
		t.Fatalf("VerifyObject valid = (%+v, %v)", meta, err)
	}
	if _, err := client.VerifyObject(ctx, "uploads/hello.txt", 99, "text/plain"); err == nil {
		t.Fatal("expected size mismatch error")
	}
	if _, err := client.VerifyObject(ctx, "uploads/hello.txt", 11, "image/png"); err == nil {
		t.Fatal("expected content-type mismatch error")
	}

	// 3. Presigned PUT and GET URLs.
	pPut, err := client.PresignPut("uploads/presigned.png", "image/png", 42, 5*time.Minute)
	if err != nil || !strings.Contains(pPut.URL, "X-Amz-Signature=") {
		t.Fatalf("PresignPut = (%+v, %v)", pPut, err)
	}
	pGet, err := client.PresignGet("uploads/hello.txt", "attachment", 5*time.Minute)
	if err != nil || !strings.Contains(pGet.URL, "response-content-disposition=attachment") {
		t.Fatalf("PresignGet = (%+v, %v)", pGet, err)
	}

	// 4. Private bucket upload + streaming proxy via Laravel route (full, Range, 304, active SVG attachment).
	if _, err := client.PutObjectInBucket(ctx, "media-private", "docs/secret.svg", []byte("<svg></svg>"), "image/svg+xml", ""); err != nil {
		t.Fatalf("PutObjectInBucket private: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/private/docs/secret.svg", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "<svg></svg>" {
		t.Fatalf("proxy status=%d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Content-Disposition") != "attachment" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}

	// Range request through proxy.
	reqRange := httptest.NewRequest(http.MethodGet, "http://localhost/private/docs/secret.svg", nil)
	reqRange.Header.Set("Range", "bytes=0-4")
	recRange := httptest.NewRecorder()
	app.ServeHTTP(recRange, reqRange)
	if recRange.Code != http.StatusPartialContent || !bytes.Equal(recRange.Body.Bytes(), []byte("<svg>")) {
		t.Fatalf("proxy range status=%d body=%q", recRange.Code, recRange.Body.String())
	}

	// 304 Not Modified through proxy.
	req304 := httptest.NewRequest(http.MethodGet, "http://localhost/private/docs/secret.svg", nil)
	req304.Header.Set("If-None-Match", `"etag-123"`)
	rec304 := httptest.NewRecorder()
	app.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("proxy 304 status=%d", rec304.Code)
	}

	// 5. DELETE object + verify gone.
	if err := client.DeleteObject(ctx, "uploads/hello.txt"); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}
	gone, err := client.HeadObject(ctx, "uploads/hello.txt")
	if err != nil || gone.Exists {
		t.Fatalf("expected object gone after DELETE, got (%+v, %v)", gone, err)
	}
}

func TestSecurityRegressionsPolicyProxyHeadersRange416TTLAndPublicURL(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("ETag", `"e1"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.Header.Get("Range") == "bytes=999-" {
				w.Header().Set("Content-Range", "bytes */11")
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			if r.URL.Path == "/media-private/docs/encoded.txt" {
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("Content-Encoding", "br")
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("raw-brotli-bytes"))
				return
			}
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()

	cfg := r2uploads.DefaultConfig()
	cfg.Enabled = true
	cfg.Endpoint = srv.URL
	cfg.Bucket = "media"
	cfg.PrivateBucket = "media-private"
	cfg.AccessKeyID = "AKIDTEST"
	cfg.SecretAccessKey = "SECRETTEST"
	cfg.PublicBaseURL = "https://cdn.example.com"
	cfg.AllowInsecureEndpoint = true
	cfg.AllowedContentTypes = "image/png,image/svg+xml"
	cfg.AllowActivePublicTypes = false

	client, err := r2uploads.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()

	// 1. PresignPut enforces AllowedContentTypes AND blocks active content types in public primary bucket.
	if _, err := client.PresignPut("uploads/a.html", "text/html", 25, time.Minute); err == nil {
		t.Fatal("expected text/html presign to be rejected")
	}
	if _, err := client.PresignPut("uploads/a.svg", "image/svg+xml", 25, time.Minute); err == nil {
		t.Fatal("expected active image/svg+xml presign in public bucket to be rejected when AllowActivePublicTypes=false")
	}
	// Same active SVG is permitted in the dedicated private bucket when in AllowedContentTypes.
	if _, err := client.PresignPutInBucket("media-private", "docs/a.svg", "image/svg+xml", 25, time.Minute); err != nil {
		t.Fatalf("expected private bucket SVG presign to succeed: %v", err)
	}
	// PutObject blocks active XML/HTML types in public primary bucket.
	if _, err := client.PutObject(ctx, "uploads/xss.xml", []byte("<x/>"), "application/xml", ""); err == nil {
		t.Fatal("expected active application/xml upload to public bucket to be rejected")
	}
	if !r2uploads.IsActiveContentType("application/xml") || !r2uploads.IsActiveContentType("text/xml") {
		t.Fatal("expected XML types to be classified as active")
	}

	// 2. Explicit presign TTL must be capped to MaxPresignPutTTLSeconds / MaxPresignGetTTLSeconds.
	pPut, err := client.PresignPut("uploads/ok.png", "image/png", 10, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("PresignPut clamped ttl: %v", err)
	}
	if !strings.Contains(pPut.URL, "X-Amz-Expires=3600") {
		t.Fatalf("expected PUT presign TTL clamped to 3600s, got URL: %s", pPut.URL)
	}
	pGet, err := client.PresignGet("uploads/ok.png", "", 7*24*time.Hour)
	if err != nil {
		t.Fatalf("PresignGet clamped ttl: %v", err)
	}
	if !strings.Contains(pGet.URL, "X-Amz-Expires=86400") {
		t.Fatalf("expected GET presign TTL clamped to 86400s, got URL: %s", pGet.URL)
	}

	// 3. PutObjectInBucket into private bucket must NOT return the primary bucket's PublicURL.
	privRes, err := client.PutObjectInBucket(ctx, "media-private", "docs/secret.txt", []byte("secret"), "text/plain", "")
	if err != nil {
		t.Fatalf("PutObjectInBucket private: %v", err)
	}
	if privRes.PublicURL != "" {
		t.Fatalf("private bucket upload leaked PublicURL: %q", privRes.PublicURL)
	}

	// 4. StreamPrivateProxy enforces private Cache-Control (ignoring upstream public), adds sandbox CSP, and preserves Content-Encoding.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://localhost/private/docs/encoded.txt", nil)
	if err := client.StreamPrivateProxy(ctx, rec, req, "docs/encoded.txt", r2uploads.ProxyOptions{}); err != nil {
		t.Fatalf("StreamPrivateProxy encoded: %v", err)
	}
	if got := rec.Header().Get("Cache-Control"); got != "private, max-age=3600" {
		t.Fatalf("Cache-Control = %q, want private, max-age=3600", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != "sandbox" {
		t.Fatalf("Content-Security-Policy = %q, want sandbox", got)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "br" {
		t.Fatalf("Content-Encoding = %q, want br", got)
	}

	// 5. Upstream 416 Range Not Satisfiable passes through with Content-Range instead of 502.
	rec416 := httptest.NewRecorder()
	req416 := httptest.NewRequest(http.MethodGet, "http://localhost/private/docs/encoded.txt", nil)
	req416.Header.Set("Range", "bytes=999-")
	if err := client.StreamPrivateProxy(ctx, rec416, req416, "docs/encoded.txt", r2uploads.ProxyOptions{}); err != nil {
		t.Fatalf("StreamPrivateProxy 416: %v", err)
	}
	if rec416.Code != http.StatusRequestedRangeNotSatisfiable || rec416.Header().Get("Content-Range") != "bytes */11" {
		t.Fatalf("expected 416 with Content-Range bytes */11, got code=%d hdr=%v", rec416.Code, rec416.Header())
	}

	// 6. Upstream 403 maps to generic 502 Bad Gateway response without leaking upstream HTTP status to clients.
	rec502 := httptest.NewRecorder()
	req502 := httptest.NewRequest(http.MethodGet, "http://localhost/private/docs/forbidden.txt", nil)
	_ = client.StreamPrivateProxy(ctx, rec502, req502, "docs/forbidden.txt", r2uploads.ProxyOptions{})
	if rec502.Code != http.StatusBadGateway || strings.Contains(rec502.Body.String(), "403") {
		t.Fatalf("expected generic 502 without leaking 403, got code=%d body=%q", rec502.Code, rec502.Body.String())
	}
}
