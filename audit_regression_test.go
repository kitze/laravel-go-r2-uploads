package r2uploads_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-r2-uploads"
)

func TestAuditRegressionProxyIfRangeHeadAndGzipIdentity(t *testing.T) {
	t.Parallel()

	var gzipBuf bytes.Buffer
	gw := gzip.NewWriter(&gzipBuf)
	_, _ = gw.Write([]byte("compressed-payload-bytes"))
	_ = gw.Close()
	rawGzip := gzipBuf.Bytes()

	var sawMethod atomic.Value
	var sawRange atomic.Value
	var sawAcceptEncoding atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawMethod.Store(r.Method)
		sawRange.Store(r.Header.Get("Range"))
		sawAcceptEncoding.Store(r.Header.Get("Accept-Encoding"))

		if r.URL.Path == "/priv/gzip.bin" {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("ETag", `"etag-gzip"`)
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(rawGzip)
			}
			return
		}

		if r.Header.Get("If-None-Match") == `"etag-v2"` {
			w.Header().Set("ETag", `"etag-v2"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}

		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("ETag", `"etag-v2"`)
		w.Header().Set("Content-Length", "10")
		if r.Header.Get("Range") != "" && r.Method == http.MethodGet {
			w.Header().Set("Content-Range", "bytes 0-3/10")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("0123"))
			return
		}
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("0123456789"))
		}
	}))
	defer srv.Close()

	cfg := r2uploads.DefaultConfig()
	cfg.Enabled = true
	cfg.Endpoint = srv.URL
	cfg.AllowInsecureEndpoint = true
	cfg.Bucket = "pub"
	cfg.PrivateBucket = "priv"
	cfg.AccessKeyID = "ak"
	cfg.SecretAccessKey = "sk"
	// Inject standard httptest client (which normally auto-negotiates gzip!).
	cfg.HTTPClient = srv.Client()

	client, err := r2uploads.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// 1. If-Range with Range must discard Range and return 200 OK full object.
	req := httptest.NewRequest(http.MethodGet, "/private/doc.txt", nil)
	req.Header.Set("Range", "bytes=0-3")
	req.Header.Set("If-Range", `"etag-v1"`)
	rec := httptest.NewRecorder()
	if err := client.StreamPrivateProxy(context.Background(), rec, req, "doc.txt", r2uploads.ProxyOptions{}); err != nil {
		t.Fatalf("StreamPrivateProxy If-Range: %v", err)
	}
	if rec.Code != http.StatusOK || rec.Body.String() != "0123456789" {
		t.Fatalf("If-Range resume returned status=%d body=%q, want 200 full body", rec.Code, rec.Body.String())
	}

	// 2. HEAD proxy request performs upstream HEAD, ignores Range, returns full length & empty body.
	headReq := httptest.NewRequest(http.MethodHead, "/private/doc.txt", nil)
	headReq.Header.Set("Range", "bytes=0-3")
	headRec := httptest.NewRecorder()
	if err := client.StreamPrivateProxy(context.Background(), headRec, headReq, "doc.txt", r2uploads.ProxyOptions{}); err != nil {
		t.Fatalf("StreamPrivateProxy HEAD: %v", err)
	}
	if sawMethod.Load() != http.MethodHead || sawRange.Load() != "" {
		t.Fatalf("HEAD proxy sent method=%v range=%v", sawMethod.Load(), sawRange.Load())
	}
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 || headRec.Header().Get("Content-Length") != "10" {
		t.Fatalf("HEAD response: code=%d body=%d cl=%q", headRec.Code, headRec.Body.Len(), headRec.Header().Get("Content-Length"))
	}

	// 3. Conditional HEAD returns 304 Not Modified.
	head304 := httptest.NewRequest(http.MethodHead, "/private/doc.txt", nil)
	head304.Header.Set("If-None-Match", `"etag-v2"`)
	rec304 := httptest.NewRecorder()
	if err := client.StreamPrivateProxy(context.Background(), rec304, head304, "doc.txt", r2uploads.ProxyOptions{}); err != nil {
		t.Fatalf("conditional HEAD: %v", err)
	}
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("conditional HEAD status=%d, want 304", rec304.Code)
	}

	// 4. Custom HTTPClient must send Accept-Encoding: identity and preserve raw gzip bytes + Content-Encoding.
	stream, err := client.GetObject(context.Background(), "priv", "gzip.bin", "", "")
	if err != nil {
		t.Fatalf("GetObject gzip: %v", err)
	}
	gotBytes, _ := io.ReadAll(stream.Body)
	stream.Body.Close()
	if sawAcceptEncoding.Load() != "identity" || stream.ContentEncoding != "gzip" || !bytes.Equal(gotBytes, rawGzip) {
		t.Fatalf("gzip bytes/header mutated: accept=%v ce=%q equal=%v", sawAcceptEncoding.Load(), stream.ContentEncoding, bytes.Equal(gotBytes, rawGzip))
	}
}

type failingStreamTransport struct{}

func (failingStreamTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("partial-chunk"))
		_ = pw.CloseWithError(io.ErrUnexpectedEOF)
	}()
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
		ContentLength: -1,
		Body:          pr,
		Request:       r,
	}, nil
}

func TestAuditRegressionServePrivateAbortsTruncatedStream(t *testing.T) {
	t.Parallel()

	env := config.NewEnv(map[string]string{
		"APP_ENV":                            "testing",
		"APP_KEY":                            crypt.GenerateKey(crypt.AES256CBC),
		"R2_UPLOADS_ENABLED":                 "true",
		"R2_UPLOADS_ENDPOINT":                "http://127.0.0.1:9",
		"R2_UPLOADS_ALLOW_INSECURE_ENDPOINT": "true",
		"R2_UPLOADS_BUCKET":                  "pub",
		"R2_UPLOADS_PRIVATE_BUCKET":          "priv",
		"R2_UPLOADS_ACCESS_KEY_ID":           "ak",
		"R2_UPLOADS_SECRET_ACCESS_KEY":       "sk",
	})
	pkg := r2uploads.New(func(c *r2uploads.Config) {
		c.HTTPClient = &http.Client{Transport: failingStreamTransport{}}
	})
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/private/{key...}", func(r *web.Request) *web.Response {
					return r2uploads.From(r).ServePrivate(r, r.PathValue("key"), r2uploads.ProxyOptions{})
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	// Serve via real httptest.Server so http.ErrAbortHandler drops the connection cleanly.
	front := httptest.NewServer(app)
	defer front.Close()

	resp, err := front.Client().Get(front.URL + "/private/trunc.bin")
	if err != nil {
		// Connection aborted immediately is also acceptable.
		return
	}
	defer resp.Body.Close()
	_, readErr := io.ReadAll(resp.Body)
	if readErr == nil {
		t.Fatal("expected truncated ServePrivate transfer to fail client read, got nil error")
	}
}

func TestAuditRegressionTimeoutsContextErrorsDisabledDottedBucketsForceQueryWebPAndHeadBucket(t *testing.T) {
	t.Parallel()

	// 1. Disabled client returns ErrDisabled consistently before bucket validation.
	disabledClient, err := r2uploads.NewClient(r2uploads.DefaultConfig())
	if err != nil {
		t.Fatalf("NewClient disabled: %v", err)
	}
	if _, err := disabledClient.PresignPut("a/b.png", "image/png", 10, time.Minute); !errors.Is(err, r2uploads.ErrDisabled) {
		t.Fatalf("disabled PresignPut = %v", err)
	}
	if _, err := disabledClient.PresignGet("a/b.png", "", time.Minute); !errors.Is(err, r2uploads.ErrDisabled) {
		t.Fatalf("disabled PresignGet = %v", err)
	}
	if _, err := disabledClient.PresignGetWithFilename("a/b.png", "b.png", time.Minute); !errors.Is(err, r2uploads.ErrDisabled) {
		t.Fatalf("disabled PresignGetWithFilename = %v", err)
	}
	if _, err := disabledClient.HeadObject(context.Background(), "a/b.png"); !errors.Is(err, r2uploads.ErrDisabled) {
		t.Fatalf("disabled HeadObject = %v", err)
	}
	if _, err := disabledClient.PutObject(context.Background(), "a/b.png", []byte("x"), "image/png", ""); !errors.Is(err, r2uploads.ErrDisabled) {
		t.Fatalf("disabled PutObject = %v", err)
	}
	if err := disabledClient.DeleteObject(context.Background(), "a/b.png"); !errors.Is(err, r2uploads.ErrDisabled) {
		t.Fatalf("disabled DeleteObject = %v", err)
	}
	proxyRec := httptest.NewRecorder()
	proxyErr := disabledClient.StreamPrivateProxy(context.Background(), proxyRec, httptest.NewRequest(http.MethodGet, "/p", nil), "a/b.png", r2uploads.ProxyOptions{})
	if !errors.Is(proxyErr, r2uploads.ErrDisabled) || proxyRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled StreamPrivateProxy = (%v, %d), want ErrDisabled/503", proxyErr, proxyRec.Code)
	}

	// 2. OperationTimeout bounds stalled response body drain on PUT/DELETE, and preserves context.Canceled / DeadlineExceeded.
	unblock := make(chan struct{})
	stallSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/media/ok.txt" && r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "5")
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == "/media/missing.txt" && r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-unblock:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(unblock)
		stallSrv.Close()
	}()

	cfg := r2uploads.DefaultConfig()
	cfg.Enabled = true
	cfg.Endpoint = stallSrv.URL
	cfg.AllowInsecureEndpoint = true
	cfg.Bucket = "media"
	cfg.AccessKeyID = "ak"
	cfg.SecretAccessKey = "sk"
	cfg.OperationTimeout = 100 * time.Millisecond
	cfg.HTTPClient = stallSrv.Client()
	client, err := r2uploads.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	if _, err := client.PutObject(context.Background(), "stall.txt", []byte("hi"), "text/plain", ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stalled PUT = %v, want context.DeadlineExceeded", err)
	}
	if err := client.DeleteObject(context.Background(), "stall.txt"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stalled DELETE = %v, want context.DeadlineExceeded", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.HeadObject(canceledCtx, "ok.txt"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled HEAD = %v, want context.Canceled", err)
	}
	if _, err := client.GetObject(canceledCtx, "media", "ok.txt", "", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled GET = %v, want context.Canceled", err)
	}

	// 3. HeadObjectInBucket normalizes whitespace in bucket name for both existing and 404 objects.
	metaOK, err := client.HeadObjectInBucket(context.Background(), " media ", "ok.txt")
	if err != nil || !metaOK.Exists || metaOK.Bucket != "media" {
		t.Fatalf("HeadObjectInBucket existing = %+v err=%v", metaOK, err)
	}
	meta404, err := client.HeadObjectInBucket(context.Background(), " media ", "missing.txt")
	if err != nil || meta404.Exists || meta404.Bucket != "media" {
		t.Fatalf("HeadObjectInBucket 404 = %+v err=%v", meta404, err)
	}

	// 4. Dotted bucket name uses regional path-style AWS endpoint (not broken multi-label virtual host).
	awsCfg := r2uploads.DefaultConfig()
	awsCfg.Enabled = true
	awsCfg.Region = "eu-central-1"
	awsCfg.Bucket = "company.assets"
	awsCfg.AccessKeyID = "ak"
	awsCfg.SecretAccessKey = "sk"
	signed, err := r2uploads.SignPresignedGetAt(awsCfg, "company.assets", "logo.png", "", time.Minute, time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("SignPresignedGetAt dotted bucket: %v", err)
	}
	if !strings.HasPrefix(signed.URL, "https://s3.eu-central-1.amazonaws.com/company.assets/logo.png?") {
		t.Fatalf("dotted AWS bucket URL = %q, want path-style s3.eu-central-1.amazonaws.com/company.assets/logo.png", signed.URL)
	}

	// 5. Trailing bare '?' (ForceQuery) rejected on Endpoint and PublicBaseURL.
	badBase := r2uploads.DefaultConfig()
	badBase.PublicBaseURL = "https://cdn.example.com/assets?"
	if _, err := badBase.ValidatedPublicBaseURL(); err == nil {
		t.Fatal("expected trailing '?' PublicBaseURL to be rejected")
	}
	badEp := r2uploads.DefaultConfig()
	badEp.Endpoint = "https://r2.example.com?"
	if _, err := badEp.ValidatedEndpoint(); err == nil {
		t.Fatal("expected trailing '?' Endpoint to be rejected")
	}

	// 6. Animated WebP (VP8X animation flag) rejected by DetectArtworkFormat; valid still WebP accepted.
	animatedWebP := []byte{
		'R', 'I', 'F', 'F', 40, 0, 0, 0,
		'W', 'E', 'B', 'P',
		'V', 'P', '8', 'X', 10, 0, 0, 0,
		0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, // animation flag bit set
		'V', 'P', '8', 'L', 10, 0, 0, 0,
		0x2f, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	}
	if fmtDetected, ok := r2uploads.DetectArtworkFormat(animatedWebP); ok {
		t.Fatalf("animated WebP should be rejected, got %v", fmtDetected)
	}
	stillVP8X := append([]byte(nil), animatedWebP...)
	stillVP8X[20] = 0x00 // clear animation flag
	if fmtDetected, ok := r2uploads.DetectArtworkFormat(stillVP8X); !ok || fmtDetected != r2uploads.ArtworkWebP {
		t.Fatalf("still VP8X WebP should be accepted, got (%v, %v)", fmtDetected, ok)
	}
}
