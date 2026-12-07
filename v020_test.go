package r2uploads_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/kitze/laravel-go-r2-uploads"
)

func TestVirtualHostAWSS3OfficialVectorAndEndpoints(t *testing.T) {
	t.Parallel()

	// 1. Official AWS S3 SigV4 Query String Authentication example vector end-to-end:
	// https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
	// Must produce the exact signature from AWS docs using virtual-host addressing!
	awsCfg := r2uploads.DefaultConfig()
	awsCfg.Enabled = true
	awsCfg.Endpoint = "https://s3.amazonaws.com"
	awsCfg.UseVirtualHostStyle = true
	awsCfg.Bucket = "examplebucket"
	awsCfg.Region = "us-east-1"
	awsCfg.AccessKeyID = "AKIAIOSFODNN7EXAMPLE"
	awsCfg.SecretAccessKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

	ts := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	signed, err := r2uploads.SignPresignedGetAt(awsCfg, "examplebucket", "test.txt", "", 86400*time.Second, ts)
	if err != nil {
		t.Fatalf("SignPresignedGetAt AWS official vector: %v", err)
	}
	const wantAWS = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	if signed.Signature != wantAWS {
		t.Fatalf("AWS virtual-host sig = %s, want %s\ncanonical:\n%s", signed.Signature, wantAWS, signed.CanonicalRequest)
	}
	if !strings.HasPrefix(signed.URL, "https://examplebucket.s3.amazonaws.com/test.txt?") {
		t.Fatalf("unexpected AWS virtual-host URL: %s", signed.URL)
	}

	// 2. Empty Endpoint + concrete AWS Region defaults to virtual-host https://<bucket>.s3.<region>.amazonaws.com/<key>.
	emptyEndpointCfg := r2uploads.DefaultConfig()
	emptyEndpointCfg.Enabled = true
	emptyEndpointCfg.Endpoint = ""
	emptyEndpointCfg.Bucket = "perkz-downloads"
	emptyEndpointCfg.PrivateBucket = "perkz-private"
	emptyEndpointCfg.Region = "eu-central-1"
	emptyEndpointCfg.AccessKeyID = "AKIAEXAMPLE123"
	emptyEndpointCfg.SecretAccessKey = "secret-key-xyz"

	if err := emptyEndpointCfg.ValidateReady(); err != nil {
		t.Fatalf("ValidateReady with empty Endpoint + AWS region: %v", err)
	}
	ep, err := emptyEndpointCfg.ValidatedEndpoint()
	if err != nil || ep.String() != "https://perkz-downloads.s3.eu-central-1.amazonaws.com" {
		t.Fatalf("ValidatedEndpoint = (%v, %v)", ep, err)
	}

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Presigned PUT uses host perkz-downloads.s3.eu-central-1.amazonaws.com and canonical URI /releases/My%20App.dmg.
	pPut, err := r2uploads.SignPresignedPutAt(emptyEndpointCfg, "perkz-downloads", "releases/My App.dmg", "application/octet-stream", 1024, 10*time.Minute, now)
	if err != nil {
		t.Fatalf("SignPresignedPutAt empty endpoint: %v", err)
	}
	if !strings.HasPrefix(pPut.URL, "https://perkz-downloads.s3.eu-central-1.amazonaws.com/releases/My%20App.dmg?") {
		t.Fatalf("unexpected virtual-host PUT URL: %s", pPut.URL)
	}
	if !strings.Contains(pPut.CanonicalRequest, "PUT\n/releases/My%20App.dmg\n") ||
		!strings.Contains(pPut.CanonicalRequest, "host:perkz-downloads.s3.eu-central-1.amazonaws.com\n") {
		t.Fatalf("unexpected virtual-host PUT canonical request:\n%s", pPut.CanonicalRequest)
	}

	// Private bucket gets its own virtual-host subdomain automatically!
	privGet, err := r2uploads.SignHeaderGetAt(emptyEndpointCfg, "perkz-private", "secrets/file.zip", now)
	if err != nil {
		t.Fatalf("SignHeaderGetAt private bucket: %v", err)
	}
	if privGet.URL != "https://perkz-private.s3.eu-central-1.amazonaws.com/secrets/file.zip" ||
		privGet.Host != "perkz-private.s3.eu-central-1.amazonaws.com" ||
		!strings.HasPrefix(privGet.CanonicalRequest, "GET\n/secrets/file.zip\n\n") {
		t.Fatalf("unexpected private virtual-host GET: %+v\ncanonical:\n%s", privGet, privGet.CanonicalRequest)
	}

	// 3. Bucket-pinned AWS endpoint (https://<bucket>.s3.<region>.amazonaws.com) does NOT double-prefix bucket,
	//    signs canonical URI /<key>, and rejects mismatched bucket names.
	pinnedCfg := emptyEndpointCfg
	pinnedCfg.PrivateBucket = ""
	pinnedCfg.Endpoint = "https://perkz-downloads.s3.eu-central-1.amazonaws.com"
	pinnedDel, err := r2uploads.SignHeaderDeleteAt(pinnedCfg, "perkz-downloads", "old/file.zip", now)
	if err != nil {
		t.Fatalf("SignHeaderDeleteAt pinned AWS host: %v", err)
	}
	if pinnedDel.URL != "https://perkz-downloads.s3.eu-central-1.amazonaws.com/old/file.zip" ||
		!strings.HasPrefix(pinnedDel.CanonicalRequest, "DELETE\n/old/file.zip\n\n") {
		t.Fatalf("unexpected pinned AWS DELETE: %+v\ncanonical:\n%s", pinnedDel, pinnedDel.CanonicalRequest)
	}
	if _, err := r2uploads.SignHeaderDeleteAt(pinnedCfg, "other-bucket", "old/file.zip", now); err == nil {
		t.Fatal("expected bucket mismatch error when Endpoint is pinned to another S3 bucket")
	}

	// 4. Empty Endpoint with Region="auto" (R2 sentinel) must fail closed!
	badAuto := emptyEndpointCfg
	badAuto.Region = "auto"
	if err := badAuto.ValidateReady(); err == nil {
		t.Fatal("expected error when Endpoint is empty and Region is \"auto\"")
	}

	// 5. UseVirtualHostStyle with an IP literal must fail closed!
	badIP := emptyEndpointCfg
	badIP.Endpoint = "http://127.0.0.1:9000"
	badIP.AllowInsecureEndpoint = true
	badIP.UseVirtualHostStyle = true
	if err := badIP.ValidateReady(); err == nil {
		t.Fatal("expected error when UseVirtualHostStyle is true with IP address endpoint")
	}

	// 6. Cloudflare R2 path-style endpoints remain 100% path-style (/<bucket>/<key>).
	r2Cfg := r2uploads.DefaultConfig()
	r2Cfg.Enabled = true
	r2Cfg.Endpoint = "https://acct123.r2.cloudflarestorage.com"
	r2Cfg.Bucket = "media"
	r2Cfg.Region = "auto"
	r2Cfg.AccessKeyID = "AKIDR2"
	r2Cfg.SecretAccessKey = "SECRETR2"
	r2Get, err := r2uploads.SignHeaderGetAt(r2Cfg, "media", "avatars/1.png", now)
	if err != nil {
		t.Fatalf("R2 SignHeaderGetAt: %v", err)
	}
	if r2Get.URL != "https://acct123.r2.cloudflarestorage.com/media/avatars/1.png" ||
		!strings.HasPrefix(r2Get.CanonicalRequest, "GET\n/media/avatars/1.png\n\n") {
		t.Fatalf("R2 path-style regressed: %+v\ncanonical:\n%s", r2Get, r2Get.CanonicalRequest)
	}
}

func TestSignHeaderGetDeleteAndClientVirtualHostEndToEnd(t *testing.T) {
	t.Parallel()

	type storedObj struct {
		body        []byte
		contentType string
	}
	var mu sync.Mutex
	objects := map[string]storedObj{}
	var seenRequests []*http.Request

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		seenRequests = append(seenRequests, r.Clone(r.Context()))
		mu.Unlock()

		// Enforce virtual-host S3 host and SigV4 Authorization headers on every call!
		if r.URL.Host != "my-app-bucket.s3.us-west-2.amazonaws.com" {
			return &http.Response{StatusCode: http.StatusMisdirectedRequest, Body: io.NopCloser(strings.NewReader("wrong host"))}, nil
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIAVHOST/") ||
			r.Header.Get("X-Amz-Date") == "" ||
			r.Header.Get("X-Amz-Content-Sha256") == "" ||
			r.Header.Get("X-Amz-Security-Token") != "sess-tok-1" {
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader("missing sig headers"))}, nil
		}

		// Path MUST be /<key> (NOT /my-app-bucket/<key>)!
		if strings.HasPrefix(r.URL.Path, "/my-app-bucket/") {
			return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader("path-style used for virtual-host"))}, nil
		}

		key := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[key] = storedObj{body: b, contentType: r.Header.Get("Content-Type")}
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Etag": {`"vhost-etag"`}},
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		case http.MethodHead:
			mu.Lock()
			obj, ok := objects[key]
			mu.Unlock()
			if !ok {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader(nil))}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type":   {obj.contentType},
					"Content-Length": {"11"},
					"Etag":           {`"vhost-etag"`},
				},
				Body: io.NopCloser(bytes.NewReader(nil)),
			}, nil
		case http.MethodGet:
			mu.Lock()
			obj, ok := objects[key]
			mu.Unlock()
			if !ok {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader(nil))}, nil
			}
			return &http.Response{
				StatusCode:    http.StatusOK,
				ContentLength: int64(len(obj.body)),
				Header: http.Header{
					"Content-Type": {obj.contentType},
					"Etag":         {`"vhost-etag"`},
				},
				Body: io.NopCloser(bytes.NewReader(obj.body)),
			}, nil
		case http.MethodDelete:
			mu.Lock()
			delete(objects, key)
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		default:
			return &http.Response{StatusCode: http.StatusMethodNotAllowed, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}
	})

	cfg := r2uploads.DefaultConfig()
	cfg.Enabled = true
	cfg.Endpoint = "" // Virtual-host AWS S3!
	cfg.Bucket = "my-app-bucket"
	cfg.Region = "us-west-2"
	cfg.AccessKeyID = "AKIAVHOST"
	cfg.SecretAccessKey = "SECRETVHOST"
	cfg.SessionToken = "sess-tok-1"
	cfg.HTTPClient = &http.Client{Transport: rt}

	client, err := r2uploads.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient virtual-host S3: %v", err)
	}
	ctx := context.Background()

	// Verify convenience non-*At wrappers & ApplyHeaders.
	if sGet, err := r2uploads.SignHeaderGet(cfg, "my-app-bucket", "docs/readme.txt"); err != nil || sGet.SecurityToken != "sess-tok-1" || !strings.Contains(sGet.SignedHeaders, "x-amz-security-token") {
		t.Fatalf("SignHeaderGet = (%+v, %v)", sGet, err)
	} else {
		req, _ := http.NewRequest(http.MethodGet, sGet.URL, nil)
		sGet.ApplyHeaders(req)
		if req.Header.Get("Authorization") != sGet.Authorization || req.Header.Get("X-Amz-Security-Token") != "sess-tok-1" {
			t.Fatalf("SignedHeaderRequest.ApplyHeaders missing headers: %v", req.Header)
		}
	}
	if sDel, err := r2uploads.SignHeaderDelete(cfg, "my-app-bucket", "docs/readme.txt"); err != nil || !strings.HasPrefix(sDel.CanonicalRequest, "DELETE\n/docs/readme.txt\n\n") {
		t.Fatalf("SignHeaderDelete = (%+v, %v)", sDel, err)
	}
	if sHead, err := r2uploads.SignHeaderHead(cfg, "my-app-bucket", "docs/readme.txt"); err != nil || !strings.HasPrefix(sHead.CanonicalRequest, "HEAD\n/docs/readme.txt\n\n") {
		t.Fatalf("SignHeaderHead = (%+v, %v)", sHead, err)
	}
	if sPut, err := r2uploads.SignHeaderPut(cfg, "my-app-bucket", "docs/readme.txt", []byte("hi"), "text/plain", "max-age=60"); err != nil || !strings.HasPrefix(sPut.CanonicalRequest, "PUT\n/docs/readme.txt\n\n") {
		t.Fatalf("SignHeaderPut = (%+v, %v)", sPut, err)
	} else {
		req, _ := http.NewRequest(http.MethodPut, sPut.URL, nil)
		sPut.ApplyHeaders(req)
		if req.Header.Get("Cache-Control") != "max-age=60" || req.Header.Get("Content-Type") != "text/plain" {
			t.Fatalf("SignedPutRequest.ApplyHeaders missing headers: %v", req.Header)
		}
	}

	// End-to-end PutObject -> HeadObject -> GetObject -> DeleteObject -> HeadObject(gone).
	if _, err := client.PutObject(ctx, "docs/hello.txt", []byte("hello world"), "text/plain", ""); err != nil {
		t.Fatalf("PutObject virtual-host: %v", err)
	}
	meta, err := client.HeadObject(ctx, "docs/hello.txt")
	if err != nil || !meta.Exists || meta.Size != 11 {
		t.Fatalf("HeadObject virtual-host = (%+v, %v)", meta, err)
	}
	stream, err := client.GetObject(ctx, "", "docs/hello.txt", "", "")
	if err != nil {
		t.Fatalf("GetObject virtual-host: %v", err)
	}
	gotBytes, _ := io.ReadAll(stream.Body)
	stream.Body.Close()
	if string(gotBytes) != "hello world" {
		t.Fatalf("GetObject body = %q, want hello world", string(gotBytes))
	}
	if err := client.DeleteObject(ctx, "docs/hello.txt"); err != nil {
		t.Fatalf("DeleteObject virtual-host: %v", err)
	}
	gone, err := client.HeadObject(ctx, "docs/hello.txt")
	if err != nil || gone.Exists {
		t.Fatalf("expected object gone after DeleteObject, got (%+v, %v)", gone, err)
	}
	if len(seenRequests) != 5 {
		t.Fatalf("expected 5 virtual-host HTTP calls, got %d", len(seenRequests))
	}
}

func TestPresignGetWithFilenameAndOptions(t *testing.T) {
	t.Parallel()

	// 1. FormatAttachmentDisposition handles ASCII, sanitization, and UTF-8 filename*.
	disp, err := r2uploads.FormatAttachmentDisposition("Release 2.0.dmg")
	if err != nil || disp != `attachment; filename="Release 2.0.dmg"` {
		t.Fatalf("FormatAttachmentDisposition ASCII = (%q, %v)", disp, err)
	}

	sanitized, err := r2uploads.FormatAttachmentDisposition(`../../secret/dir/evil"name;injected` + "\r\n.zip")
	if err != nil {
		t.Fatalf("FormatAttachmentDisposition sanitize: %v", err)
	}
	if sanitized != `attachment; filename="evilnameinjected.zip"` {
		t.Fatalf("unexpected sanitized disposition: %q", sanitized)
	}

	utf8Disp, err := r2uploads.FormatAttachmentDisposition("résumé 2026.pdf")
	if err != nil {
		t.Fatalf("FormatAttachmentDisposition UTF-8: %v", err)
	}
	wantUTF8 := `attachment; filename="r_sum_ 2026.pdf"; filename*=UTF-8''r%C3%A9sum%C3%A9%202026.pdf`
	if utf8Disp != wantUTF8 {
		t.Fatalf("UTF-8 disposition = %q, want %q", utf8Disp, wantUTF8)
	}

	cjkOnly, err := r2uploads.FormatAttachmentDisposition("日本語")
	if err != nil || !strings.HasPrefix(cjkOnly, `attachment; filename="download"; filename*=UTF-8''`) {
		t.Fatalf("CJK-only disposition = (%q, %v)", cjkOnly, err)
	}

	for _, bad := range []string{"", "   ", "..", ".", "../../..", "\r\n\"\\;"} {
		if _, err := r2uploads.FormatAttachmentDisposition(bad); err == nil {
			t.Fatalf("FormatAttachmentDisposition(%q) should fail", bad)
		}
	}

	// 2. Deterministic SigV4 signing of response-content-disposition & response-content-type.
	cfg := r2uploads.DefaultConfig()
	cfg.Enabled = true
	cfg.Endpoint = ""
	cfg.Bucket = "downloads"
	cfg.PrivateBucket = "downloads-private"
	cfg.Region = "us-east-1"
	cfg.AccessKeyID = "AKIAFILE"
	cfg.SecretAccessKey = "SECRETFILE"

	ts := time.Date(2026, 12, 7, 15, 30, 0, 0, time.UTC)
	signed, err := r2uploads.SignPresignedGetWithFilenameAt(cfg, "downloads", "releases/v2/app.dmg", "My App v2.0.dmg", 15*time.Minute, ts)
	if err != nil {
		t.Fatalf("SignPresignedGetWithFilenameAt: %v", err)
	}
	const wantDispParam = "response-content-disposition=attachment%3B%20filename%3D%22My%20App%20v2.0.dmg%22"
	if !strings.Contains(signed.URL, wantDispParam) {
		t.Fatalf("presigned URL missing RFC3986-encoded response-content-disposition:\n%s", signed.URL)
	}
	if !strings.Contains(signed.CanonicalRequest, wantDispParam) {
		t.Fatalf("canonical request missing response-content-disposition before signing:\n%s", signed.CanonicalRequest)
	}
	// Verify query string uses %20 (never '+') and parses cleanly back to exact attachment header.
	parsedURL, err := url.Parse(signed.URL)
	if err != nil {
		t.Fatalf("url.Parse signed URL: %v", err)
	}
	if got := parsedURL.Query().Get("response-content-disposition"); got != `attachment; filename="My App v2.0.dmg"` {
		t.Fatalf("decoded response-content-disposition = %q", got)
	}
	if strings.Contains(parsedURL.RawQuery, "+") {
		t.Fatalf("SigV4 raw query must not contain '+' encoding: %s", parsedURL.RawQuery)
	}

	// 3. Client.PresignGetWithFilename and Client.PresignGetWithOptions.
	client, err := r2uploads.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Empty filename omits response-content-disposition cleanly.
	plainGet, err := client.PresignGetWithFilename("releases/v2/app.dmg", "", 5*time.Minute)
	if err != nil || strings.Contains(plainGet.URL, "response-content-disposition") {
		t.Fatalf("empty filename should omit response-content-disposition: (%+v, %v)", plainGet, err)
	}

	// Options with Bucket override, ResponseContentType, Filename, and TTL clamping.
	optGet, err := client.PresignGetWithOptions("invoices/2026.pdf", r2uploads.PresignGetOptions{
		Bucket:              "downloads-private",
		Filename:            "Invoice #42.pdf",
		ResponseContentType: "application/pdf",
		TTL:                 7 * 24 * time.Hour, // clamped to MaxPresignGetTTLSeconds (86400)
	})
	if err != nil {
		t.Fatalf("PresignGetWithOptions: %v", err)
	}
	if !strings.HasPrefix(optGet.URL, "https://downloads-private.s3.us-east-1.amazonaws.com/invoices/2026.pdf?") ||
		!strings.Contains(optGet.URL, "X-Amz-Expires=86400") ||
		!strings.Contains(optGet.URL, "response-content-disposition=attachment%3B%20filename%3D%22Invoice%20%2342.pdf%22") ||
		!strings.Contains(optGet.URL, "response-content-type=application%2Fpdf") {
		t.Fatalf("unexpected PresignGetWithOptions URL: %s", optGet.URL)
	}

	// Explicit ResponseContentDisposition takes precedence over Filename.
	inlineGet, err := client.PresignGetWithOptions("invoices/2026.pdf", r2uploads.PresignGetOptions{
		Filename:                   "ignored.pdf",
		ResponseContentDisposition: "inline",
		TTL:                        5 * time.Minute,
	})
	if err != nil || !strings.Contains(inlineGet.URL, "response-content-disposition=inline") {
		t.Fatalf("expected explicit ResponseContentDisposition to take precedence: (%+v, %v)", inlineGet, err)
	}

	// 4. Env var R2_UPLOADS_USE_VIRTUAL_HOST_STYLE=true wires into r2uploads.New().
	env := config.NewEnv(map[string]string{
		"APP_ENV":                           "testing",
		"APP_KEY":                           "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":                    "memory",
		"CACHE_STORE":                       "memory",
		"R2_UPLOADS_ENABLED":                "true",
		"R2_UPLOADS_ENDPOINT":               "https://s3.us-east-1.amazonaws.com",
		"R2_UPLOADS_BUCKET":                 "env-vhost-bucket",
		"R2_UPLOADS_REGION":                 "us-east-1",
		"R2_UPLOADS_ACCESS_KEY_ID":          "AKIAENV",
		"R2_UPLOADS_SECRET_ACCESS_KEY":      "SECRETENV",
		"R2_UPLOADS_USE_VIRTUAL_HOST_STYLE": "true",
	})
	pkg := r2uploads.New()
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("laravel.New with R2_UPLOADS_USE_VIRTUAL_HOST_STYLE: %v", err)
	}
	defer app.Close()

	envGet, err := pkg.Client().PresignGetWithFilename("file.zip", "Bundle.zip", time.Minute)
	if err != nil || !strings.HasPrefix(envGet.URL, "https://env-vhost-bucket.s3.us-east-1.amazonaws.com/file.zip?") {
		t.Fatalf("env virtual-host PresignGetWithFilename = (%+v, %v)", envGet, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
