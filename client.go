package r2uploads

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/web"
)

// Error represents a structured R2 upload error with an HTTP status code.
type Error struct {
	Code    int
	Message string
}

func (e Error) Error() string   { return e.Message }
func (e Error) StatusCode() int { return e.Code }

// StreamCopyError wraps an error encountered while streaming an object body to a client
// after HTTP response headers have already been committed.
type StreamCopyError struct {
	Err error
}

func (e *StreamCopyError) Error() string {
	if e == nil || e.Err == nil {
		return "r2uploads: stream copy failed"
	}
	return "r2uploads: stream copy failed: " + e.Err.Error()
}

func (e *StreamCopyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

var (
	ErrDisabled              = Error{Code: http.StatusServiceUnavailable, Message: "R2 uploads are disabled."}
	ErrPrivateBucketRequired = Error{Code: http.StatusInternalServerError, Message: "Private uploads require a dedicated R2_UPLOADS_PRIVATE_BUCKET distinct from R2_UPLOADS_BUCKET when R2_UPLOADS_PUBLIC_BASE_URL is configured."}
	ErrObjectNotFound        = Error{Code: http.StatusNotFound, Message: "Object not found in R2 storage."}
)

// ObjectMeta holds metadata returned by a SigV4 HEAD request.
type ObjectMeta struct {
	Bucket       string
	Key          string
	Exists       bool
	Size         int64
	ContentType  string
	ETag         string
	LastModified string
	CacheControl string
}

// PutObjectResult holds metadata returned by a server-side direct PUT upload.
type PutObjectResult struct {
	Bucket      string `json:"bucket"`
	Key         string `json:"key"`
	ContentType string `json:"content_type"`
	SizeBytes   uint64 `json:"size_bytes"`
	ETag        string `json:"etag,omitempty"`
	PublicURL   string `json:"public_url,omitempty"`
}

// ObjectStream wraps a live streaming GET response from R2/S3.
// Callers must close Body.
type ObjectStream struct {
	StatusCode      int
	ContentType     string
	ContentEncoding string
	ContentLength   int64
	ETag            string
	LastModified    string
	CacheControl    string
	ContentRange    string
	AcceptRanges    string
	Body            io.ReadCloser
}

// ProxyOptions configures StreamPrivateProxy / ServePrivate responses.
type ProxyOptions struct {
	// Bucket overrides the default private/primary bucket when non-empty.
	Bucket string
	// CacheControl overrides upstream Cache-Control (default "private, max-age=3600").
	CacheControl string
	// ContentDisposition sets Content-Disposition (e.g. `inline` or `attachment; filename="a.png"`).
	ContentDisposition string
	// ForceAttachment forces Content-Disposition: attachment for active/scriptable content types.
	ForceAttachmentForActive bool
}

// Client executes AWS SigV4 presigning and S3/R2 HTTP operations.
type Client struct {
	cfg  Config
	http *http.Client
}

// NewClient constructs a new R2 client. Validates cfg immediately when cfg.Enabled is true.
func NewClient(cfg Config) (*Client, error) {
	if cfg.Region == "" {
		cfg.Region = "auto"
	}
	if cfg.MaxFileBytes == 0 {
		cfg.MaxFileBytes = DefaultMaxFileBytes
	}
	if cfg.Enabled {
		if err := cfg.ValidateReady(); err != nil {
			return nil, err
		}
	}
	hc := cfg.HTTPClient
	if hc == nil {
		var tr *http.Transport
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = base.Clone()
		} else {
			tr = &http.Transport{}
		}
		tr.DialContext = (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
		tr.TLSHandshakeTimeout = 10 * time.Second
		tr.ResponseHeaderTimeout = 30 * time.Second
		tr.DisableCompression = true
		hc = &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &Client{cfg: cfg, http: hc}, nil
}

// Config returns the client's configuration snapshot.
func (c *Client) Config() Config { return c.cfg }

// IsEnabled reports whether R2 uploads are enabled.
func (c *Client) IsEnabled() bool { return c.cfg.Enabled }

// ResolveBucket returns the isolated target bucket for visibility.
func (c *Client) ResolveBucket(vis Visibility) (string, error) {
	primary, err := c.cfg.ValidatedBucket()
	if err != nil {
		return "", err
	}
	private, err := c.cfg.ValidatedPrivateBucket()
	if err != nil {
		return "", err
	}
	publicBase, err := c.cfg.ValidatedPublicBaseURL()
	if err != nil {
		return "", err
	}

	if vis == VisibilityPublic {
		return primary, nil
	}
	if publicBase != nil {
		if private == "" || private == primary {
			return "", ErrPrivateBucketRequired
		}
		return private, nil
	}
	if private != "" {
		return private, nil
	}
	return primary, nil
}

// PublicURL returns the public CDN URL for key if PublicBaseURL is configured.
func (c *Client) PublicURL(key string) string {
	base, err := c.cfg.ValidatedPublicBaseURL()
	if err != nil || base == nil {
		return ""
	}
	parts := strings.Split(key, "/")
	for i, seg := range parts {
		parts[i] = URIEncode(seg, true)
	}
	return strings.TrimRight(base.String(), "/") + "/" + strings.Join(parts, "/")
}

// GenerateObjectKey produces a safe `<purpose>/<YYYY>/<MM>/<random32>.<ext>` key.
func GenerateObjectKey(purpose, contentType string, now time.Time) (string, error) {
	p := strings.TrimSpace(purpose)
	if p == "" || len(p) > 40 {
		return "", Error{Code: http.StatusUnprocessableEntity, Message: "r2uploads: purpose must be 1..=40 chars"}
	}
	for i := 0; i < len(p); i++ {
		b := p[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return "", Error{Code: http.StatusUnprocessableEntity, Message: "r2uploads: purpose must match [a-z0-9_-]"}
		}
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	ext := ExtensionForContentType(strings.ToLower(strings.TrimSpace(contentType)))
	key := fmt.Sprintf("%s/%04d/%02d/%s.%s", p, now.UTC().Year(), now.UTC().Month(), hex.EncodeToString(raw[:]), ext)
	if err := ValidateObjectKey(key); err != nil {
		return "", err
	}
	return key, nil
}

func (c *Client) primaryBucket() (string, error) {
	if !c.cfg.Enabled {
		return "", ErrDisabled
	}
	return c.cfg.ValidatedBucket()
}

func (c *Client) withOperationTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := c.cfg.OperationTimeout
	if timeout <= 0 {
		timeout = DefaultOperationTimeout
	}
	return context.WithTimeout(ctx, timeout)
}

func transportError(err error, operation string) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return Error{
			Code:    http.StatusBadGateway,
			Message: "failed to reach R2 for " + operation,
		}
	}
}

// PresignPut signs a presigned PUT URL against the primary bucket.
func (c *Client) PresignPut(key, contentType string, contentLength uint64, ttl time.Duration) (*SignedPresignedURL, error) {
	bucket, err := c.primaryBucket()
	if err != nil {
		return nil, err
	}
	return c.PresignPutInBucket(bucket, key, contentType, contentLength, ttl)
}

// PresignPutInBucket signs a presigned PUT URL against bucket after validating
// size limits, configured MIME allowlist, and public active-content-type policy.
func (c *Client) PresignPutInBucket(bucket, key, contentType string, contentLength uint64, ttl time.Duration) (*SignedPresignedURL, error) {
	if err := c.ensureReady(); err != nil {
		return nil, err
	}
	validBucket, err := validateBucketName(bucket, "bucket")
	if err != nil {
		return nil, err
	}
	if contentLength == 0 {
		return nil, Error{Code: http.StatusUnprocessableEntity, Message: "size_bytes must be greater than zero"}
	}
	if contentLength > c.cfg.MaxFileBytes {
		return nil, Error{Code: http.StatusRequestEntityTooLarge, Message: fmt.Sprintf("file size %d exceeds maximum %d bytes", contentLength, c.cfg.MaxFileBytes)}
	}
	ct := baseMediaType(contentType)
	if ct == "" || !slices.Contains(c.cfg.AllowedMIMETypes(), ct) {
		return nil, Error{Code: http.StatusUnsupportedMediaType, Message: fmt.Sprintf("content_type %q is not allowed", contentType)}
	}
	if err := c.checkPublicActiveContentType(validBucket, ct); err != nil {
		return nil, err
	}
	if ttl <= 0 {
		ttl = c.cfg.EffectivePutTTL()
	} else if maxTTL := time.Duration(MaxPresignPutTTLSeconds) * time.Second; ttl > maxTTL {
		ttl = maxTTL
	}
	return SignPresignedPutAt(c.cfg, validBucket, key, contentType, contentLength, ttl, time.Now().UTC())
}

// PresignGet signs a presigned GET URL against the primary bucket.
func (c *Client) PresignGet(key, responseContentDisposition string, ttl time.Duration) (*SignedPresignedURL, error) {
	bucket, err := c.primaryBucket()
	if err != nil {
		return nil, err
	}
	return c.PresignGetInBucket(bucket, key, responseContentDisposition, ttl)
}

// PresignGetInBucket signs a presigned GET URL against bucket.
func (c *Client) PresignGetInBucket(bucket, key, responseContentDisposition string, ttl time.Duration) (*SignedPresignedURL, error) {
	return c.PresignGetWithOptions(key, PresignGetOptions{
		Bucket:                     bucket,
		ResponseContentDisposition: responseContentDisposition,
		TTL:                        ttl,
	})
}

// PresignGetWithFilename signs a presigned GET URL against the primary bucket
// with a sanitized `response-content-disposition=attachment; filename="..."`
// query parameter when filename is non-empty.
func (c *Client) PresignGetWithFilename(key, filename string, ttl time.Duration) (*SignedPresignedURL, error) {
	bucket, err := c.primaryBucket()
	if err != nil {
		return nil, err
	}
	return c.PresignGetWithFilenameInBucket(bucket, key, filename, ttl)
}

// PresignGetWithFilenameInBucket signs a presigned GET URL against bucket with
// a sanitized attachment download filename when filename is non-empty.
func (c *Client) PresignGetWithFilenameInBucket(bucket, key, filename string, ttl time.Duration) (*SignedPresignedURL, error) {
	return c.PresignGetWithOptions(key, PresignGetOptions{
		Bucket:   bucket,
		Filename: filename,
		TTL:      ttl,
	})
}

// PresignGetWithOptions signs a presigned GET URL using PresignGetOptions
// (supporting bucket override, sanitized attachment Filename or explicit
// ResponseContentDisposition, optional ResponseContentType, and clamped TTL).
func (c *Client) PresignGetWithOptions(key string, opts PresignGetOptions) (*SignedPresignedURL, error) {
	if err := c.ensureReady(); err != nil {
		return nil, err
	}
	bucket := strings.TrimSpace(opts.Bucket)
	if bucket == "" {
		var err error
		bucket, err = c.cfg.ValidatedBucket()
		if err != nil {
			return nil, err
		}
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = c.cfg.EffectiveGetTTL()
	} else if maxTTL := time.Duration(MaxPresignGetTTLSeconds) * time.Second; ttl > maxTTL {
		ttl = maxTTL
	}
	opts.Bucket = bucket
	opts.TTL = ttl
	return SignPresignedGetWithOptionsAt(c.cfg, bucket, key, opts, time.Now().UTC())
}

// HeadObject performs a SigV4 header-signed HEAD request to check existence,
// content-length, content-type, and ETag. Returns (&ObjectMeta{Exists: false}, nil)
// on 404.
func (c *Client) HeadObject(ctx context.Context, key string) (*ObjectMeta, error) {
	bucket, err := c.primaryBucket()
	if err != nil {
		return nil, err
	}
	return c.HeadObjectInBucket(ctx, bucket, key)
}

// HeadObjectInBucket performs a SigV4 HEAD request against bucket.
func (c *Client) HeadObjectInBucket(ctx context.Context, bucket, key string) (*ObjectMeta, error) {
	if err := c.ensureReady(); err != nil {
		return nil, err
	}
	validBucket, err := validateBucketName(bucket, "bucket")
	if err != nil {
		return nil, err
	}
	signed, err := SignHeaderHeadAt(c.cfg, validBucket, key, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	opCtx, cancel := c.withOperationTimeout(ctx)
	defer cancel()

	req, err := http.NewRequestWithContext(opCtx, http.MethodHead, signed.URL, nil)
	if err != nil {
		return nil, err
	}
	applyEmptyBodySigHeaders(req, signed)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, transportError(err, "HEAD")
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return &ObjectMeta{Bucket: validBucket, Key: key, Exists: false}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, Error{Code: http.StatusBadGateway, Message: fmt.Sprintf("R2 HEAD failed with HTTP %d", resp.StatusCode)}
	}

	var size int64 = -1
	if cl := strings.TrimSpace(resp.Header.Get("Content-Length")); cl != "" {
		if parsed, err := strconv.ParseInt(cl, 10, 64); err == nil {
			size = parsed
		}
	}
	return &ObjectMeta{
		Bucket:       validBucket,
		Key:          key,
		Exists:       true,
		Size:         size,
		ContentType:  strings.TrimSpace(resp.Header.Get("Content-Type")),
		ETag:         strings.TrimSpace(resp.Header.Get("ETag")),
		LastModified: strings.TrimSpace(resp.Header.Get("Last-Modified")),
		CacheControl: strings.TrimSpace(resp.Header.Get("Cache-Control")),
	}, nil
}

// VerifyObject executes a HEAD check and verifies that the remote object exists,
// matches expectedSize (when > 0), and matches expectedContentType (when non-empty,
// comparing media type case-insensitively before ';').
func (c *Client) VerifyObject(ctx context.Context, key string, expectedSize int64, expectedContentType string) (*ObjectMeta, error) {
	meta, err := c.HeadObject(ctx, key)
	if err != nil {
		return nil, err
	}
	if !meta.Exists {
		return nil, ErrObjectNotFound
	}
	if expectedSize > 0 && meta.Size != expectedSize {
		return meta, Error{
			Code:    http.StatusConflict,
			Message: fmt.Sprintf("uploaded object size (%d bytes) does not match expected (%d bytes)", meta.Size, expectedSize),
		}
	}
	if wantCT := baseMediaType(expectedContentType); wantCT != "" {
		gotCT := baseMediaType(meta.ContentType)
		if gotCT != wantCT {
			return meta, Error{
				Code:    http.StatusConflict,
				Message: fmt.Sprintf("uploaded object content-type (%q) does not match expected (%q)", meta.ContentType, expectedContentType),
			}
		}
	}
	return meta, nil
}

// PutObject performs a server-side SigV4 header-signed PUT upload of body to the
// primary bucket.
func (c *Client) PutObject(ctx context.Context, key string, body []byte, contentType, cacheControl string) (*PutObjectResult, error) {
	bucket, err := c.primaryBucket()
	if err != nil {
		return nil, err
	}
	return c.PutObjectInBucket(ctx, bucket, key, body, contentType, cacheControl)
}

// PutObjectInBucket performs a server-side SigV4 header-signed PUT upload into bucket.
func (c *Client) PutObjectInBucket(ctx context.Context, bucket, key string, body []byte, contentType, cacheControl string) (*PutObjectResult, error) {
	if err := c.ensureReady(); err != nil {
		return nil, err
	}
	validBucket, err := validateBucketName(bucket, "bucket")
	if err != nil {
		return nil, err
	}
	if err := c.checkPublicActiveContentType(validBucket, contentType); err != nil {
		return nil, err
	}
	sizeBytes := uint64(len(body))
	if sizeBytes > c.cfg.MaxFileBytes {
		return nil, Error{
			Code:    http.StatusRequestEntityTooLarge,
			Message: fmt.Sprintf("file size %d exceeds maximum %d bytes", sizeBytes, c.cfg.MaxFileBytes),
		}
	}

	signed, err := SignHeaderPutAt(c.cfg, validBucket, key, body, contentType, cacheControl, time.Now().UTC())
	if err != nil {
		return nil, err
	}

	opCtx, cancel := c.withOperationTimeout(ctx)
	defer cancel()

	req, err := http.NewRequestWithContext(opCtx, http.MethodPut, signed.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(len(body))
	signed.ApplyHeaders(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, transportError(err, "PUT")
	}
	defer resp.Body.Close()
	if _, copyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); copyErr != nil {
		if errors.Is(copyErr, context.Canceled) || errors.Is(copyErr, context.DeadlineExceeded) {
			return nil, transportError(copyErr, "PUT")
		}
		if err := opCtx.Err(); err != nil {
			return nil, transportError(err, "PUT")
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, Error{Code: http.StatusBadGateway, Message: fmt.Sprintf("R2 PUT failed with HTTP %d", resp.StatusCode)}
	}

	var publicURL string
	if primary, err := c.cfg.ValidatedBucket(); err == nil && validBucket == primary {
		publicURL = c.PublicURL(key)
	}

	return &PutObjectResult{
		Bucket:      validBucket,
		Key:         key,
		ContentType: signed.ContentType,
		SizeBytes:   sizeBytes,
		ETag:        strings.TrimSpace(resp.Header.Get("ETag")),
		PublicURL:   publicURL,
	}, nil
}

// DeleteObject performs a SigV4 header-signed DELETE against the primary bucket.
// Accepts HTTP 200 or 204; rejects 404 (NoSuchBucket / misrouted endpoint).
func (c *Client) DeleteObject(ctx context.Context, key string) error {
	bucket, err := c.primaryBucket()
	if err != nil {
		return err
	}
	return c.DeleteObjectInBucket(ctx, bucket, key)
}

// DeleteObjectInBucket performs a SigV4 header-signed DELETE against bucket.
func (c *Client) DeleteObjectInBucket(ctx context.Context, bucket, key string) error {
	if err := c.ensureReady(); err != nil {
		return err
	}
	signed, err := SignHeaderDeleteAt(c.cfg, bucket, key, time.Now().UTC())
	if err != nil {
		return err
	}
	opCtx, cancel := c.withOperationTimeout(ctx)
	defer cancel()

	req, err := http.NewRequestWithContext(opCtx, http.MethodDelete, signed.URL, nil)
	if err != nil {
		return err
	}
	applyEmptyBodySigHeaders(req, signed)

	resp, err := c.http.Do(req)
	if err != nil {
		return transportError(err, "DELETE")
	}
	defer resp.Body.Close()
	if _, copyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); copyErr != nil {
		if errors.Is(copyErr, context.Canceled) || errors.Is(copyErr, context.DeadlineExceeded) {
			return transportError(copyErr, "DELETE")
		}
		if err := opCtx.Err(); err != nil {
			return transportError(err, "DELETE")
		}
	}

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return Error{Code: http.StatusBadGateway, Message: fmt.Sprintf("R2 DELETE failed with HTTP %d", resp.StatusCode)}
}

// GetObject opens a SigV4 header-signed streaming GET against bucket (or the
// primary bucket when bucket is empty), forwarding optional Range / If-None-Match
// headers.
func (c *Client) GetObject(ctx context.Context, bucket, key, rangeHeader, ifNoneMatch string) (*ObjectStream, error) {
	return c.openObject(ctx, http.MethodGet, bucket, key, rangeHeader, ifNoneMatch)
}

func (c *Client) openObject(ctx context.Context, method, bucket, key, rangeHeader, ifNoneMatch string) (*ObjectStream, error) {
	if err := c.ensureReady(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(bucket) == "" {
		var err error
		bucket, err = c.cfg.ValidatedBucket()
		if err != nil {
			return nil, err
		}
	}
	var (
		signed *SignedHeaderRequest
		err    error
	)
	if method == http.MethodHead {
		signed, err = SignHeaderHeadAt(c.cfg, bucket, key, time.Now().UTC())
	} else {
		method = http.MethodGet
		signed, err = SignHeaderGetAt(c.cfg, bucket, key, time.Now().UTC())
	}
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, signed.URL, nil)
	if err != nil {
		return nil, err
	}
	applyEmptyBodySigHeaders(req, signed)
	req.Header.Set("Accept-Encoding", "identity")
	if method == http.MethodGet && rangeHeader != "" {
		req.Header.Set("Range", rangeHeader)
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, transportError(err, method)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, ErrObjectNotFound
	}
	if resp.StatusCode != http.StatusOK &&
		resp.StatusCode != http.StatusPartialContent &&
		resp.StatusCode != http.StatusNotModified &&
		resp.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		resp.Body.Close()
		return nil, Error{Code: http.StatusBadGateway, Message: fmt.Sprintf("R2 %s failed with HTTP %d", method, resp.StatusCode)}
	}

	return &ObjectStream{
		StatusCode:      resp.StatusCode,
		ContentType:     resp.Header.Get("Content-Type"),
		ContentEncoding: resp.Header.Get("Content-Encoding"),
		ContentLength:   resp.ContentLength,
		ETag:            resp.Header.Get("ETag"),
		LastModified:    resp.Header.Get("Last-Modified"),
		CacheControl:    resp.Header.Get("Cache-Control"),
		ContentRange:    resp.Header.Get("Content-Range"),
		AcceptRanges:    resp.Header.Get("Accept-Ranges"),
		Body:            resp.Body,
	}, nil
}

// StreamPrivateProxy streams a private object directly from R2/S3 to w without
// buffering the object in memory, preserving Range, 304 Not Modified, 416 Range Not
// Satisfiable, ETag, and safe security headers (`X-Content-Type-Options: nosniff`,
// `Content-Security-Policy: sandbox`).
func (c *Client) StreamPrivateProxy(ctx context.Context, w http.ResponseWriter, r *http.Request, key string, opts ProxyOptions) error {
	if !c.cfg.Enabled {
		http.Error(w, ErrDisabled.Message, ErrDisabled.Code)
		return ErrDisabled
	}

	bucket := strings.TrimSpace(opts.Bucket)
	if bucket == "" {
		resolved, err := c.ResolveBucket(VisibilityPrivate)
		if err != nil {
			var r2err Error
			if errors.As(err, &r2err) {
				http.Error(w, r2err.Message, r2err.Code)
			} else {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			}
			return err
		}
		bucket = resolved
	}

	method := http.MethodGet
	rangeHeader := r.Header.Get("Range")
	if r.Method == http.MethodHead {
		method = http.MethodHead
		rangeHeader = ""
	} else if r.Header.Get("If-Range") != "" {
		// Conservatively ignore Range when If-Range is supplied so a changed object
		// cannot produce a corrupted partial resume.
		rangeHeader = ""
	}

	stream, err := c.openObject(ctx, method, bucket, key, rangeHeader, r.Header.Get("If-None-Match"))
	if err != nil {
		if errors.Is(err, ErrObjectNotFound) {
			http.Error(w, "Not Found", http.StatusNotFound)
			return err
		}
		var r2err Error
		if errors.As(err, &r2err) {
			if r2err.Code == http.StatusBadGateway {
				http.Error(w, "Bad Gateway", http.StatusBadGateway)
			} else {
				http.Error(w, r2err.Message, r2err.Code)
			}
			return err
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return err
	}
	defer stream.Body.Close()

	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox")

	if stream.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		if stream.ContentRange != "" {
			h.Set("Content-Range", stream.ContentRange)
		}
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return nil
	}

	if stream.ContentType != "" {
		h.Set("Content-Type", stream.ContentType)
	}
	if stream.ContentEncoding != "" {
		h.Set("Content-Encoding", stream.ContentEncoding)
	}
	if stream.ETag != "" {
		h.Set("ETag", stream.ETag)
	}
	if stream.LastModified != "" {
		h.Set("Last-Modified", stream.LastModified)
	}
	if stream.AcceptRanges != "" {
		h.Set("Accept-Ranges", stream.AcceptRanges)
	}
	if stream.ContentRange != "" {
		h.Set("Content-Range", stream.ContentRange)
	}
	if opts.CacheControl != "" {
		h.Set("Cache-Control", opts.CacheControl)
	} else {
		// Never inherit upstream public Cache-Control metadata on authenticated private proxy routes.
		h.Set("Cache-Control", "private, max-age=3600")
	}

	disp := opts.ContentDisposition
	if opts.ForceAttachmentForActive && IsActiveContentType(stream.ContentType) {
		disp = "attachment"
	}
	if disp != "" {
		h.Set("Content-Disposition", disp)
	}
	if stream.ContentLength >= 0 && stream.StatusCode != http.StatusNotModified {
		h.Set("Content-Length", strconv.FormatInt(stream.ContentLength, 10))
	}

	w.WriteHeader(stream.StatusCode)
	if r.Method == http.MethodHead || stream.StatusCode == http.StatusNotModified {
		return nil
	}
	if _, copyErr := io.Copy(w, stream.Body); copyErr != nil {
		return &StreamCopyError{Err: copyErr}
	}
	return nil
}

// ServePrivate adapts StreamPrivateProxy into a Laravel *web.Response.
// Mid-stream copy failures after headers are committed abort the HTTP response via
// http.ErrAbortHandler so clients do not observe a truncated transfer as complete.
func (c *Client) ServePrivate(r *web.Request, key string, opts ProxyOptions) *web.Response {
	return web.WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, hr *http.Request) {
		if err := c.StreamPrivateProxy(hr.Context(), w, hr, key, opts); err != nil {
			var copyErr *StreamCopyError
			if errors.As(err, &copyErr) {
				panic(http.ErrAbortHandler)
			}
		}
	}))(r)
}

func (c *Client) ensureReady() error {
	if !c.cfg.Enabled {
		return ErrDisabled
	}
	return c.cfg.ValidateReady()
}

func (c *Client) checkPublicActiveContentType(bucket, contentType string) error {
	if c.cfg.AllowActivePublicTypes || !IsActiveContentType(contentType) {
		return nil
	}
	primary, err := c.cfg.ValidatedBucket()
	if err != nil {
		return err
	}
	privateBucket, _ := c.cfg.ValidatedPrivateBucket()
	// Primary bucket is treated as public unless explicitly distinct private bucket is targeted.
	if bucket == primary && (privateBucket == "" || bucket != privateBucket) {
		return Error{
			Code:    http.StatusUnsupportedMediaType,
			Message: fmt.Sprintf("active content_type %q is not allowed in the public bucket", contentType),
		}
	}
	return nil
}

func applyEmptyBodySigHeaders(req *http.Request, signed *SignedHeaderRequest) {
	signed.ApplyHeaders(req)
}

func baseMediaType(ct string) string {
	base, _, _ := strings.Cut(ct, ";")
	return strings.ToLower(strings.TrimSpace(base))
}

// ExtensionForContentType maps common MIME types to lowercase extensions.
func ExtensionForContentType(contentType string) string {
	switch baseMediaType(contentType) {
	case "image/png":
		return "png"
	case "image/jpeg":
		return "jpg"
	case "image/webp":
		return "webp"
	case "image/gif":
		return "gif"
	case "image/avif":
		return "avif"
	case "image/svg+xml":
		return "svg"
	case "application/pdf":
		return "pdf"
	case "video/mp4":
		return "mp4"
	case "video/webm":
		return "webm"
	case "audio/mpeg":
		return "mp3"
	case "audio/wav":
		return "wav"
	case "audio/ogg":
		return "ogg"
	case "audio/webm":
		return "webm"
	case "text/plain":
		return "txt"
	case "application/json":
		return "json"
	default:
		return "bin"
	}
}
