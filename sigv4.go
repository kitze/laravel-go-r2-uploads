package r2uploads

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	AWSAlgorithm           = "AWS4-HMAC-SHA256"
	AWSService             = "s3"
	AWSTerminator          = "aws4_request"
	UnsignedPayload        = "UNSIGNED-PAYLOAD"
	EmptyPayloadSHA256     = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	MaxSigV4ExpiresSeconds = 604800 // 7 days
	MaxObjectKeyBytes      = 1024
)

// SignedPresignedURL holds a query-string SigV4 presigned URL and required headers.
type SignedPresignedURL struct {
	URL              string
	RequiredHeaders  map[string]string
	SignedHeaders    string
	CanonicalRequest string
	Signature        string
}

// String redacts signed query parameters and signature.
func (s SignedPresignedURL) String() string {
	return fmt.Sprintf("SignedPresignedURL{URL:%q, SignedHeaders:%q, Signature:[REDACTED]}", RedactPresignedURL(s.URL), s.SignedHeaders)
}

// SignedHeaderRequest holds header-based SigV4 values for empty-body HEAD/GET/DELETE requests.
type SignedHeaderRequest struct {
	URL              string
	Host             string
	AmzDate          string
	ContentSHA256    string
	SecurityToken    string
	SignedHeaders    string
	Authorization    string
	CanonicalRequest string
	Signature        string
}

// String redacts authorization and signature.
func (s SignedHeaderRequest) String() string {
	return fmt.Sprintf("SignedHeaderRequest{URL:%q, Host:%q, AmzDate:%q, Authorization:[REDACTED]}", RedactPresignedURL(s.URL), s.Host, s.AmzDate)
}

// ApplyHeaders sets all SigV4 authorization headers onto req.
func (s *SignedHeaderRequest) ApplyHeaders(req *http.Request) {
	if s == nil || req == nil {
		return
	}
	req.Header.Set("X-Amz-Date", s.AmzDate)
	req.Header.Set("X-Amz-Content-Sha256", s.ContentSHA256)
	req.Header.Set("Authorization", s.Authorization)
	if s.SecurityToken != "" {
		req.Header.Set("X-Amz-Security-Token", s.SecurityToken)
	}
}

// SignedPutRequest holds header-based SigV4 values for a server-side PUT upload.
type SignedPutRequest struct {
	URL              string
	Host             string
	AmzDate          string
	ContentSHA256    string
	ContentType      string
	CacheControl     string
	SecurityToken    string
	SignedHeaders    string
	Authorization    string
	CanonicalRequest string
	Signature        string
}

// String redacts authorization and signature.
func (s SignedPutRequest) String() string {
	return fmt.Sprintf("SignedPutRequest{URL:%q, Host:%q, ContentType:%q, Authorization:[REDACTED]}", RedactPresignedURL(s.URL), s.Host, s.ContentType)
}

// ApplyHeaders sets all SigV4 PUT authorization and content headers onto req.
func (s *SignedPutRequest) ApplyHeaders(req *http.Request) {
	if s == nil || req == nil {
		return
	}
	req.Header.Set("Content-Type", s.ContentType)
	req.Header.Set("X-Amz-Date", s.AmzDate)
	req.Header.Set("X-Amz-Content-Sha256", s.ContentSHA256)
	req.Header.Set("Authorization", s.Authorization)
	if s.CacheControl != "" {
		req.Header.Set("Cache-Control", s.CacheControl)
	}
	if s.SecurityToken != "" {
		req.Header.Set("X-Amz-Security-Token", s.SecurityToken)
	}
}

// PresignGetOptions configures optional signed query-string overrides for presigned GET URLs.
type PresignGetOptions struct {
	// Bucket overrides the default primary bucket when non-empty.
	Bucket string
	// Filename builds a sanitized RFC 6266 attachment response-content-disposition
	// (`attachment; filename="..."`, plus `filename*=UTF-8''...` for non-ASCII names).
	// Ignored when ResponseContentDisposition is explicitly provided.
	Filename string
	// ResponseContentDisposition sets an explicit response-content-disposition query value
	// (e.g. `inline` or `attachment; filename="report.pdf"`). Takes precedence over Filename.
	ResponseContentDisposition string
	// ResponseContentType optionally sets the signed response-content-type query override.
	ResponseContentType string
	// TTL overrides the default presigned GET TTL.
	TTL time.Duration
}

// FormatAttachmentDisposition builds a safe RFC 6266 Content-Disposition header
// value (`attachment; filename="..."`, plus `filename*=UTF-8”...` when filename
// contains non-ASCII characters) after stripping directory components, quotes,
// backslashes, semicolons, and control characters.
func FormatAttachmentDisposition(filename string) (string, error) {
	name := strings.TrimSpace(filename)
	if idx := strings.LastIndexAny(name, `/\`); idx >= 0 {
		name = name[idx+1:]
	}
	var cleaned strings.Builder
	cleaned.Grow(len(name))
	hasNonASCII := false
	for _, r := range name {
		if r < 0x20 || r == 0x7F || r == '"' || r == '\\' || r == ';' {
			continue
		}
		if r > 0x7E {
			hasNonASCII = true
		}
		cleaned.WriteRune(r)
	}
	safe := strings.TrimSpace(cleaned.String())
	if safe == "" || safe == "." || safe == ".." {
		return "", fmt.Errorf("r2uploads: filename must contain at least one valid filename character")
	}
	if !hasNonASCII {
		return fmt.Sprintf(`attachment; filename="%s"`, safe), nil
	}

	var asciiFallback strings.Builder
	asciiFallback.Grow(len(safe))
	hasMeaningfulASCII := false
	for _, r := range safe {
		if r >= 0x20 && r <= 0x7E {
			asciiFallback.WriteRune(r)
			if r != ' ' && r != '_' && r != '.' {
				hasMeaningfulASCII = true
			}
		} else {
			asciiFallback.WriteByte('_')
		}
	}
	fallback := strings.TrimSpace(asciiFallback.String())
	if fallback == "" || fallback == "." || fallback == ".." || !hasMeaningfulASCII {
		fallback = "download"
	}
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, fallback, URIEncode(safe, true)), nil
}

// RedactPresignedURL strips the query string from a presigned URL.
func RedactPresignedURL(raw string) string {
	if base, _, found := strings.Cut(raw, "?"); found {
		return base + "?[REDACTED]"
	}
	return raw
}

// URIEncode implements RFC 3986 percent-encoding required by AWS SigV4.
func URIEncode(input string, encodeSlash bool) string {
	const hexChars = "0123456789ABCDEF"
	var out strings.Builder
	out.Grow(len(input))
	for i := 0; i < len(input); i++ {
		b := input[i]
		isUnreserved := (b >= 'A' && b <= 'Z') ||
			(b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') ||
			b == '-' || b == '_' || b == '.' || b == '~'
		if isUnreserved {
			out.WriteByte(b)
		} else if b == '/' && !encodeSlash {
			out.WriteByte('/')
		} else {
			out.WriteByte('%')
			out.WriteByte(hexChars[b>>4])
			out.WriteByte(hexChars[b&0x0F])
		}
	}
	return out.String()
}

// CanonicalizeHeaderValue trims leading/trailing whitespace and collapses
// internal space/tab runs into a single ASCII space per AWS SigV4.
func CanonicalizeHeaderValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	var out strings.Builder
	out.Grow(len(trimmed))
	inSpace := false
	for _, r := range trimmed {
		if r == ' ' || r == '\t' {
			if !inSpace {
				out.WriteByte(' ')
				inSpace = true
			}
		} else {
			out.WriteRune(r)
			inSpace = false
		}
	}
	return out.String()
}

// ValidateObjectKey strictly validates an R2/S3 object key against traversal,
// empty segments, backslashes, NUL bytes, and control characters.
func ValidateObjectKey(key string) error {
	if key == "" || len(key) > MaxObjectKeyBytes {
		return fmt.Errorf("r2uploads: object key must be 1..=%d bytes", MaxObjectKeyBytes)
	}
	if strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return fmt.Errorf("r2uploads: object key must not start or end with '/'")
	}
	if strings.ContainsRune(key, '\\') || hasControl(key) {
		return fmt.Errorf("r2uploads: object key must not contain backslashes or control characters")
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("r2uploads: object key must not contain empty, '.', or '..' segments")
		}
	}
	return nil
}

func canonicalPathStyleURI(endpoint *url.URL, bucket, key string) string {
	var segs []string
	for _, s := range strings.Split(endpoint.Path, "/") {
		if s != "" {
			segs = append(segs, URIEncode(s, true))
		}
	}
	segs = append(segs, URIEncode(bucket, true))
	for _, s := range strings.Split(key, "/") {
		segs = append(segs, URIEncode(s, true))
	}
	return "/" + strings.Join(segs, "/")
}

func canonicalVirtualHostURI(key string) string {
	segs := strings.Split(key, "/")
	for i, s := range segs {
		segs[i] = URIEncode(s, true)
	}
	return "/" + strings.Join(segs, "/")
}

func canonicalURIForTarget(endpoint *url.URL, virtualHost bool, bucket, key string) string {
	if virtualHost {
		return canonicalVirtualHostURI(key)
	}
	return canonicalPathStyleURI(endpoint, bucket, key)
}

func hostHeaderForURL(endpoint *url.URL) string {
	host := strings.ToLower(endpoint.Hostname())
	port := endpoint.Port()
	if port != "" {
		if (endpoint.Scheme == "https" && port == "443") || (endpoint.Scheme == "http" && port == "80") {
			port = ""
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

// SignPresignedPutAt deterministically signs an AWS SigV4 presigned PUT URL
// bound to content-length, content-type, and host.
func SignPresignedPutAt(cfg Config, bucket, key, contentType string, contentLength uint64, ttl time.Duration, now time.Time) (*SignedPresignedURL, error) {
	return signPresignedQueryAt(cfg, bucket, "PUT", key, contentType, contentLength, "", "", ttl, now)
}

// SignPresignedPut signs an AWS SigV4 presigned PUT URL at the current UTC time.
func SignPresignedPut(cfg Config, bucket, key, contentType string, contentLength uint64, ttl time.Duration) (*SignedPresignedURL, error) {
	return SignPresignedPutAt(cfg, bucket, key, contentType, contentLength, ttl, time.Now().UTC())
}

// SignPresignedGetAt deterministically signs an AWS SigV4 presigned GET URL
// with an optional signed response-content-disposition query override.
func SignPresignedGetAt(cfg Config, bucket, key, responseContentDisposition string, ttl time.Duration, now time.Time) (*SignedPresignedURL, error) {
	return signPresignedQueryAt(cfg, bucket, "GET", key, "", 0, responseContentDisposition, "", ttl, now)
}

// SignPresignedGet signs an AWS SigV4 presigned GET URL at the current UTC time.
func SignPresignedGet(cfg Config, bucket, key, responseContentDisposition string, ttl time.Duration) (*SignedPresignedURL, error) {
	return SignPresignedGetAt(cfg, bucket, key, responseContentDisposition, ttl, time.Now().UTC())
}

// SignPresignedGetWithFilenameAt deterministically signs an AWS SigV4 presigned GET URL
// with a sanitized `response-content-disposition=attachment; filename="..."` query override
// when filename is non-empty.
func SignPresignedGetWithFilenameAt(cfg Config, bucket, key, filename string, ttl time.Duration, now time.Time) (*SignedPresignedURL, error) {
	return SignPresignedGetWithOptionsAt(cfg, bucket, key, PresignGetOptions{
		Filename: filename,
		TTL:      ttl,
	}, now)
}

// SignPresignedGetWithFilename signs a presigned GET URL with a download filename at the current UTC time.
func SignPresignedGetWithFilename(cfg Config, bucket, key, filename string, ttl time.Duration) (*SignedPresignedURL, error) {
	return SignPresignedGetWithFilenameAt(cfg, bucket, key, filename, ttl, time.Now().UTC())
}

// SignPresignedGetWithOptionsAt deterministically signs an AWS SigV4 presigned GET URL
// with optional response-content-disposition (or Filename) and response-content-type overrides.
func SignPresignedGetWithOptionsAt(cfg Config, bucket, key string, opts PresignGetOptions, now time.Time) (*SignedPresignedURL, error) {
	if strings.TrimSpace(bucket) == "" {
		bucket = opts.Bucket
	}
	disp := strings.TrimSpace(opts.ResponseContentDisposition)
	if disp == "" && strings.TrimSpace(opts.Filename) != "" {
		var err error
		disp, err = FormatAttachmentDisposition(opts.Filename)
		if err != nil {
			return nil, err
		}
	}
	return signPresignedQueryAt(cfg, bucket, "GET", key, "", 0, disp, opts.ResponseContentType, opts.TTL, now)
}

func signPresignedQueryAt(
	cfg Config,
	bucket, method, key, contentType string,
	contentLength uint64,
	responseContentDisposition string,
	responseContentType string,
	ttl time.Duration,
	now time.Time,
) (*SignedPresignedURL, error) {
	if method != "PUT" && method != "GET" && method != "HEAD" {
		return nil, fmt.Errorf("r2uploads: unsupported presign method %q", method)
	}
	if err := cfg.ValidateReady(); err != nil {
		return nil, err
	}
	bucket, err := validateBucketName(bucket, "bucket")
	if err != nil {
		return nil, err
	}
	if err := ValidateObjectKey(key); err != nil {
		return nil, err
	}
	ttlSecs := int64(ttl / time.Second)
	if ttlSecs < 1 || ttlSecs > MaxSigV4ExpiresSeconds {
		return nil, fmt.Errorf("r2uploads: presign TTL must be between 1 and %d seconds", MaxSigV4ExpiresSeconds)
	}

	region, err := cfg.ValidatedRegion()
	if err != nil {
		return nil, err
	}
	endpoint, virtualHost, err := cfg.resolveTarget(bucket, region)
	if err != nil {
		return nil, err
	}
	accessKeyID := strings.TrimSpace(cfg.AccessKeyID)
	secretAccessKey := strings.TrimSpace(cfg.SecretAccessKey)
	sessionToken := strings.TrimSpace(cfg.SessionToken)

	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	host := hostHeaderForURL(endpoint)
	canonicalURI := canonicalURIForTarget(endpoint, virtualHost, bucket, key)
	credentialScope := fmt.Sprintf("%s/%s/%s/%s", dateStamp, region, AWSService, AWSTerminator)

	headersToSign := map[string]string{
		"host": host,
	}
	requiredHeaders := map[string]string{}

	if method == "PUT" {
		ct := strings.TrimSpace(contentType)
		if ct == "" || hasControl(ct) {
			return nil, fmt.Errorf("r2uploads: PUT presigning requires a valid non-empty content_type")
		}
		if contentLength == 0 {
			return nil, fmt.Errorf("r2uploads: PUT presigning requires a positive content_length")
		}
		canonicalCT := CanonicalizeHeaderValue(ct)
		lenStr := strconv.FormatUint(contentLength, 10)
		headersToSign["content-length"] = lenStr
		headersToSign["content-type"] = canonicalCT
		requiredHeaders["content-length"] = lenStr
		requiredHeaders["content-type"] = canonicalCT
	}

	canonicalHeaders, signedHeaders := buildCanonicalHeaders(headersToSign)
	credential := accessKeyID + "/" + credentialScope

	type kv struct{ k, v string }
	params := []kv{
		{URIEncode("X-Amz-Algorithm", true), URIEncode(AWSAlgorithm, true)},
		{URIEncode("X-Amz-Credential", true), URIEncode(credential, true)},
		{URIEncode("X-Amz-Date", true), URIEncode(amzDate, true)},
		{URIEncode("X-Amz-Expires", true), URIEncode(strconv.FormatInt(ttlSecs, 10), true)},
		{URIEncode("X-Amz-SignedHeaders", true), URIEncode(signedHeaders, true)},
	}
	if sessionToken != "" {
		params = append(params, kv{URIEncode("X-Amz-Security-Token", true), URIEncode(sessionToken, true)})
	}
	if disp := strings.TrimSpace(responseContentDisposition); disp != "" {
		if len(disp) > 1024 || hasControl(disp) {
			return nil, fmt.Errorf("r2uploads: invalid response_content_disposition")
		}
		params = append(params, kv{URIEncode("response-content-disposition", true), URIEncode(disp, true)})
	}
	if rct := strings.TrimSpace(responseContentType); rct != "" {
		if len(rct) > 255 || hasControl(rct) {
			return nil, fmt.Errorf("r2uploads: invalid response_content_type")
		}
		params = append(params, kv{URIEncode("response-content-type", true), URIEncode(rct, true)})
	}

	slices.SortFunc(params, func(a, b kv) int {
		if a.k != b.k {
			return strings.Compare(a.k, b.k)
		}
		return strings.Compare(a.v, b.v)
	})

	queryParts := make([]string, len(params))
	for i, p := range params {
		queryParts[i] = p.k + "=" + p.v
	}
	canonicalQuery := strings.Join(queryParts, "&")

	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		UnsignedPayload,
	}, "\n")

	signature := ComputeSigV4Signature(secretAccessKey, dateStamp, region, amzDate, credentialScope, canonicalRequest)
	signedURL := fmt.Sprintf("%s://%s%s?%s&X-Amz-Signature=%s", endpoint.Scheme, host, canonicalURI, canonicalQuery, signature)

	return &SignedPresignedURL{
		URL:              signedURL,
		RequiredHeaders:  requiredHeaders,
		SignedHeaders:    signedHeaders,
		CanonicalRequest: canonicalRequest,
		Signature:        signature,
	}, nil
}

// SignHeaderHeadAt signs an empty-body HEAD request with AWS SigV4 Authorization header.
func SignHeaderHeadAt(cfg Config, bucket, key string, now time.Time) (*SignedHeaderRequest, error) {
	return signHeaderEmptyBodyAt(cfg, bucket, "HEAD", key, now)
}

// SignHeaderHead signs an empty-body HEAD request at the current UTC time.
func SignHeaderHead(cfg Config, bucket, key string) (*SignedHeaderRequest, error) {
	return SignHeaderHeadAt(cfg, bucket, key, time.Now().UTC())
}

// SignHeaderGetAt signs an empty-body GET request with AWS SigV4 Authorization header.
func SignHeaderGetAt(cfg Config, bucket, key string, now time.Time) (*SignedHeaderRequest, error) {
	return signHeaderEmptyBodyAt(cfg, bucket, "GET", key, now)
}

// SignHeaderGet signs an empty-body GET request at the current UTC time.
func SignHeaderGet(cfg Config, bucket, key string) (*SignedHeaderRequest, error) {
	return SignHeaderGetAt(cfg, bucket, key, time.Now().UTC())
}

// SignHeaderDeleteAt signs an empty-body DELETE request with AWS SigV4 Authorization header.
func SignHeaderDeleteAt(cfg Config, bucket, key string, now time.Time) (*SignedHeaderRequest, error) {
	return signHeaderEmptyBodyAt(cfg, bucket, "DELETE", key, now)
}

// SignHeaderDelete signs an empty-body DELETE request at the current UTC time.
func SignHeaderDelete(cfg Config, bucket, key string) (*SignedHeaderRequest, error) {
	return SignHeaderDeleteAt(cfg, bucket, key, time.Now().UTC())
}

func signHeaderEmptyBodyAt(cfg Config, bucket, method, key string, now time.Time) (*SignedHeaderRequest, error) {
	if err := cfg.ValidateReady(); err != nil {
		return nil, err
	}
	bucket, err := validateBucketName(bucket, "bucket")
	if err != nil {
		return nil, err
	}
	if err := ValidateObjectKey(key); err != nil {
		return nil, err
	}
	region, err := cfg.ValidatedRegion()
	if err != nil {
		return nil, err
	}
	endpoint, virtualHost, err := cfg.resolveTarget(bucket, region)
	if err != nil {
		return nil, err
	}

	accessKeyID := strings.TrimSpace(cfg.AccessKeyID)
	secretAccessKey := strings.TrimSpace(cfg.SecretAccessKey)
	sessionToken := strings.TrimSpace(cfg.SessionToken)

	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	host := hostHeaderForURL(endpoint)
	canonicalURI := canonicalURIForTarget(endpoint, virtualHost, bucket, key)
	credentialScope := fmt.Sprintf("%s/%s/%s/%s", dateStamp, region, AWSService, AWSTerminator)

	headersToSign := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": EmptyPayloadSHA256,
		"x-amz-date":           amzDate,
	}
	if sessionToken != "" {
		headersToSign["x-amz-security-token"] = sessionToken
	}

	canonicalHeaders, signedHeaders := buildCanonicalHeaders(headersToSign)
	canonicalRequest := fmt.Sprintf("%s\n%s\n\n%s\n%s\n%s", method, canonicalURI, canonicalHeaders, signedHeaders, EmptyPayloadSHA256)
	signature := ComputeSigV4Signature(secretAccessKey, dateStamp, region, amzDate, credentialScope, canonicalRequest)
	authorization := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		AWSAlgorithm, accessKeyID, credentialScope, signedHeaders, signature)

	return &SignedHeaderRequest{
		URL:              fmt.Sprintf("%s://%s%s", endpoint.Scheme, host, canonicalURI),
		Host:             host,
		AmzDate:          amzDate,
		ContentSHA256:    EmptyPayloadSHA256,
		SecurityToken:    sessionToken,
		SignedHeaders:    signedHeaders,
		Authorization:    authorization,
		CanonicalRequest: canonicalRequest,
		Signature:        signature,
	}, nil
}

// SignHeaderPut signs a server-side PUT request at the current UTC time.
func SignHeaderPut(cfg Config, bucket, key string, body []byte, contentType, cacheControl string) (*SignedPutRequest, error) {
	return SignHeaderPutAt(cfg, bucket, key, body, contentType, cacheControl, time.Now().UTC())
}

// SignHeaderPutAt signs a server-side PUT request with a concrete byte body
// using AWS SigV4 header authentication.
func SignHeaderPutAt(cfg Config, bucket, key string, body []byte, contentType, cacheControl string, now time.Time) (*SignedPutRequest, error) {
	if err := cfg.ValidateReady(); err != nil {
		return nil, err
	}
	bucket, err := validateBucketName(bucket, "bucket")
	if err != nil {
		return nil, err
	}
	if err := ValidateObjectKey(key); err != nil {
		return nil, err
	}
	if hasControl(contentType) {
		return nil, fmt.Errorf("r2uploads: content_type must not contain control characters")
	}
	ct := strings.TrimSpace(contentType)
	if ct == "" || len(ct) > 128 {
		return nil, fmt.Errorf("r2uploads: content_type must be 1..=128 printable bytes")
	}
	canonicalCT := CanonicalizeHeaderValue(ct)

	var canonicalCC string
	if cacheControl != "" {
		if hasControl(cacheControl) || len(cacheControl) > 256 {
			return nil, fmt.Errorf("r2uploads: cache_control must be <= 256 printable bytes")
		}
		if trimmed := strings.TrimSpace(cacheControl); trimmed != "" {
			canonicalCC = CanonicalizeHeaderValue(trimmed)
		}
	}

	region, err := cfg.ValidatedRegion()
	if err != nil {
		return nil, err
	}
	endpoint, virtualHost, err := cfg.resolveTarget(bucket, region)
	if err != nil {
		return nil, err
	}

	accessKeyID := strings.TrimSpace(cfg.AccessKeyID)
	secretAccessKey := strings.TrimSpace(cfg.SecretAccessKey)
	sessionToken := strings.TrimSpace(cfg.SessionToken)

	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	host := hostHeaderForURL(endpoint)
	canonicalURI := canonicalURIForTarget(endpoint, virtualHost, bucket, key)
	credentialScope := fmt.Sprintf("%s/%s/%s/%s", dateStamp, region, AWSService, AWSTerminator)
	sum := sha256.Sum256(body)
	contentSHA256 := hex.EncodeToString(sum[:])

	headersToSign := map[string]string{
		"content-type":         canonicalCT,
		"host":                 host,
		"x-amz-content-sha256": contentSHA256,
		"x-amz-date":           amzDate,
	}
	if canonicalCC != "" {
		headersToSign["cache-control"] = canonicalCC
	}
	if sessionToken != "" {
		headersToSign["x-amz-security-token"] = sessionToken
	}

	canonicalHeaders, signedHeaders := buildCanonicalHeaders(headersToSign)
	canonicalRequest := fmt.Sprintf("PUT\n%s\n\n%s\n%s\n%s", canonicalURI, canonicalHeaders, signedHeaders, contentSHA256)
	signature := ComputeSigV4Signature(secretAccessKey, dateStamp, region, amzDate, credentialScope, canonicalRequest)
	authorization := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		AWSAlgorithm, accessKeyID, credentialScope, signedHeaders, signature)

	return &SignedPutRequest{
		URL:              fmt.Sprintf("%s://%s%s", endpoint.Scheme, host, canonicalURI),
		Host:             host,
		AmzDate:          amzDate,
		ContentSHA256:    contentSHA256,
		ContentType:      canonicalCT,
		CacheControl:     canonicalCC,
		SecurityToken:    sessionToken,
		SignedHeaders:    signedHeaders,
		Authorization:    authorization,
		CanonicalRequest: canonicalRequest,
		Signature:        signature,
	}, nil
}

// ComputeSigV4Signature computes the lowercase hex AWS4-HMAC-SHA256 signature.
func ComputeSigV4Signature(secretAccessKey, dateStamp, region, amzDate, credentialScope, canonicalRequest string) string {
	crHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := fmt.Sprintf("%s\n%s\n%s\n%s", AWSAlgorithm, amzDate, credentialScope, hex.EncodeToString(crHash[:]))

	kDate := hmacSHA256([]byte("AWS4"+secretAccessKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(AWSService))
	kSigning := hmacSHA256(kService, []byte(AWSTerminator))
	return hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))
}

func buildCanonicalHeaders(headers map[string]string) (canonicalHeaders, signedHeaders string) {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(CanonicalizeHeaderValue(headers[k]))
		b.WriteByte('\n')
	}
	return b.String(), strings.Join(keys, ";")
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}
