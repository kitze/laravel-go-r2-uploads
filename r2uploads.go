// Package r2uploads provides pure-Go AWS Signature V4 signing and client
// operations for Cloudflare R2 and S3-compatible object storage:
//   - Presigned PUT and GET URLs
//   - Server-side HEAD existence, size, and content-type verification
//   - Server-side DELETE and direct PUT uploads
//   - Private object streaming proxy with Range and conditional ETag support
//   - Sponsor artwork magic-byte validation and content-addressed keys
package r2uploads

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	laravel "go.laravel.com"
)

const (
	MinPresignPutTTLSeconds = 30
	MaxPresignPutTTLSeconds = 3600
	MinPresignGetTTLSeconds = 30
	MaxPresignGetTTLSeconds = 86400
	MaxSinglePutBytes       = 5 * 1024 * 1024 * 1024 // 5 GiB
	DefaultMaxFileBytes     = 10 * 1024 * 1024       // 10 MiB
	DefaultAllowedTypes     = "image/png,image/jpeg,image/webp,image/gif"
	DefaultOperationTimeout = 60 * time.Second
)

// Visibility controls whether an upload targets the public or private bucket.
type Visibility string

const (
	VisibilityPrivate Visibility = "private"
	VisibilityPublic  Visibility = "public"
)

// Config configures the r2uploads package and S3/R2 client.
type Config struct {
	Enabled                bool
	Endpoint               string
	Bucket                 string
	PrivateBucket          string
	Region                 string
	AccessKeyID            string
	SecretAccessKey        string
	SessionToken           string
	PublicBaseURL          string
	PresignPutTTLSeconds   int
	PresignGetTTLSeconds   int
	MaxFileBytes           uint64
	AllowedContentTypes    string
	AllowActivePublicTypes bool
	AllowInsecureEndpoint  bool
	// UseVirtualHostStyle enables S3 virtual-host-style addressing
	// (`https://<bucket>.<endpoint-host>/<key>`) instead of path-style
	// (`https://<endpoint-host>/<bucket>/<key>`). When Endpoint is empty and
	// Region is a concrete AWS region (not "auto"), virtual-host AWS S3
	// (`https://<bucket>.s3.<region>.amazonaws.com/<key>`) is used automatically.
	UseVirtualHostStyle bool
	// OperationTimeout bounds non-streaming HEAD, PUT, and DELETE requests (default 60s).
	// Streaming GET requests are not bounded by this timeout.
	OperationTimeout time.Duration
	HTTPClient       *http.Client
}

// DefaultConfig returns a Config populated with safe defaults.
func DefaultConfig() Config {
	return Config{
		Region:               "auto",
		PresignPutTTLSeconds: 300,
		PresignGetTTLSeconds: 900,
		MaxFileBytes:         DefaultMaxFileBytes,
		AllowedContentTypes:  DefaultAllowedTypes,
	}
}

// EffectivePutTTL returns the clamped presigned PUT TTL (30s..3600s).
func (c Config) EffectivePutTTL() time.Duration {
	secs := c.PresignPutTTLSeconds
	if secs <= 0 {
		secs = 300
	}
	if secs < MinPresignPutTTLSeconds {
		secs = MinPresignPutTTLSeconds
	} else if secs > MaxPresignPutTTLSeconds {
		secs = MaxPresignPutTTLSeconds
	}
	return time.Duration(secs) * time.Second
}

// EffectiveGetTTL returns the clamped presigned GET TTL (30s..86400s).
func (c Config) EffectiveGetTTL() time.Duration {
	secs := c.PresignGetTTLSeconds
	if secs <= 0 {
		secs = 900
	}
	if secs < MinPresignGetTTLSeconds {
		secs = MinPresignGetTTLSeconds
	} else if secs > MaxPresignGetTTLSeconds {
		secs = MaxPresignGetTTLSeconds
	}
	return time.Duration(secs) * time.Second
}

// AllowedMIMETypes parses AllowedContentTypes into normalized lowercase types.
func (c Config) AllowedMIMETypes() []string {
	raw := c.AllowedContentTypes
	if strings.TrimSpace(raw) == "" {
		raw = DefaultAllowedTypes
	}
	seen := make(map[string]struct{})
	var out []string
	for _, item := range strings.Split(raw, ",") {
		mime := strings.ToLower(strings.TrimSpace(item))
		if mime == "" {
			continue
		}
		if _, ok := seen[mime]; !ok {
			seen[mime] = struct{}{}
			out = append(out, mime)
		}
	}
	return out
}

// ValidatedEndpoint parses and validates Config.Endpoint (origin-only HTTPS, or
// loopback HTTP when AllowInsecureEndpoint is true). When Endpoint is empty and
// Bucket + a non-"auto" AWS Region are configured, it resolves the default AWS S3
// virtual-host endpoint `https://<bucket>.s3.<region>.amazonaws.com`.
func (c Config) ValidatedEndpoint() (*url.URL, error) {
	if strings.TrimSpace(c.Endpoint) != "" {
		return validateBaseURL(c.Endpoint, c.AllowInsecureEndpoint, "R2_UPLOADS_ENDPOINT", true)
	}
	bucket, err := c.ValidatedBucket()
	if err != nil {
		return nil, fmt.Errorf("r2uploads: R2_UPLOADS_ENDPOINT must be set (or configure bucket and AWS region for virtual-host S3): %w", err)
	}
	region, err := c.ValidatedRegion()
	if err != nil {
		return nil, err
	}
	u, _, err := c.resolveTarget(bucket, region)
	return u, err
}

func awsVirtualHostBucket(hostLower string) (string, bool) {
	if !strings.HasSuffix(hostLower, ".amazonaws.com") {
		return "", false
	}
	prefix := strings.TrimSuffix(hostLower, ".amazonaws.com")
	if prefix == "s3" || strings.HasPrefix(prefix, "s3.") {
		return "", false
	}
	if idx := strings.LastIndex(prefix, ".s3."); idx > 0 {
		return prefix[:idx], true
	}
	if strings.HasSuffix(prefix, ".s3") {
		bucket := strings.TrimSuffix(prefix, ".s3")
		if bucket != "" {
			return bucket, true
		}
	}
	return "", false
}

// resolveTarget resolves the scheme/host URL and whether virtual-host-style
// canonical URI (`/<key>`) should be used for bucket and region.
func (c Config) resolveTarget(bucket, region string) (*url.URL, bool, error) {
	trimmedEndpoint := strings.TrimSpace(c.Endpoint)
	if trimmedEndpoint == "" {
		if region == "" || region == "auto" {
			return nil, false, fmt.Errorf("r2uploads: R2_UPLOADS_ENDPOINT is required when region is %q (set an AWS region like \"us-east-1\" for virtual-host AWS S3)", region)
		}
		if strings.Contains(bucket, ".") {
			return &url.URL{
				Scheme: "https",
				Host:   fmt.Sprintf("s3.%s.amazonaws.com", region),
			}, false, nil
		}
		return &url.URL{
			Scheme: "https",
			Host:   fmt.Sprintf("%s.s3.%s.amazonaws.com", bucket, region),
		}, true, nil
	}

	parsed, err := validateBaseURL(trimmedEndpoint, c.AllowInsecureEndpoint, "R2_UPLOADS_ENDPOINT", true)
	if err != nil {
		return nil, false, err
	}

	hostLower := strings.ToLower(parsed.Hostname())
	if pinnedBucket, isBucketHost := awsVirtualHostBucket(hostLower); isBucketHost {
		if !strings.EqualFold(pinnedBucket, bucket) {
			return nil, false, fmt.Errorf("r2uploads: endpoint host %q is pinned to bucket %q (cannot sign for %q); leave Endpoint empty or use https://s3.%s.amazonaws.com for multi-bucket virtual-host S3", parsed.Host, pinnedBucket, bucket, region)
		}
		return parsed, true, nil
	}

	if c.UseVirtualHostStyle {
		if net.ParseIP(parsed.Hostname()) != nil {
			return nil, false, fmt.Errorf("r2uploads: UseVirtualHostStyle cannot be used with IP address endpoint %q", parsed.Host)
		}
		u := *parsed
		if !strings.HasPrefix(hostLower, bucket+".") {
			if port := parsed.Port(); port != "" {
				u.Host = bucket + "." + parsed.Hostname() + ":" + port
			} else {
				u.Host = bucket + "." + parsed.Hostname()
			}
		}
		return &u, true, nil
	}

	return parsed, false, nil
}

// ValidatedPublicBaseURL parses and validates the optional PublicBaseURL.
func (c Config) ValidatedPublicBaseURL() (*url.URL, error) {
	if strings.TrimSpace(c.PublicBaseURL) == "" {
		return nil, nil
	}
	return validateBaseURL(c.PublicBaseURL, c.AllowInsecureEndpoint, "R2_UPLOADS_PUBLIC_BASE_URL", false)
}

// ValidatedBucket validates the primary bucket name.
func (c Config) ValidatedBucket() (string, error) {
	return validateBucketName(c.Bucket, "R2_UPLOADS_BUCKET")
}

// ValidatedPrivateBucket validates the optional dedicated private bucket name.
func (c Config) ValidatedPrivateBucket() (string, error) {
	if strings.TrimSpace(c.PrivateBucket) == "" {
		return "", nil
	}
	return validateBucketName(c.PrivateBucket, "R2_UPLOADS_PRIVATE_BUCKET")
}

// ValidatedRegion validates the signing region (default "auto").
func (c Config) ValidatedRegion() (string, error) {
	region := strings.TrimSpace(c.Region)
	if region == "" {
		region = "auto"
	}
	if len(region) > 64 {
		return "", fmt.Errorf("r2uploads: region must be 1..=64 bytes")
	}
	for i := 0; i < len(region); i++ {
		b := region[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
			return "", fmt.Errorf("r2uploads: region must contain only lowercase ASCII letters, digits, or '-'")
		}
	}
	return region, nil
}

// ValidateReady checks that all settings required for signing are valid.
func (c Config) ValidateReady() error {
	bucket, err := c.ValidatedBucket()
	if err != nil {
		return err
	}
	privateBucket, err := c.ValidatedPrivateBucket()
	if err != nil {
		return err
	}
	region, err := c.ValidatedRegion()
	if err != nil {
		return err
	}
	if _, _, err := c.resolveTarget(bucket, region); err != nil {
		return err
	}
	if privateBucket != "" {
		if _, _, err := c.resolveTarget(privateBucket, region); err != nil {
			return err
		}
	}
	if _, err := c.ValidatedPublicBaseURL(); err != nil {
		return err
	}
	ak := strings.TrimSpace(c.AccessKeyID)
	if ak == "" || hasControlOrSpace(ak) {
		return fmt.Errorf("r2uploads: R2_UPLOADS_ACCESS_KEY_ID must be non-empty without whitespace or control chars")
	}
	sk := strings.TrimSpace(c.SecretAccessKey)
	if sk == "" || hasControl(sk) {
		return fmt.Errorf("r2uploads: R2_UPLOADS_SECRET_ACCESS_KEY must be non-empty without control chars")
	}
	if tok := strings.TrimSpace(c.SessionToken); tok != "" && hasControl(tok) {
		return fmt.Errorf("r2uploads: R2_UPLOADS_SESSION_TOKEN must not contain control chars")
	}
	maxBytes := c.MaxFileBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxFileBytes
	}
	if maxBytes > MaxSinglePutBytes {
		return fmt.Errorf("r2uploads: max file bytes exceeds 5 GiB limit")
	}
	return nil
}

// IsActiveContentType reports whether mime is a script-capable content type
// that poses stored-XSS risk if served inline from a public origin.
func IsActiveContentType(mime string) bool {
	base := strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0]))
	switch base {
	case "image/svg+xml",
		"text/html",
		"application/xhtml+xml",
		"application/xml",
		"text/xml",
		"text/xsl",
		"application/xslt+xml",
		"text/javascript",
		"application/javascript",
		"application/x-javascript",
		"application/ecmascript",
		"text/ecmascript":
		return true
	default:
		return false
	}
}

// Package is the Laravel package wrapper registering *Client into an app.
type Package struct {
	configure []func(*Config)
	cfg       Config
	client    *Client
}

// New creates a new r2uploads Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register installs r2uploads into a Laravel application.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	maxFileBytes := env.Int("R2_UPLOADS_MAX_FILE_BYTES", DefaultMaxFileBytes)
	if maxFileBytes <= 0 {
		maxFileBytes = DefaultMaxFileBytes
	}
	cfg := Config{
		Enabled:                env.Bool("R2_UPLOADS_ENABLED", false),
		Endpoint:               firstNonEmpty(env.String("R2_UPLOADS_ENDPOINT", ""), env.String("R2_ENDPOINT", "")),
		Bucket:                 firstNonEmpty(env.String("R2_UPLOADS_BUCKET", ""), env.String("R2_BUCKET", "")),
		PrivateBucket:          env.String("R2_UPLOADS_PRIVATE_BUCKET", ""),
		Region:                 firstNonEmpty(env.String("R2_UPLOADS_REGION", ""), "auto"),
		AccessKeyID:            firstNonEmpty(env.String("R2_UPLOADS_ACCESS_KEY_ID", ""), env.String("R2_ACCESS_KEY_ID", "")),
		SecretAccessKey:        firstNonEmpty(env.String("R2_UPLOADS_SECRET_ACCESS_KEY", ""), env.String("R2_SECRET_ACCESS_KEY", "")),
		SessionToken:           env.String("R2_UPLOADS_SESSION_TOKEN", ""),
		PublicBaseURL:          firstNonEmpty(env.String("R2_UPLOADS_PUBLIC_BASE_URL", ""), env.String("R2_PUBLIC_BASE_URL", "")),
		PresignPutTTLSeconds:   env.Int("R2_UPLOADS_PRESIGN_PUT_TTL_SECS", 300),
		PresignGetTTLSeconds:   env.Int("R2_UPLOADS_PRESIGN_GET_TTL_SECS", 900),
		MaxFileBytes:           uint64(maxFileBytes),
		AllowedContentTypes:    env.String("R2_UPLOADS_ALLOWED_CONTENT_TYPES", DefaultAllowedTypes),
		AllowActivePublicTypes: env.Bool("R2_UPLOADS_ALLOW_ACTIVE_PUBLIC_TYPES", false),
		AllowInsecureEndpoint:  env.Bool("R2_UPLOADS_ALLOW_INSECURE_ENDPOINT", false),
		UseVirtualHostStyle:    env.Bool("R2_UPLOADS_USE_VIRTUAL_HOST_STYLE", false),
	}

	for _, fn := range p.configure {
		fn(&cfg)
	}

	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	p.cfg = cfg
	p.client = client

	app.Services(p)
	app.Services(client)
	return nil
}

// From returns the registered *Client from ctx.
func From(ctx context.Context) *Client {
	return laravel.ServicesOf[*Client](ctx)
}

// Client returns the underlying R2 client.
func (p *Package) Client() *Client { return p.client }

func validateBucketName(raw, name string) (string, error) {
	b := strings.TrimSpace(raw)
	if len(b) < 3 || len(b) > 63 {
		return "", fmt.Errorf("r2uploads: %s must be 3..=63 bytes", name)
	}
	if strings.HasPrefix(b, ".") || strings.HasSuffix(b, ".") ||
		strings.HasPrefix(b, "-") || strings.HasSuffix(b, "-") ||
		strings.Contains(b, "..") {
		return "", fmt.Errorf("r2uploads: %s has invalid bucket name syntax", name)
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return "", fmt.Errorf("r2uploads: %s must contain only lowercase ASCII letters, digits, '-' or '.'", name)
		}
	}
	return b, nil
}

func validateBaseURL(raw string, allowInsecure bool, name string, requireOriginOnly bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControl(trimmed) {
		return nil, fmt.Errorf("r2uploads: %s must be a non-empty URL without control characters", name)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("r2uploads: %s is not a valid URL", name)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return nil, fmt.Errorf("r2uploads: %s must not contain credentials, query, or fragment", name)
	}
	if requireOriginOnly && parsed.Path != "" && parsed.Path != "/" {
		return nil, fmt.Errorf("r2uploads: %s must be origin-only without a path prefix", name)
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	switch parsed.Scheme {
	case "https":
		return parsed, nil
	case "http":
		if allowInsecure && isLoopbackHost(parsed.Hostname()) {
			return parsed, nil
		}
		return nil, fmt.Errorf("r2uploads: %s must use https:// (http:// only allowed on loopback with AllowInsecureEndpoint)", name)
	default:
		return nil, fmt.Errorf("r2uploads: %s has unsupported scheme %q", name, parsed.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLoopback()
	}
	if parsed := net.ParseIP(host); parsed != nil {
		return parsed.IsLoopback()
	}
	return false
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7F {
			return true
		}
	}
	return false
}

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7F {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
