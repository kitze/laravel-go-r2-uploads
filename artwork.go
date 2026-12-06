package r2uploads

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// MaxArtworkSize is the 10 MiB limit for animated/still GIF artwork.
	MaxArtworkSize = 10 * 1024 * 1024
	// MaxStillArtworkSize is the 1 MiB limit for still WebP artwork.
	MaxStillArtworkSize = 1024 * 1024
	// ArtworkCacheControl is applied to content-addressed immutable artwork.
	ArtworkCacheControl = "public, max-age=31536000, immutable"
)

// ArtworkFormat identifies validated sponsor artwork formats.
type ArtworkFormat string

const (
	ArtworkWebP ArtworkFormat = "webp"
	ArtworkGIF  ArtworkFormat = "gif"
)

// Extension returns "webp" or "gif".
func (f ArtworkFormat) Extension() string { return string(f) }

// ContentType returns "image/webp" or "image/gif".
func (f ArtworkFormat) ContentType() string {
	if f == ArtworkGIF {
		return "image/gif"
	}
	return "image/webp"
}

// DetectArtworkFormat validates WebP or GIF magic bytes and size limits.
func DetectArtworkFormat(data []byte) (ArtworkFormat, bool) {
	if len(data) < 12 || len(data) > MaxArtworkSize {
		return "", false
	}
	if len(data) >= 14 &&
		(bytes.Equal(data[:6], []byte("GIF87a")) || bytes.Equal(data[:6], []byte("GIF89a"))) &&
		(data[6] != 0 || data[7] != 0) &&
		(data[8] != 0 || data[9] != 0) &&
		data[len(data)-1] == 0x3b {
		return ArtworkGIF, true
	}
	if len(data) <= MaxStillArtworkSize &&
		bytes.Equal(data[:4], []byte("RIFF")) &&
		bytes.Equal(data[8:12], []byte("WEBP")) {
		return ArtworkWebP, true
	}
	return "", false
}

// SponsorArtworkKey computes `sponsors/<sha256(owner)[:24]>/<sha256(data)>.<ext>`.
func SponsorArtworkKey(owner string, data []byte, format ArtworkFormat) string {
	oh := sha256.Sum256([]byte(owner))
	bh := sha256.Sum256(data)
	return fmt.Sprintf("sponsors/%s/%s.%s", hex.EncodeToString(oh[:])[:24], hex.EncodeToString(bh[:]), format.Extension())
}

// IsSponsorArtworkKey checks `^sponsors/[a-f0-9]{24}/[a-f0-9]{64}\.(webp|gif)$`.
func IsSponsorArtworkKey(key string) bool {
	rest, ok := strings.CutPrefix(key, "sponsors/")
	if !ok {
		return false
	}
	ownerHex, filename, ok := strings.Cut(rest, "/")
	if !ok || len(ownerHex) != 24 || !isLowerHex(ownerHex) {
		return false
	}
	fileHex, ext, ok := strings.Cut(filename, ".")
	if !ok || (ext != "webp" && ext != "gif") {
		return false
	}
	return len(fileHex) == 64 && isLowerHex(fileHex)
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}
