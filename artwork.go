package r2uploads

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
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
	if len(data) <= MaxStillArtworkSize && isValidStillWebP(data) {
		return ArtworkWebP, true
	}
	return "", false
}

// isValidStillWebP validates a WebP RIFF container and rejects animated WebP files
// (VP8X animation flag or ANIM/ANMF chunks) as well as malformed/truncated containers.
func isValidStillWebP(data []byte) bool {
	if len(data) < 20 || !bytes.Equal(data[:4], []byte("RIFF")) || !bytes.Equal(data[8:12], []byte("WEBP")) {
		return false
	}
	riffSize := int(binary.LittleEndian.Uint32(data[4:8]))
	if riffSize < 12 || 8+riffSize > len(data) {
		return false
	}
	limit := 8 + riffSize
	offset := 12
	hasImageBitstream := false

	for offset+8 <= limit {
		fourCC := string(data[offset : offset+4])
		chunkSize := int(binary.LittleEndian.Uint32(data[offset+4 : offset+8]))
		payloadStart := offset + 8
		payloadEnd := payloadStart + chunkSize
		if chunkSize < 0 || payloadEnd > limit {
			return false
		}
		payload := data[payloadStart:payloadEnd]

		switch fourCC {
		case "VP8 ":
			// Lossy keyframe header: 3-byte frame tag (bit 0 == 0 for keyframe) + 0x9d 0x01 0x2a sync code.
			if len(payload) < 10 || (payload[0]&0x01) != 0 || payload[3] != 0x9d || payload[4] != 0x01 || payload[5] != 0x2a {
				return false
			}
			hasImageBitstream = true
		case "VP8L":
			// Lossless signature byte is 0x2f and header is at least 5 bytes.
			if len(payload) < 5 || payload[0] != 0x2f {
				return false
			}
			hasImageBitstream = true
		case "VP8X":
			if len(payload) < 10 {
				return false
			}
			// Bit 1 (0x02) of flags byte indicates animated WebP.
			if (payload[0] & 0x02) != 0 {
				return false
			}
		case "ANIM", "ANMF":
			return false
		}

		next := payloadEnd
		if chunkSize%2 == 1 {
			next++
		}
		if next > limit {
			return false
		}
		offset = next
	}

	return hasImageBitstream && offset == limit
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
