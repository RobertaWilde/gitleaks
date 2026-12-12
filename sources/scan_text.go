package sources

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// ScanEncoding identifies the textual representation selected for scanning.
type ScanEncoding string

const (
	ScanEncodingUTF8          ScanEncoding = "utf-8"
	ScanEncodingUTF16LE       ScanEncoding = "utf-16le"
	ScanEncodingUTF16BE       ScanEncoding = "utf-16be"
	ScanEncodingBinaryStrings ScanEncoding = "binary-strings"
)

const minimumExtractedStringBytes = 4

var (
	utf8BOM    = []byte{0xef, 0xbb, 0xbf}
	utf16LEBOM = []byte{0xff, 0xfe}
	utf16BEBOM = []byte{0xfe, 0xff}
)

// ScanContent is the text view passed to the detection engine.
type ScanContent struct {
	Text     string
	Encoding ScanEncoding
}

// NormalizeScanContent converts raw file bytes into a scan-friendly text
// view. Ordinary UTF-8 text is returned unchanged so existing behavior and
// performance remain stable. Binary content is reduced to printable string
// runs, including UTF-16 strings commonly embedded in executables and
// Windows resources.
func NormalizeScanContent(data []byte) ScanContent {
	if len(data) == 0 {
		return ScanContent{}
	}

	if bytes.HasPrefix(data, utf8BOM) {
		return ScanContent{Text: string(data[len(utf8BOM):]), Encoding: ScanEncodingUTF8}
	}
	if content, ok := decodeUTF16BOM(data); ok {
		return content
	}
	if content, ok := decodePredominantUTF16(data); ok {
		return content
	}
	if utf8.Valid(data) && bytes.IndexByte(data, 0) < 0 {
		return ScanContent{Text: string(data), Encoding: ScanEncodingUTF8}
	}

	return ScanContent{
		Text:     extractBinaryStrings(data),
		Encoding: ScanEncodingBinaryStrings,
	}
}

func decodeUTF16BOM(data []byte) (ScanContent, bool) {
	if bytes.HasPrefix(data, utf16LEBOM) {
		return ScanContent{
			Text:     decodeUTF16Bytes(data[len(utf16LEBOM):], binary.LittleEndian),
			Encoding: ScanEncodingUTF16LE,
		}, true
	}
	if bytes.HasPrefix(data, utf16BEBOM) {
		return ScanContent{
			Text:     decodeUTF16Bytes(data[len(utf16BEBOM):], binary.BigEndian),
			Encoding: ScanEncodingUTF16BE,
		}, true
	}
	return ScanContent{}, false
}

func decodePredominantUTF16(data []byte) (ScanContent, bool) {
	zeroBytes := bytes.Count(data, []byte{0})
	if zeroBytes*4 < len(data) {
		return ScanContent{}, false
	}

	candidates := []struct {
		endian   binary.ByteOrder
		encoding ScanEncoding
	}{
		{binary.LittleEndian, ScanEncodingUTF16LE},
		{binary.BigEndian, ScanEncodingUTF16BE},
	}

	for _, candidate := range candidates {
		text := decodeUTF16Bytes(data, candidate.endian)
		if isMostlyPrintableText(text) && containsASCIIAlphanumeric(text) {
			return ScanContent{Text: text, Encoding: candidate.encoding}, true
		}
	}
	return ScanContent{}, false
}

func decodeUTF16Bytes(data []byte, endian binary.ByteOrder) string {
	units := make([]uint16, 0, len(data)/2)
	for offset := 0; offset+1 < len(data); offset += 2 {
		units = append(units, endian.Uint16(data[offset:offset+2]))
	}
	return string(utf16.Decode(units))
}

func isMostlyPrintableText(text string) bool {
	if len(text) < minimumExtractedStringBytes {
		return false
	}

	totalRunes := 0
	validRunes := 0
	for _, r := range text {
		totalRunes++
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsPrint(r) {
			validRunes++
		}
	}
	return totalRunes > 0 && validRunes*100 >= totalRunes*90
}

func containsASCIIAlphanumeric(text string) bool {
	for _, r := range text {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return true
		}
	}
	return false
}

func extractBinaryStrings(data []byte) string {
	var builder strings.Builder
	extractPrintableRuns(data, &builder)
	if bytes.IndexByte(data, 0) >= 0 {
		extractUTF16Runs(data, binary.LittleEndian, &builder)
		extractUTF16Runs(data, binary.BigEndian, &builder)
	}
	return builder.String()
}

func extractPrintableRuns(data []byte, builder *strings.Builder) {
	for offset := 0; offset < len(data); {
		start := offset
		hasASCIIAlphanumeric := false

		for offset < len(data) {
			b := data[offset]
			if b < utf8.RuneSelf {
				if !isScanASCIIByte(b) {
					break
				}
				if isASCIIAlphanumericByte(b) {
					hasASCIIAlphanumeric = true
				}
				offset++
				continue
			}

			r, size := utf8.DecodeRune(data[offset:])
			if r == utf8.RuneError || size == 1 || !unicode.IsPrint(r) {
				break
			}
			offset += size
		}

		appendExtractedRun(builder, data[start:offset], hasASCIIAlphanumeric)
		if offset == start {
			offset++
		}
	}
}

func extractUTF16Runs(data []byte, endian binary.ByteOrder, builder *strings.Builder) {
	for offset := 0; offset+1 < len(data); {
		start := offset
		var runes []rune
		hasASCIIAlphanumeric := false

		for offset+1 < len(data) {
			unit := endian.Uint16(data[offset:])
			r, size := decodeUTF16Rune(data, offset, endian, unit)
			if r == utf8.RuneError || !isScanRune(r) {
				break
			}
			if r < utf8.RuneSelf && isASCIIAlphanumericByte(byte(r)) {
				hasASCIIAlphanumeric = true
			}
			runes = append(runes, r)
			offset += size
		}

		if len(runes) >= minimumExtractedStringBytes && hasASCIIAlphanumeric {
			builder.WriteString(string(runes))
			builder.WriteByte('\n')
		}
		if offset == start {
			offset += 2
		}
	}
}

func decodeUTF16Rune(data []byte, offset int, endian binary.ByteOrder, unit uint16) (rune, int) {
	if utf16.IsSurrogate(rune(unit)) && offset+3 < len(data) {
		nextUnit := endian.Uint16(data[offset+2:])
		if combined := utf16.DecodeRune(rune(unit), rune(nextUnit)); combined != utf8.RuneError {
			return combined, 4
		}
		return utf8.RuneError, 2
	}
	return rune(unit), 2
}

func isScanASCIIByte(b byte) bool {
	return b == '\t' || b == '\n' || b == '\r' || (b >= 0x20 && b <= 0x7e)
}

func isASCIIAlphanumericByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isScanRune(r rune) bool {
	return r == '\t' || r == '\n' || r == '\r' || unicode.IsPrint(r)
}

func appendExtractedRun(builder *strings.Builder, run []byte, hasASCIIAlphanumeric bool) {
	if len(run) < minimumExtractedStringBytes || !hasASCIIAlphanumeric {
		return
	}
	builder.Write(run)
	builder.WriteByte('\n')
}
