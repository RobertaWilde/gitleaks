package sources

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/require"
)

const binaryTestSecret = "AKIAIOSFODNN7EXAMPLE"

func TestNormalizeScanContentUTF8Languages(t *testing.T) {
	contents := map[string]string{
		"english":  `password = "Kq7mP2vX9nR4tL8wY3bH"`,
		"japanese": "パスワード = \"Kq7mP2vX9nR4tL8wY3bH\"",
		"korean":   "비밀번호 = \"Kq7mP2vX9nR4tL8wY3bH\"",
		"chinese":  "密码 = \"Kq7mP2vX9nR4tL8wY3bH\"",
		"russian":  "пароль = \"Kq7mP2vX9nR4tL8wY3bH\"",
		"arabic":   "كلمة المرور = \"Kq7mP2vX9nR4tL8wY3bH\"",
	}

	for name, content := range contents {
		t.Run(name, func(t *testing.T) {
			result := NormalizeScanContent([]byte(content))
			require.Equal(t, ScanEncodingUTF8, result.Encoding)
			require.Equal(t, content, result.Text)
		})
	}
}

func TestNormalizeScanContentUTF8BOM(t *testing.T) {
	content := "密码 = \"Kq7mP2vX9nR4tL8wY3bH\""
	result := NormalizeScanContent(append(append([]byte{}, utf8BOM...), []byte(content)...))
	require.Equal(t, ScanEncodingUTF8, result.Encoding)
	require.Equal(t, content, result.Text)
}

func TestNormalizeScanContentUTF16BOM(t *testing.T) {
	content := "パスワード = \"AKIAIOSFODNN7EXAMPLE\""
	encoded := encodeUTF16(t, content, binary.LittleEndian)
	data := append(append([]byte{}, utf16LEBOM...), encoded...)

	result := NormalizeScanContent(data)
	require.Equal(t, ScanEncodingUTF16LE, result.Encoding)
	require.Equal(t, content, result.Text)
	require.Contains(t, result.Text, binaryTestSecret)
}

func TestNormalizeScanContentBareUTF16BE(t *testing.T) {
	content := "비밀번호: AKIAIOSFODNN7EXAMPLE"
	data := encodeUTF16(t, content, binary.BigEndian)

	result := NormalizeScanContent(data)
	require.Equal(t, ScanEncodingUTF16BE, result.Encoding)
	require.Equal(t, content, result.Text)
}

func TestNormalizeScanContentEmbeddedBinaryStrings(t *testing.T) {
	data := []byte{
		0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	data = append(data, []byte("/opt/app/config")...)
	data = append(data, 0x00)
	data = append(data, []byte(binaryTestSecret)...)
	data = append(data, 0x00, 0x01, 0x02, 0xff, 0xfe, 0x00, 0x00)

	result := NormalizeScanContent(data)
	require.Equal(t, ScanEncodingBinaryStrings, result.Encoding)
	require.Contains(t, result.Text, binaryTestSecret)
	require.Contains(t, result.Text, "/opt/app/config")
}

func TestNormalizeScanContentEmbeddedUTF16String(t *testing.T) {
	prefix := make([]byte, 16)
	prefix[7] = 0x00
	content := "password=" + binaryTestSecret
	data := append(prefix, encodeUTF16(t, content, binary.LittleEndian)...)

	result := NormalizeScanContent(data)
	require.Equal(t, ScanEncodingBinaryStrings, result.Encoding)
	require.Contains(t, result.Text, content)
}

func TestFileFragmentsScansBinaryContent(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "credential.dat")
	data := append([]byte("\x7fELF\x02\x01\x01\x00"), make([]byte, 16)...)
	data = append(data, []byte("build-metadata\x00")...)
	data = append(data, []byte(binaryTestSecret)...)
	data = append(data, 0x00)
	require.NoError(t, os.WriteFile(path, data, 0o600))

	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()

	source := &File{
		Content: file,
		Path:    path,
		Buffer:  make([]byte, 64),
	}

	var fragments []Fragment
	err = source.Fragments(context.Background(), func(fragment Fragment, callbackErr error) error {
		require.NoError(t, callbackErr)
		fragments = append(fragments, fragment)
		return nil
	})
	require.NoError(t, err)
	require.NotEmpty(t, fragments)

	var scanned strings.Builder
	for _, fragment := range fragments {
		scanned.WriteString(fragment.Raw)
	}
	require.Contains(t, scanned.String(), binaryTestSecret)
}

func encodeUTF16(t *testing.T, content string, endian binary.ByteOrder) []byte {
	t.Helper()
	units := utf16.Encode([]rune(content))
	data := make([]byte, len(units)*2)
	for index, unit := range units {
		endian.PutUint16(data[index*2:], unit)
	}
	return data
}
