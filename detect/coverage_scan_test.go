package detect

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/regexp"
	"github.com/zricethezav/gitleaks/v8/report"
	"github.com/zricethezav/gitleaks/v8/sources"
)

const coverageMultilingualSecret = "Mq8Xz2Kp7Vn4Qw6Rt9Yb"
const coverageBinaryAWSSecret = "AKIAQ7X2K4MP4RTVWWY3"

func TestCoverageScanMultilingualAndBinary(t *testing.T) {
	detector, err := NewDetectorDefaultConfig()
	require.NoError(t, err)

	directory := t.TempDir()
	multilingualContent := strings.Join([]string{
		`パスワード = "` + coverageMultilingualSecret + `"`,
		`密码 = "` + coverageMultilingualSecret + `"`,
		`비밀번호 = "` + coverageMultilingualSecret + `"`,
		`пароль = "` + coverageMultilingualSecret + `"`,
		`كلمة المرور = "` + coverageMultilingualSecret + `"`,
	}, "\n")
	require.NoError(t, os.WriteFile(
		filepath.Join(directory, "localized.txt"),
		[]byte(multilingualContent),
		0o600,
	))

	utf16Content := `パスワード = "` + coverageMultilingualSecret + `"`
	utf16Units := utf16.Encode([]rune(utf16Content))
	utf16Data := make([]byte, 2+len(utf16Units)*2)
	utf16Data[0] = 0xff
	utf16Data[1] = 0xfe
	for index, unit := range utf16Units {
		binary.LittleEndian.PutUint16(utf16Data[2+index*2:], unit)
	}
	require.NoError(t, os.WriteFile(
		filepath.Join(directory, "localized-utf16.txt"),
		utf16Data,
		0o600,
	))

	binaryData := []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00}
	binaryData = append(binaryData, make([]byte, 32)...)
	binaryData = append(binaryData, []byte("AWS_ACCESS_KEY_ID\x00")...)
	binaryData = append(binaryData, []byte(coverageBinaryAWSSecret)...)
	binaryData = append(binaryData, 0x00)
	require.NoError(t, os.WriteFile(
		filepath.Join(directory, "application.dat"),
		binaryData,
		0o600,
	))

	findings, err := detector.DetectSource(context.Background(), &sources.Files{
		Path:   directory,
		Sema:   detector.Sema,
		Config: &detector.Config,
	},
	)
	require.NoError(t, err)

	byRule := make(map[string][]report.Finding)
	for _, finding := range findings {
		byRule[finding.RuleID] = append(byRule[finding.RuleID], finding)
	}

	var multilingualFindings []report.Finding
	multilingualRuleIDs := make(map[string]struct{})
	for _, finding := range findings {
		if strings.HasPrefix(finding.RuleID, "multilingual-") {
			multilingualFindings = append(multilingualFindings, finding)
			multilingualRuleIDs[finding.RuleID] = struct{}{}
		}
	}
	assert.GreaterOrEqual(t, len(multilingualFindings), 6)
	for _, finding := range multilingualFindings {
		assert.Equal(t, coverageMultilingualSecret, finding.Secret)
	}
	for _, ruleID := range []string{
		"multilingual-ja-credential",
		"multilingual-ko-credential",
		"multilingual-zh-cn-credential",
		"multilingual-ru-credential",
		"multilingual-ar-credential",
	} {
		assert.Contains(t, multilingualRuleIDs, ruleID)
	}

	awsFindings := byRule["aws-access-token"]
	require.NotEmpty(t, awsFindings)
	var foundBinaryAWS bool
	for _, finding := range awsFindings {
		if finding.Secret == coverageBinaryAWSSecret {
			foundBinaryAWS = true
			assert.Equal(t, "application.dat", filepath.Base(finding.File))
		}
	}
	assert.True(t, foundBinaryAWS, "binary AWS credential was not detected: %+v", awsFindings)
}

func TestFilesConcurrentScanNoRaceAndNoMissingFiles(t *testing.T) {
	rule := config.Rule{
		RuleID:   "coverage-concurrent-token",
		Regex:    regexp.MustCompile(`coverage-token-[A-Za-z0-9]{24}`),
		Keywords: []string{"coverage-token-"},
	}
	cfg := config.Config{
		Rules: map[string]config.Rule{rule.RuleID: rule},
		Keywords: map[string]struct{}{
			"coverage-token-": {},
		},
	}
	detector := NewDetector(cfg)

	directory := t.TempDir()
	const fileCount = 64
	for index := 0; index < fileCount; index++ {
		content := fmt.Sprintf("coverage-token-%024d\n", index)
		path := filepath.Join(directory, fmt.Sprintf("sample-%02d.txt", index))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}

	findings, err := detector.DetectSource(context.Background(), &sources.Files{
		Path:   directory,
		Sema:   detector.Sema,
		Config: &cfg,
	})
	require.NoError(t, err)
	assert.Len(t, findings, fileCount)

	secrets := make(map[string]struct{}, fileCount)
	for _, finding := range findings {
		secrets[finding.Secret] = struct{}{}
	}
	assert.Len(t, secrets, fileCount)
}

func TestDetectorConcurrentDetectStringNoRace(t *testing.T) {
	detector, err := NewDetectorDefaultConfig()
	require.NoError(t, err)

	const goroutineCount = 16
	const iterations = 50
	var wg sync.WaitGroup
	for goroutine := 0; goroutine < goroutineCount; goroutine++ {
		wg.Add(1)
		go func(goroutineID int) {
			defer wg.Done()
			for iteration := 0; iteration < iterations; iteration++ {
				content := fmt.Sprintf(
					`token = "Mq8Xz2Kp7Vn4Qw6Rt9Yb%02d%02d"`,
					goroutineID,
					iteration,
				)
				_ = detector.DetectString(content)
			}
		}(goroutine)
	}
	wg.Wait()
}
