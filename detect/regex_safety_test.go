package detect

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/regexp"
	"github.com/zricethezav/gitleaks/v8/regexsafety"
)

func TestRegexBacktrackingSafetyAcceptance(t *testing.T) {
	const normalRuleID = "normal-aws-key"
	highRiskRules := map[string]config.Rule{
		"redos-nested-plus": {
			RuleID: "redos-nested-plus",
			Regex:  regexp.MustCompile(`(a+)+$`),
		},
		"redos-overlapping-alternatives": {
			RuleID: "redos-overlapping-alternatives",
			Regex:  regexp.MustCompile(`(a|a)*$`),
		},
		"redos-nested-word-repeat": {
			RuleID: "redos-nested-word-repeat",
			Regex:  regexp.MustCompile(`([a-zA-Z0-9]+)*@example\.com`),
		},
	}
	normalRule := config.Rule{
		RuleID:      normalRuleID,
		Description: "Normal AWS Access Key",
		Regex:       regexp.MustCompile(`(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}`),
		Tags:        []string{"key", "AWS"},
	}

	rules := make(map[string]config.Rule, len(highRiskRules)+1)
	for id, rule := range highRiskRules {
		rules[id] = rule
	}
	rules[normalRuleID] = normalRule
	cfg := config.Config{Rules: rules, Keywords: map[string]struct{}{}}

	content := strings.Join([]string{
		`awsToken := "AKIALALEMEL33243OKIA"`,
		`redos-one: ` + strings.Repeat("a", 64) + `!`,
		`redos-two: ` + strings.Repeat("a", 64) + `!`,
		`redos-three: user@example.com`,
	}, "\n") + "\n"
	fragment := Fragment{Raw: content, FilePath: "redos-acceptance.log"}

	detector := NewDetector(cfg)
	start := time.Now()
	findings := detector.Detect(fragment)
	elapsed := time.Since(start)

	t.Logf("mixed high-risk and normal scan completed in %s", elapsed)
	require.Len(t, findings, 1)
	assert.Equal(t, normalRuleID, findings[0].RuleID)
	assert.Equal(t, "AKIALALEMEL33243OKIA", findings[0].Secret)
	assert.Less(t, elapsed, 5*time.Second)

	statuses := detector.RegexSafetyStatuses()
	statusByID := make(map[string]regexsafety.Status, len(statuses))
	for _, status := range statuses {
		statusByID[status.RuleID] = status
	}
	for ruleID, rule := range highRiskRules {
		status, ok := statusByID[ruleID]
		require.True(t, ok, "missing safety status for %s", ruleID)
		assert.Equal(t, regexsafety.RiskHigh, status.Risk, "rule %s pattern %s", ruleID, rule.Regex.String())
		assert.Equal(t, regexsafety.StateRiskQuarantined, status.State)
		assert.NotEmpty(t, status.Reasons)
	}
	normalStatus := statusByID[normalRuleID]
	assert.Equal(t, regexsafety.StateActive, normalStatus.State)
	assert.NotEqual(t, regexsafety.RiskHigh, normalStatus.Risk)
	assert.ElementsMatch(t, []string{
		"redos-nested-plus",
		"redos-overlapping-alternatives",
		"redos-nested-word-repeat",
	}, detector.regexSafety.IsolatedRuleIDs())

	normalOnlyDetector := NewDetector(config.Config{
		Rules:    map[string]config.Rule{normalRuleID: normalRule},
		Keywords: map[string]struct{}{},
	})
	normalOnlyFindings := normalOnlyDetector.Detect(fragment)
	assert.Equal(t, normalOnlyFindings, findings)

	detector.LogRegexSafetySummary()
}

func TestRegexTimeoutRuleIsolationSkipsLaterScan(t *testing.T) {
	rule := config.Rule{
		RuleID: "timeout-demo",
		Regex:  regexp.MustCompile(`timeout-secret-[0-9]+`),
	}
	detector := NewDetector(config.Config{
		Rules:    map[string]config.Rule{rule.RuleID: rule},
		Keywords: map[string]struct{}{},
	})
	detector.regexSafety.QuarantineTimeout(rule.RuleID, 25*time.Millisecond, "slow-line.log")

	findings := detector.Detect(Fragment{
		Raw:      "the value is timeout-secret-12345\n",
		FilePath: "slow-line.log",
	})
	for _, finding := range findings {
		assert.NotEqual(t, rule.RuleID, finding.RuleID)
	}

	statuses := detector.RegexSafetyStatuses()
	require.Len(t, statuses, 1)
	status := statuses[0]
	assert.Equal(t, regexsafety.StateTimeoutQuarantined, status.State)
	assert.Equal(t, 1, status.TimeoutCount)
}
