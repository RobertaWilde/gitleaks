package config

import (
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/regexsafety"
)

func TestRegexSafetyConfigTranslation(t *testing.T) {
	configTOML := `
[regexSafety]
enabled = true
riskThreshold = "medium"
highRiskAction = "warn"
ruleTimeout = "150ms"

[[rules]]
id = "nested-override"
regex = "abc"

[rules.regexSafety]
enabled = true
timeout = "250ms"
riskThreshold = "low"
action = "skip"

[[rules]]
id = "flat-override"
regex = "xyz"
regexSafetyEnabled = false
regexTimeout = "350ms"
regexRiskThreshold = "high"
regexSafetyAction = "scan"

[regex_safety]
risk_threshold = "high"
rule_timeout = "50ms"
`

	viper.Reset()
	extendDepth = 0
	t.Cleanup(viper.Reset)
	t.Cleanup(func() { extendDepth = 0 })
	viper.SetConfigType("toml")
	require.NoError(t, viper.ReadConfig(strings.NewReader(configTOML)))

	var vc ViperConfig
	require.NoError(t, viper.Unmarshal(&vc))
	cfg, err := vc.Translate()
	require.NoError(t, err)

	require.NotNil(t, cfg.RegexSafety)
	assert.True(t, cfg.RegexSafety.IsEnabled())
	assert.Equal(t, regexsafety.RiskMedium, cfg.RegexSafety.RiskThreshold)
	assert.Equal(t, regexsafety.ActionWarn, cfg.RegexSafety.HighRiskAction)
	assert.Equal(t, 150*time.Millisecond, cfg.RegexSafety.DefaultTimeout)

	nested := cfg.Rules["nested-override"].RegexSafety
	require.NotNil(t, nested)
	require.NotNil(t, nested.Enabled)
	assert.True(t, *nested.Enabled)
	assert.Equal(t, 250*time.Millisecond, nested.Timeout)
	assert.Equal(t, "low", nested.RiskThreshold)
	assert.Equal(t, "skip", nested.Action)

	flat := cfg.Rules["flat-override"].RegexSafety
	require.NotNil(t, flat)
	require.NotNil(t, flat.Enabled)
	assert.False(t, *flat.Enabled)
	assert.Equal(t, 350*time.Millisecond, flat.Timeout)
	assert.Equal(t, "high", flat.RiskThreshold)
	assert.Equal(t, "scan", flat.Action)
}

func TestRegexSafetyConfigDefaultsRemainCompatible(t *testing.T) {
	viper.Reset()
	extendDepth = 0
	t.Cleanup(viper.Reset)
	t.Cleanup(func() { extendDepth = 0 })
	viper.SetConfigType("toml")
	require.NoError(t, viper.ReadConfig(strings.NewReader(`
[[rules]]
id = "legacy-rule"
regex = "legacy-[0-9]+"
`)))

	var vc ViperConfig
	require.NoError(t, viper.Unmarshal(&vc))
	cfg, err := vc.Translate()
	require.NoError(t, err)
	assert.Nil(t, cfg.RegexSafety)
	assert.Nil(t, cfg.Rules["legacy-rule"].RegexSafety)
}

func TestRegexSafetyInvalidConfig(t *testing.T) {
	tests := map[string]string{
		"global threshold": `
[regexSafety]
riskThreshold = "critical"
`,
		"rule action": `
[[rules]]
id = "bad-action"
regex = "abc"
[rules.regexSafety]
action = "explode"
`,
		"negative timeout": `
[[rules]]
id = "bad-timeout"
regex = "abc"
[rules.regexSafety]
timeout = "-1s"
`,
	}

	for name, configTOML := range tests {
		t.Run(name, func(t *testing.T) {
			viper.Reset()
			extendDepth = 0
			t.Cleanup(viper.Reset)
			t.Cleanup(func() { extendDepth = 0 })
			viper.SetConfigType("toml")
			require.NoError(t, viper.ReadConfig(strings.NewReader(configTOML)))

			var vc ViperConfig
			require.NoError(t, viper.Unmarshal(&vc))
			_, err := vc.Translate()
			require.Error(t, err)
		})
	}
}
