package regexsafety_test

import (
	"bytes"
	"os"
	"testing"

	"github.com/spf13/viper"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/regexsafety"
)

func TestDefaultGitleaksConfigHasNoHighRiskRules(t *testing.T) {
	data, err := os.ReadFile("../config/gitleaks.toml")
	if err != nil {
		t.Fatal(err)
	}

	viper.Reset()
	viper.SetConfigType("toml")
	if err := viper.ReadConfig(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}

	var vc config.ViperConfig
	if err := viper.Unmarshal(&vc); err != nil {
		t.Fatal(err)
	}
	cfg, err := vc.Translate()
	if err != nil {
		t.Fatal(err)
	}

	var highRisk []string
	for _, ruleID := range cfg.OrderedRules {
		rule := cfg.Rules[ruleID]
		var targets []regexsafety.PatternInput
		if rule.Regex != nil {
			targets = append(targets, regexsafety.PatternInput{Target: "regex", Pattern: rule.Regex.String()})
		}
		if rule.Path != nil {
			targets = append(targets, regexsafety.PatternInput{Target: "path", Pattern: rule.Path.String()})
		}
		for _, target := range targets {
			assessment := regexsafety.AssessTarget(target.Target, target.Pattern)
			if assessment.Level == regexsafety.RiskHigh {
				highRisk = append(highRisk, ruleID+"/"+target.Target)
			}
		}
	}
	if len(highRisk) != 0 {
		t.Fatalf("default config contains high-risk rules that would be isolated by default: %v", highRisk)
	}
}
