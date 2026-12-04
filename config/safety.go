package config

import (
	"fmt"
	"time"

	"github.com/zricethezav/gitleaks/v8/regexsafety"
)

// RegexSafetyRuleConfig contains optional per-rule regex safety overrides.
type RegexSafetyRuleConfig struct {
	Enabled       *bool
	Timeout       time.Duration
	RiskThreshold string
	Action        string
}

func mergeRegexSafetyRuleConfigs(primary, secondary *RegexSafetyRuleConfig) *RegexSafetyRuleConfig {
	if primary == nil {
		return secondary
	}
	if secondary == nil {
		return primary
	}
	if primary.Enabled == nil {
		primary.Enabled = secondary.Enabled
	}
	if primary.Timeout == 0 {
		primary.Timeout = secondary.Timeout
	}
	if primary.RiskThreshold == "" {
		primary.RiskThreshold = secondary.RiskThreshold
	}
	if primary.Action == "" {
		primary.Action = secondary.Action
	}
	return primary
}

// Validate checks per-rule safety configuration.
func (c *RegexSafetyRuleConfig) Validate(ruleID string) error {
	if c == nil {
		return nil
	}
	if _, err := regexsafety.ParseRiskLevel(c.RiskThreshold); err != nil && c.RiskThreshold != "" {
		return fmt.Errorf("%s: %w", ruleID, err)
	}
	if _, err := regexsafety.ParseAction(c.Action); err != nil && c.Action != "" {
		return fmt.Errorf("%s: %w", ruleID, err)
	}
	if c.Timeout < 0 {
		return fmt.Errorf("%s: regexSafety.timeout must be zero or positive", ruleID)
	}
	return nil
}

type viperRegexSafetyConfig struct {
	Enabled             *bool         `mapstructure:"enabled"`
	RiskThreshold       string        `mapstructure:"riskThreshold"`
	RiskThresholdSnake  string        `mapstructure:"risk_threshold"`
	HighRiskAction      string        `mapstructure:"highRiskAction"`
	HighRiskActionSnake string        `mapstructure:"high_risk_action"`
	RuleTimeout         time.Duration `mapstructure:"ruleTimeout"`
	RuleTimeoutSnake    time.Duration `mapstructure:"rule_timeout"`
}

func mergeViperRegexSafety(configs ...*viperRegexSafetyConfig) (*regexsafety.Options, error) {
	var options *regexsafety.Options
	for _, config := range configs {
		if config == nil {
			continue
		}
		if options == nil {
			defaults := regexsafety.DefaultOptions()
			options = &defaults
		}
		if err := config.applyTo(options); err != nil {
			return nil, err
		}
	}
	return options, nil
}

func (c *viperRegexSafetyConfig) applyTo(options *regexsafety.Options) error {
	if c.Enabled != nil {
		options.Enabled = c.Enabled
	}
	threshold := firstNonEmpty(c.RiskThreshold, c.RiskThresholdSnake)
	if threshold != "" {
		level, err := regexsafety.ParseRiskLevel(threshold)
		if err != nil {
			return err
		}
		options.RiskThreshold = level
	}
	action := firstNonEmpty(c.HighRiskAction, c.HighRiskActionSnake)
	if action != "" {
		parsedAction, err := regexsafety.ParseAction(action)
		if err != nil {
			return err
		}
		options.HighRiskAction = parsedAction
	}
	if timeout := firstPositiveDuration(c.RuleTimeout, c.RuleTimeoutSnake); timeout > 0 {
		options.DefaultTimeout = timeout
	}
	if timeout := firstNonZeroDuration(c.RuleTimeout, c.RuleTimeoutSnake); timeout < 0 {
		return fmt.Errorf("regexSafety.ruleTimeout must be zero or positive")
	}
	return nil
}

type viperRuleRegexSafety struct {
	Enabled            *bool         `mapstructure:"enabled"`
	Timeout            time.Duration `mapstructure:"timeout"`
	RiskThreshold      string        `mapstructure:"riskThreshold"`
	RiskThresholdSnake string        `mapstructure:"risk_threshold"`
	Action             string        `mapstructure:"action"`
}

func (c *viperRuleRegexSafety) toRuleConfig(flat *viperRuleSafetyFields) *RegexSafetyRuleConfig {
	result := &RegexSafetyRuleConfig{}
	has := false
	if c != nil {
		if c.Enabled != nil {
			result.Enabled = c.Enabled
			has = true
		}
		if c.Timeout != 0 {
			result.Timeout = c.Timeout
			has = true
		}
		if threshold := firstNonEmpty(c.RiskThreshold, c.RiskThresholdSnake); threshold != "" {
			result.RiskThreshold = threshold
			has = true
		}
		if c.Action != "" {
			result.Action = c.Action
			has = true
		}
	}
	if flat != nil {
		if enabled := firstBool(flat.Enabled, flat.EnabledSnake); enabled != nil {
			result.Enabled = enabled
			has = true
		}
		if timeout := firstNonZeroDuration(flat.Timeout, flat.TimeoutSnake); timeout != 0 {
			result.Timeout = timeout
			has = true
		}
		if threshold := firstNonEmpty(flat.RiskThreshold, flat.RiskThresholdSnake); threshold != "" {
			result.RiskThreshold = threshold
			has = true
		}
		if action := firstNonEmpty(flat.Action, flat.ActionSnake); action != "" {
			result.Action = action
			has = true
		}
	}
	if !has {
		return nil
	}
	return result
}

// viperRuleSafetyFields contains flat per-rule safety keys for convenience and
// compatibility with configuration writers that prefer top-level rule fields.
type viperRuleSafetyFields struct {
	Enabled            *bool         `mapstructure:"regexSafetyEnabled"`
	EnabledSnake       *bool         `mapstructure:"regex_safety_enabled"`
	Timeout            time.Duration `mapstructure:"regexTimeout"`
	TimeoutSnake       time.Duration `mapstructure:"regex_timeout"`
	RiskThreshold      string        `mapstructure:"regexRiskThreshold"`
	RiskThresholdSnake string        `mapstructure:"regex_risk_threshold"`
	Action             string        `mapstructure:"regexSafetyAction"`
	ActionSnake        string        `mapstructure:"regex_safety_action"`
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func firstPositiveDuration(values ...time.Duration) time.Duration {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}

func firstNonZeroDuration(values ...time.Duration) time.Duration {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}

func firstBool(values ...*bool) *bool {
	for _, value := range values {
		if value != nil {
			return value
		}
	}
	return nil
}
