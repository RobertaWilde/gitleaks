package detect

import (
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/logging"
	"github.com/zricethezav/gitleaks/v8/regexsafety"
)

// ConfigureRegexSafety replaces the detector's regex safety manager and
// registers the rules currently in d.Config. It is used during construction and
// after command-line configuration overrides.
func (d *Detector) ConfigureRegexSafety(options regexsafety.Options) {
	d.safetyAnnounceOnce = sync.Once{}
	if !options.IsEnabled() {
		d.regexSafety = nil
		return
	}

	d.regexSafety = regexsafety.NewManager(options)
	for _, rule := range d.Config.Rules {
		d.registerRuleSafety(rule)
	}
}

func (d *Detector) registerRuleSafety(rule config.Rule) {
	if d.regexSafety == nil {
		return
	}
	d.regexSafety.Configure(d.ruleSafetySettings(rule))
}

func (d *Detector) ruleSafetySettings(rule config.Rule) regexsafety.RuleSettings {
	settings := regexsafety.RuleSettings{
		ID: rule.RuleID,
	}
	if rule.Regex != nil {
		settings.Patterns = append(settings.Patterns, regexsafety.PatternInput{
			Target:  "regex",
			Pattern: rule.Regex.String(),
		})
	}
	if rule.Path != nil {
		settings.Patterns = append(settings.Patterns, regexsafety.PatternInput{
			Target:  "path",
			Pattern: rule.Path.String(),
		})
	}

	if rule.RegexSafety != nil {
		safety := rule.RegexSafety
		if safety.Enabled != nil {
			settings.Disabled = !*safety.Enabled
		}
		settings.Timeout = safety.Timeout
		if level, err := regexsafety.ParseRiskLevel(safety.RiskThreshold); err == nil && safety.RiskThreshold != "" {
			settings.RiskThreshold = level
		}
		if action, err := regexsafety.ParseAction(safety.Action); err == nil && safety.Action != "" {
			settings.Action = action
		}
	}
	return settings
}

func (d *Detector) ruleSafetyStatus(rule config.Rule) regexsafety.Status {
	if d.regexSafety == nil {
		return regexsafety.Status{State: regexsafety.StateActive, SafetyEnabled: false}
	}
	return d.regexSafety.Ensure(d.ruleSafetySettings(rule))
}

func ruleExecutionTimeout(status regexsafety.Status) time.Duration {
	if !status.SafetyEnabled {
		return 0
	}
	return status.Timeout
}

func (d *Detector) announceRegexSafety() {
	if d.regexSafety == nil {
		return
	}
	d.safetyAnnounceOnce.Do(func() {
		for _, status := range d.regexSafety.Statuses() {
			if status.State != regexsafety.StateRiskQuarantined {
				continue
			}
			logging.Warn().
				Str("event", "regex_rule_risk_quarantined").
				Str("rule-id", status.RuleID).
				Str("risk", string(status.Risk)).
				Int("risk-score", status.Score).
				Strs("reasons", status.Reasons).
				Msg("regex backtracking risk detected; rule isolated before scanning")
		}
		if ids := d.regexSafety.IsolatedRuleIDs(); len(ids) > 0 {
			logging.Warn().
				Strs("isolated-rule-ids", ids).
				Int("isolated-rules", len(ids)).
				Msg("regex safety isolated rules before scan")
		}
	})
}

// RegexSafetyStatuses returns the current safety state for all registered rules.
func (d *Detector) RegexSafetyStatuses() []regexsafety.Status {
	if d.regexSafety == nil {
		return nil
	}
	return d.regexSafety.Statuses()
}

// LogRegexSafetySummary writes the final isolation annotation used by the CLI.
func (d *Detector) LogRegexSafetySummary() {
	if d.regexSafety == nil {
		return
	}
	statuses := d.regexSafety.Statuses()
	isolated := make([]regexsafety.Status, 0)
	ids := make([]string, 0)
	for _, status := range statuses {
		if status.IsIsolated() {
			isolated = append(isolated, status)
			ids = append(ids, status.RuleID)
		}
	}
	for _, status := range isolated {
		event := logging.Warn().
			Str("event", "regex_rule_isolated").
			Str("rule-id", status.RuleID).
			Str("state", string(status.State)).
			Str("risk", string(status.Risk)).
			Strs("reasons", status.Reasons)
		if status.TimeoutCount > 0 {
			event.Int("timeout-count", status.TimeoutCount).
				Dur("last-duration", status.LastDuration).
				Str("last-path", status.LastPath)
		}
		event.Msg("regex rule skipped because it was isolated by regex safety")
	}
	if len(ids) > 0 {
		logging.Warn().
			Strs("isolated-rule-ids", ids).
			Int("isolated-rules", len(ids)).
			Msg("regex safety summary: isolated rules were skipped")
	}
}

func (d *Detector) rulePathMatches(logger zerolog.Logger, rule config.Rule, fragment Fragment) bool {
	if rule.Path == nil {
		return true
	}

	status := d.ruleSafetyStatus(rule)
	if status.IsIsolated() {
		logger.Trace().Str("safety-state", string(status.State)).Msg("skipping path regex for isolated rule")
		return false
	}

	matches := func() bool {
		if rule.Path.MatchString(fragment.FilePath) {
			return true
		}
		return fragment.WindowsFilePath != "" && rule.Path.MatchString(fragment.WindowsFilePath)
	}

	timeout := ruleExecutionTimeout(status)
	start := time.Now()
	matched, completed := regexsafety.RunWithTimeout(timeout, matches)
	elapsed := time.Since(start)
	if !completed {
		d.quarantineRegexTimeout(logger, rule, fragment, timeout, elapsed)
		return false
	}
	if d.regexSafety != nil {
		d.regexSafety.RecordExecution(rule.RuleID, elapsed)
	}
	return matched
}

func (d *Detector) findRuleMatches(logger zerolog.Logger, rule config.Rule, fragment Fragment, content string) ([][]int, bool) {
	if rule.Regex == nil {
		return nil, false
	}

	status := d.ruleSafetyStatus(rule)
	if status.IsIsolated() {
		logger.Trace().Str("safety-state", string(status.State)).Msg("skipping regex for isolated rule")
		return nil, false
	}

	timeout := ruleExecutionTimeout(status)
	start := time.Now()
	matches, completed := regexsafety.RunWithTimeout(timeout, func() [][]int {
		return rule.Regex.FindAllStringIndex(content, -1)
	})
	elapsed := time.Since(start)
	if !completed {
		d.quarantineRegexTimeout(logger, rule, fragment, timeout, elapsed)
		return nil, false
	}
	if d.regexSafety != nil {
		d.regexSafety.RecordExecution(rule.RuleID, elapsed)
	}
	return matches, true
}

func (d *Detector) findStringSubmatch(logger zerolog.Logger, rule config.Rule, fragment Fragment, content string) ([]string, bool) {
	if rule.Regex == nil {
		return nil, false
	}

	status := d.ruleSafetyStatus(rule)
	if status.IsIsolated() {
		return nil, false
	}

	timeout := ruleExecutionTimeout(status)
	start := time.Now()
	groups, completed := regexsafety.RunWithTimeout(timeout, func() []string {
		return rule.Regex.FindStringSubmatch(content)
	})
	elapsed := time.Since(start)
	if !completed {
		d.quarantineRegexTimeout(logger, rule, fragment, timeout, elapsed)
		return nil, false
	}
	if d.regexSafety != nil {
		d.regexSafety.RecordExecution(rule.RuleID, elapsed)
	}
	return groups, true
}

func (d *Detector) quarantineRegexTimeout(logger zerolog.Logger, rule config.Rule, fragment Fragment, timeout, elapsed time.Duration) {
	if d.regexSafety != nil {
		d.regexSafety.QuarantineTimeout(rule.RuleID, elapsed, fragment.FilePath)
	}
	logger.Warn().
		Str("event", "regex_rule_timeout").
		Dur("configured-timeout", timeout).
		Dur("elapsed", elapsed).
		Msg("regex execution exceeded per-rule timeout; rule isolated and skipped")
}
