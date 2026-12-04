package regexsafety

import (
	"testing"
	"time"
)

func TestAssessPatternDetectsHighRisk(t *testing.T) {
	patterns := []string{
		`(a+)+$`,
		`(a|a)*$`,
		`^((\w+)*\s)*$`,
		`([a-zA-Z0-9]+)*@example\.com`,
		`(.*a){10}`,
		`(a?){20}a{20}`,
		`(?:[a-z]+|[a-z0-9]+)*`,
		`((?:[A-Za-z0-9]+)*\s)*end`,
	}

	for _, pattern := range patterns {
		t.Run(pattern, func(t *testing.T) {
			assessment := AssessPattern(pattern)
			if assessment.Level != RiskHigh {
				t.Fatalf("expected high risk for %q, got %s score=%d reasons=%v", pattern, assessment.Level, assessment.Score, assessment.Reasons)
			}
			if len(assessment.Reasons) == 0 {
				t.Fatalf("expected risk reasons for %q", pattern)
			}
		})
	}
}

func TestAssessPatternKeepsNormalRulesBelowHigh(t *testing.T) {
	patterns := []string{
		`(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}`,
		`ghp_[0-9a-zA-Z]{36}`,
		`(?i)aws_(.{0,20})?=?.['\"0-9a-zA-Z/+-]{40}`,
		`pypi-AgEIcHlwaS5vcmc[A-Za-z0-9-_]{50,1000}`,
		`(?:abc){0,3}`,
		`https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8,12}/[a-zA-Z0-9_]{24}`,
		`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`,
		`(?i)(?:key|api|token|secret|client|passwd|password|auth|access)(?:[0-9a-z\-_\t .]{0,20})(?:[\s|']|[\s|"]){0,3}(?:=|>|:{1,3}=|\|\|:|<=|=>|:|\?=)(?:'|\"|\s|=|\x60){0,5}([0-9a-z\-_.=]{10,150})(?:['|\"|\n|\r|\s|\x60|;]|$)`,
	}

	for _, pattern := range patterns {
		t.Run(pattern, func(t *testing.T) {
			assessment := AssessPattern(pattern)
			if assessment.Level == RiskHigh {
				t.Fatalf("normal pattern %q was classified high: score=%d reasons=%v", pattern, assessment.Score, assessment.Reasons)
			}
		})
	}
}

func TestRiskLevelParsingAndOrdering(t *testing.T) {
	tests := map[string]RiskLevel{
		"":       RiskHigh,
		"HIGH":   RiskHigh,
		"medium": RiskMedium,
		"med":    RiskMedium,
		"low":    RiskLow,
	}
	for input, expected := range tests {
		level, err := ParseRiskLevel(input)
		if err != nil {
			t.Fatalf("ParseRiskLevel(%q) returned error: %v", input, err)
		}
		if level != expected {
			t.Fatalf("ParseRiskLevel(%q) = %q, want %q", input, level, expected)
		}
	}
	if !RiskHigh.AtLeast(RiskMedium) || !RiskMedium.AtLeast(RiskLow) || RiskLow.AtLeast(RiskHigh) {
		t.Fatal("risk level ordering is incorrect")
	}
}

func TestManagerRiskQuarantineAndTimeoutIsolation(t *testing.T) {
	manager := NewManager(DefaultOptions())
	status := manager.Configure(RuleSettings{
		ID: "redos-rule",
		Patterns: []PatternInput{{
			Target:  "regex",
			Pattern: `(a+)+$`,
		}},
	})
	if !status.IsIsolated() || status.State != StateRiskQuarantined {
		t.Fatalf("expected risk quarantine, got %+v", status)
	}
	if ids := manager.IsolatedRuleIDs(); len(ids) != 1 || ids[0] != "redos-rule" {
		t.Fatalf("unexpected isolated ids: %v", ids)
	}

	_, completed := RunWithTimeout(10*time.Millisecond, func() struct{} {
		time.Sleep(50 * time.Millisecond)
		return struct{}{}
	})
	if completed {
		t.Fatal("expected timeout helper to report incomplete execution")
	}

	timeoutStatus := manager.QuarantineTimeout("slow-rule", 10*time.Millisecond, "evil.log")
	if timeoutStatus.State != StateTimeoutQuarantined || timeoutStatus.TimeoutCount != 1 {
		t.Fatalf("unexpected timeout status: %+v", timeoutStatus)
	}
	if ids := manager.IsolatedRuleIDs(); len(ids) != 2 {
		t.Fatalf("expected two isolated rules, got %v", ids)
	}

	again := manager.QuarantineTimeout("slow-rule", 20*time.Millisecond, "evil.log")
	if again.TimeoutCount != 2 {
		t.Fatalf("expected timeout count to increment, got %d", again.TimeoutCount)
	}
}

func TestRunWithTimeoutRunsSynchronouslyForZeroTimeout(t *testing.T) {
	called := false
	result, completed := RunWithTimeout(0, func() int {
		called = true
		return 42
	})
	if !called || !completed || result != 42 {
		t.Fatalf("unexpected run result: called=%v completed=%v result=%d", called, completed, result)
	}
}
