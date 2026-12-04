package regexsafety

import (
	"sort"
	"sync"
	"time"
)

const DefaultRuleTimeout = 2 * time.Second

// RuleState is the isolation state of one configured rule.
type RuleState string

const (
	StateActive             RuleState = "active"
	StateRiskQuarantined    RuleState = "risk_quarantined"
	StateTimeoutQuarantined RuleState = "timeout_quarantined"
)

// Options controls regex safety behavior for a detector.
type Options struct {
	Enabled        *bool
	RiskThreshold  RiskLevel
	HighRiskAction Action
	DefaultTimeout time.Duration
}

// DefaultOptions returns the backward-compatible safe defaults: static high-risk
// patterns are isolated before execution and each regex call has a generous
// per-rule timeout.
func DefaultOptions() Options {
	enabled := true
	return Options{
		Enabled:        &enabled,
		RiskThreshold:  RiskHigh,
		HighRiskAction: ActionSkip,
		DefaultTimeout: DefaultRuleTimeout,
	}
}

// IsEnabled reports whether regex safety is enabled. A nil pointer means the
// default enabled behavior.
func (o Options) IsEnabled() bool {
	return o.Enabled == nil || *o.Enabled
}

// PatternInput is one regex target belonging to a rule.
type PatternInput struct {
	Target  string
	Pattern string
}

// RuleSettings is the detector-facing description of a rule's safety policy.
type RuleSettings struct {
	ID            string
	Disabled      bool
	Timeout       time.Duration
	RiskThreshold RiskLevel
	Action        Action
	Patterns      []PatternInput
}

// Status is the current safety and execution state for one rule.
type Status struct {
	RuleID           string        `json:"ruleId"`
	State            RuleState     `json:"state"`
	SafetyEnabled    bool          `json:"safetyEnabled"`
	Risk             RiskLevel     `json:"risk"`
	Score            int           `json:"score"`
	Reasons          []string      `json:"reasons"`
	Assessments      []Assessment  `json:"assessments,omitempty"`
	Timeout          time.Duration `json:"timeout"`
	LastDuration     time.Duration `json:"lastDuration,omitempty"`
	LastPath         string        `json:"lastPath,omitempty"`
	TimeoutCount     int           `json:"timeoutCount"`
	QuarantineReason string        `json:"quarantineReason,omitempty"`
	UpdatedAt        time.Time     `json:"updatedAt"`
}

// IsIsolated reports whether the rule must be skipped by the scanner.
func (s Status) IsIsolated() bool {
	return s.State == StateRiskQuarantined || s.State == StateTimeoutQuarantined
}

// Manager tracks risk assessments and runtime isolation for all rules.
type Manager struct {
	mu       sync.RWMutex
	options  Options
	statuses map[string]Status
}

// NewManager creates a safety manager.
func NewManager(options Options) *Manager {
	return &Manager{
		options:  options,
		statuses: make(map[string]Status),
	}
}

// Options returns a copy of the manager options.
func (m *Manager) Options() Options {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.options
}

// Configure assesses a rule and stores its initial safety status.
func (m *Manager) Configure(settings RuleSettings) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.configureLocked(settings)
}

// Ensure returns an existing status or configures the rule on first use.
func (m *Manager) Ensure(settings RuleSettings) Status {
	m.mu.RLock()
	status, ok := m.statuses[settings.ID]
	m.mu.RUnlock()
	if ok {
		return status
	}
	return m.Configure(settings)
}

func (m *Manager) configureLocked(settings RuleSettings) Status {
	threshold := settings.RiskThreshold
	if threshold == "" {
		threshold = m.options.RiskThreshold
	}
	if threshold == "" {
		threshold = RiskHigh
	}

	action := settings.Action
	if action == "" {
		action = m.options.HighRiskAction
	}
	if action == "" {
		action = ActionSkip
	}

	timeout := settings.Timeout
	if timeout == 0 {
		timeout = m.options.DefaultTimeout
	}

	safetyEnabled := m.options.IsEnabled() && !settings.Disabled
	status := Status{
		RuleID:        settings.ID,
		State:         StateActive,
		SafetyEnabled: safetyEnabled,
		Risk:          RiskLow,
		Reasons:       []string{},
		Timeout:       timeout,
		UpdatedAt:     time.Now(),
	}

	reasons := make(map[string]struct{})
	maxScore := 0
	for _, input := range settings.Patterns {
		if input.Pattern == "" {
			continue
		}
		assessment := AssessTarget(input.Target, input.Pattern)
		status.Assessments = append(status.Assessments, assessment)
		if assessment.Level.Rank() > status.Risk.Rank() {
			status.Risk = assessment.Level
		}
		if assessment.Score > maxScore {
			maxScore = assessment.Score
		}
		for _, reason := range assessment.Reasons {
			reasons[reason] = struct{}{}
		}
	}
	status.Score = maxScore
	status.Reasons = sortedKeys(reasons)

	if safetyEnabled && status.Risk.AtLeast(threshold) && action == ActionSkip {
		status.State = StateRiskQuarantined
		status.QuarantineReason = "static regex backtracking risk meets configured threshold"
	}

	m.statuses[settings.ID] = status
	return status
}

// Get returns a rule status.
func (m *Manager) Get(ruleID string) (Status, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	status, ok := m.statuses[ruleID]
	return status, ok
}

// Statuses returns all rule statuses sorted by rule ID.
func (m *Manager) Statuses() []Status {
	m.mu.RLock()
	statuses := make([]Status, 0, len(m.statuses))
	for _, status := range m.statuses {
		statuses = append(statuses, status)
	}
	m.mu.RUnlock()
	sort.Slice(statuses, func(i, j int) bool {
		return statuses[i].RuleID < statuses[j].RuleID
	})
	return statuses
}

// RecordExecution records a successful regex execution duration.
func (m *Manager) RecordExecution(ruleID string, duration time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	status, ok := m.statuses[ruleID]
	if !ok {
		status = Status{RuleID: ruleID, State: StateActive, SafetyEnabled: true, Risk: RiskLow, Reasons: []string{}}
	}
	status.LastDuration = duration
	status.UpdatedAt = time.Now()
	m.statuses[ruleID] = status
}

// QuarantineTimeout marks a rule as isolated after a runtime timeout.
func (m *Manager) QuarantineTimeout(ruleID string, duration time.Duration, path string) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	status, ok := m.statuses[ruleID]
	if !ok {
		status = Status{RuleID: ruleID, Risk: RiskLow, Reasons: []string{}}
	}
	status.State = StateTimeoutQuarantined
	status.QuarantineReason = "regex execution exceeded the configured per-rule timeout"
	status.LastDuration = duration
	status.LastPath = path
	status.TimeoutCount++
	status.UpdatedAt = time.Now()
	m.statuses[ruleID] = status
	return status
}

// IsolatedRuleIDs returns the IDs currently isolated by risk or timeout.
func (m *Manager) IsolatedRuleIDs() []string {
	statuses := m.Statuses()
	ids := make([]string, 0)
	for _, status := range statuses {
		if status.IsIsolated() {
			ids = append(ids, status.RuleID)
		}
	}
	return ids
}

// RunWithTimeout executes fn and returns its result when it completes before
// timeout. If timeout is zero or negative, fn runs synchronously.
//
// The Go regexp engine does not expose cancellation. On timeout this function
// returns immediately while the underlying call may still finish in its own
// goroutine; the manager isolates the rule so subsequent fragments do not
// repeat the expensive call.
func RunWithTimeout[T any](timeout time.Duration, fn func() T) (T, bool) {
	if timeout <= 0 {
		return fn(), true
	}

	done := make(chan T, 1)
	go func() {
		done <- fn()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case result := <-done:
		return result, true
	case <-timer.C:
		var zero T
		return zero, false
	}
}
