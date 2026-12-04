package regexsafety

import (
	"fmt"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
)

// RiskLevel describes the static backtracking risk of a regex pattern.
type RiskLevel string

const (
	RiskLow    RiskLevel = "low"
	RiskMedium RiskLevel = "medium"
	RiskHigh   RiskLevel = "high"
)

// Action describes what the safety manager does with a rule at or above the
// configured risk threshold.
type Action string

const (
	ActionSkip Action = "skip"
	ActionWarn Action = "warn"
	ActionScan Action = "scan"
)

// Assessment is the result of static regex risk analysis.
type Assessment struct {
	Target     string    `json:"target,omitempty"`
	Pattern    string    `json:"pattern"`
	Level      RiskLevel `json:"level"`
	Score      int       `json:"score"`
	Reasons    []string  `json:"reasons"`
	ParseError string    `json:"parseError,omitempty"`
}

// ParseRiskLevel parses a configured risk level. An empty value defaults to
// RiskHigh because callers normally apply their own default before calling it.
func ParseRiskLevel(value string) (RiskLevel, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", string(RiskHigh):
		return RiskHigh, nil
	case string(RiskMedium), "med":
		return RiskMedium, nil
	case string(RiskLow):
		return RiskLow, nil
	default:
		return "", fmt.Errorf("invalid regex risk threshold %q: expected low, medium, or high", value)
	}
}

// ParseAction parses a configured high-risk action.
func ParseAction(value string) (Action, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", string(ActionSkip), "quarantine", "isolate":
		return ActionSkip, nil
	case string(ActionWarn), "log":
		return ActionWarn, nil
	case string(ActionScan), "allow", "off":
		return ActionScan, nil
	default:
		return "", fmt.Errorf("invalid regex safety action %q: expected skip, warn, or scan", value)
	}
}

// Rank returns an ordering where higher values represent greater risk.
func (l RiskLevel) Rank() int {
	switch l {
	case RiskHigh:
		return 3
	case RiskMedium:
		return 2
	default:
		return 1
	}
}

// AtLeast reports whether the receiver is at least threshold.
func (l RiskLevel) AtLeast(threshold RiskLevel) bool {
	return l.Rank() >= threshold.Rank()
}

// AssessPattern analyzes a rule's primary regex pattern.
func AssessPattern(pattern string) Assessment {
	return AssessTarget("regex", pattern)
}

// AssessTarget analyzes a named regex target, such as "regex" or "path".
func AssessTarget(target, pattern string) Assessment {
	assessment := Assessment{
		Target:  target,
		Pattern: pattern,
		Level:   RiskLow,
		Reasons: []string{},
	}
	if strings.TrimSpace(pattern) == "" {
		return assessment
	}

	tree, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		assessment.ParseError = err.Error()
		assessment.Reasons = append(assessment.Reasons, "regex could not be parsed by the safety analyzer: "+err.Error())
		return assessment
	}

	analyzer := &riskAnalyzer{reasons: make(map[string]struct{})}
	analyzer.walk(tree)
	analyzer.addRawSignals(pattern)

	assessment.Score = analyzer.score
	assessment.Reasons = sortedKeys(analyzer.reasons)
	assessment.Level = levelForScore(analyzer.score)
	return assessment
}

type riskAnalyzer struct {
	score   int
	reasons map[string]struct{}
}

func (a *riskAnalyzer) add(points int, reason string) {
	a.score += points
	a.reasons[reason] = struct{}{}
}

func levelForScore(score int) RiskLevel {
	switch {
	case score >= 10:
		return RiskHigh
	case score >= 4:
		return RiskMedium
	default:
		return RiskLow
	}
}

func (a *riskAnalyzer) walk(re *syntax.Regexp) {
	if re == nil {
		return
	}

	if isQuantifier(re.Op) {
		a.assessQuantifier(re)
	}
	for _, sub := range re.Sub {
		a.walk(sub)
	}
}

func (a *riskAnalyzer) assessQuantifier(re *syntax.Regexp) {
	if len(re.Sub) == 0 {
		return
	}

	_, max := quantifierBounds(re)
	info := inspectOperand(re.Sub[0])
	description := quantifierDescription(re)

	switch {
	case max < 0 && (info.variable || info.overlappingAlternatives):
		a.add(12, fmt.Sprintf("unbounded repetition %s wraps a nested, wildcard, or overlapping expression", description))
	case max >= 8 && (info.variable || info.overlappingAlternatives):
		a.add(10, fmt.Sprintf("large bounded repetition %s wraps a nested or overlapping expression", description))
	case max >= 2 && info.quantified && info.variable:
		a.add(4, fmt.Sprintf("repetition %s nests a variable-length quantifier", description))
	}
}

type operandInfo struct {
	quantified              bool
	variable                bool
	wildcard                bool
	overlappingAlternatives bool
}

func inspectOperand(re *syntax.Regexp) operandInfo {
	var info operandInfo
	var walk func(*syntax.Regexp)
	walk = func(current *syntax.Regexp) {
		if current == nil {
			return
		}
		if isQuantifier(current.Op) {
			info.quantified = true
			if current.Op == syntax.OpStar || current.Op == syntax.OpPlus || current.Op == syntax.OpQuest {
				info.variable = true
			}
			if current.Op == syntax.OpRepeat && (current.Max < 0 || current.Min != current.Max) {
				info.variable = true
			}
		}
		switch current.Op {
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			info.wildcard = true
		case syntax.OpAlternate:
			if alternationOverlaps(current) {
				info.overlappingAlternatives = true
			}
		}
		for _, sub := range current.Sub {
			walk(sub)
		}
	}
	walk(re)
	return info
}

func isQuantifier(op syntax.Op) bool {
	return op == syntax.OpStar || op == syntax.OpPlus || op == syntax.OpQuest || op == syntax.OpRepeat
}

func quantifierBounds(re *syntax.Regexp) (int, int) {
	switch re.Op {
	case syntax.OpStar:
		return 0, -1
	case syntax.OpPlus:
		return 1, -1
	case syntax.OpQuest:
		return 0, 1
	case syntax.OpRepeat:
		return re.Min, re.Max
	default:
		return 0, 0
	}
}

func quantifierDescription(re *syntax.Regexp) string {
	switch re.Op {
	case syntax.OpStar:
		return "*"
	case syntax.OpPlus:
		return "+"
	case syntax.OpQuest:
		return "?"
	case syntax.OpRepeat:
		if re.Max < 0 {
			return fmt.Sprintf("{%d,}", re.Min)
		}
		return fmt.Sprintf("{%d,%d}", re.Min, re.Max)
	default:
		return re.Op.String()
	}
}

type prefixSignature struct {
	kind     string
	literal  string
	ranges   []runeRange
	wildcard bool
	foldCase bool
}

type runeRange struct {
	lo rune
	hi rune
}

func alternationOverlaps(alternation *syntax.Regexp) bool {
	branches := alternation.Sub
	for i := 0; i < len(branches); i++ {
		left := prefixSignatures(branches[i])
		for j := i + 1; j < len(branches); j++ {
			right := prefixSignatures(branches[j])
			if signaturesOverlap(left, right) {
				return true
			}
		}
	}
	return false
}

func prefixSignatures(re *syntax.Regexp) []prefixSignature {
	if re == nil {
		return nil
	}
	switch re.Op {
	case syntax.OpCapture:
		if len(re.Sub) > 0 {
			return prefixSignatures(re.Sub[0])
		}
	case syntax.OpConcat:
		if len(re.Sub) > 0 {
			return prefixSignatures(re.Sub[0])
		}
	case syntax.OpAlternate:
		var signatures []prefixSignature
		for _, branch := range re.Sub {
			signatures = append(signatures, prefixSignatures(branch)...)
		}
		return signatures
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		if len(re.Sub) > 0 {
			return prefixSignatures(re.Sub[0])
		}
	case syntax.OpLiteral:
		literal := string(re.Rune)
		if literal == "" && len(re.Rune0) > 0 {
			literal = string(re.Rune0[:])
		}
		return []prefixSignature{{kind: "literal", literal: literal, foldCase: re.Flags&syntax.FoldCase != 0}}
	case syntax.OpCharClass:
		return []prefixSignature{{kind: "class", ranges: classRanges(re.Rune), foldCase: re.Flags&syntax.FoldCase != 0}}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return []prefixSignature{{kind: "wildcard", wildcard: true}}
	}
	return nil
}

func classRanges(runes []rune) []runeRange {
	if len(runes)%2 == 1 {
		runes = append(runes, runes[len(runes)-1])
	}
	ranges := make([]runeRange, 0, len(runes)/2)
	for i := 0; i+1 < len(runes); i += 2 {
		ranges = append(ranges, runeRange{lo: runes[i], hi: runes[i+1]})
	}
	return ranges
}

func signaturesOverlap(left, right []prefixSignature) bool {
	for _, l := range left {
		for _, r := range right {
			if signatureOverlap(l, r) {
				return true
			}
		}
	}
	return false
}

func signatureOverlap(left, right prefixSignature) bool {
	if left.wildcard || right.wildcard {
		return true
	}
	if left.kind == "literal" && right.kind == "literal" {
		if left.foldCase || right.foldCase {
			return strings.EqualFold(string(firstRune(left.literal)), string(firstRune(right.literal)))
		}
		return firstRune(left.literal) == firstRune(right.literal)
	}
	if left.kind == "literal" && right.kind == "class" {
		return rangeContains(right.ranges, firstRune(left.literal))
	}
	if left.kind == "class" && right.kind == "literal" {
		return rangeContains(left.ranges, firstRune(right.literal))
	}
	if left.kind == "class" && right.kind == "class" {
		return rangesIntersect(left.ranges, right.ranges)
	}
	return false
}

func firstRune(value string) rune {
	for _, r := range value {
		return r
	}
	return 0
}

func rangeContains(ranges []runeRange, value rune) bool {
	for _, r := range ranges {
		if value >= r.lo && value <= r.hi {
			return true
		}
	}
	return false
}

func rangesIntersect(left, right []runeRange) bool {
	for _, l := range left {
		for _, r := range right {
			if l.lo <= r.hi && r.lo <= l.hi {
				return true
			}
		}
	}
	return false
}

type rawGroup struct {
	contentStart int
	close        int
	alternatives []int
	quantMin     int
	quantMax     int
	hasQuant     bool
}

func (a *riskAnalyzer) addRawSignals(pattern string) {
	for _, group := range scanRawGroups(pattern) {
		repeatedUnbounded := group.hasQuant && group.quantMax < 0
		repeatedLarge := group.hasQuant && group.quantMax >= 8
		if !repeatedUnbounded && !repeatedLarge {
			continue
		}

		branches := rawBranches(pattern, group)
		if len(branches) >= 2 && branchesOverlapStrings(branches) {
			a.add(12, "repeated regex group contains overlapping alternation branches")
		}
	}
}

func scanRawGroups(pattern string) []rawGroup {
	var groups []rawGroup
	var stack []*rawGroup
	inClass := false

	for i := 0; i < len(pattern); {
		current := pattern[i]
		if current == '\\' && i+1 < len(pattern) {
			i += 2
			continue
		}
		if inClass {
			if current == ']' {
				inClass = false
			}
			i++
			continue
		}

		switch current {
		case '[':
			inClass = true
			i++
		case '(':
			group := &rawGroup{contentStart: i + 1}
			next := i + 1
			if next < len(pattern) && pattern[next] == '?' {
				switch {
				case next+1 < len(pattern) && (pattern[next+1] == ':' || pattern[next+1] == '=' || pattern[next+1] == '!'):
					next += 2
				case next+1 < len(pattern) && pattern[next+1] == '<':
					if closeAngle := strings.IndexByte(pattern[next:], '>'); closeAngle >= 0 {
						next += closeAngle + 1
					} else {
						next = len(pattern)
					}
				}
			}
			group.contentStart = next
			stack = append(stack, group)
			i = next
		case '|':
			if len(stack) > 0 {
				stack[len(stack)-1].alternatives = append(stack[len(stack)-1].alternatives, i)
			}
			i++
		case ')':
			if len(stack) == 0 {
				i++
				continue
			}
			group := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			group.close = i
			if min, max, next, ok := parseTrailingQuantifier(pattern, i+1); ok {
				group.hasQuant = true
				group.quantMin = min
				group.quantMax = max
				i = next
			} else {
				i++
			}
			groups = append(groups, *group)
		default:
			i++
		}
	}
	return groups
}

func parseTrailingQuantifier(pattern string, start int) (min, max, next int, ok bool) {
	if start >= len(pattern) {
		return 0, 0, start, false
	}
	switch pattern[start] {
	case '*':
		return 0, -1, start + 1, true
	case '+':
		return 1, -1, start + 1, true
	case '?':
		return 0, 1, start + 1, true
	case '{':
		end := strings.IndexByte(pattern[start:], '}')
		if end < 0 {
			return 0, 0, start, false
		}
		body := pattern[start+1 : start+end]
		parts := strings.Split(body, ",")
		if len(parts) > 2 {
			return 0, 0, start, false
		}
		parsedMin, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			return 0, 0, start, false
		}
		parsedMax := parsedMin
		if len(parts) == 2 {
			if strings.TrimSpace(parts[1]) == "" {
				parsedMax = -1
			} else {
				parsedMax, err = strconv.Atoi(strings.TrimSpace(parts[1]))
				if err != nil {
					return 0, 0, start, false
				}
			}
		}
		return parsedMin, parsedMax, start + end + 1, true
	default:
		return 0, 0, start, false
	}
}

func rawBranches(pattern string, group rawGroup) []string {
	boundaries := []int{group.contentStart}
	for _, position := range group.alternatives {
		boundaries = append(boundaries, position+1)
	}
	boundaries = append(boundaries, group.close)
	branches := make([]string, 0, len(boundaries)-1)
	for i := 0; i+1 < len(boundaries); i++ {
		branches = append(branches, pattern[boundaries[i]:boundaries[i+1]])
	}
	return branches
}

func branchesOverlapStrings(branches []string) bool {
	signatures := make([][]prefixSignature, 0, len(branches))
	for _, branch := range branches {
		tree, err := syntax.Parse(branch, syntax.Perl)
		if err != nil {
			return strings.TrimSpace(branches[0]) == strings.TrimSpace(branch)
		}
		signatures = append(signatures, prefixSignatures(tree))
	}
	for i := 0; i < len(signatures); i++ {
		for j := i + 1; j < len(signatures); j++ {
			if signaturesOverlap(signatures[i], signatures[j]) {
				return true
			}
		}
	}
	return false
}

func sortedKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
