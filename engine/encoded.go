package engine

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode/utf8"
)

const maxEncodedTokenBytes = 16 * 1024

var base64Token = regexp.MustCompile(`[A-Za-z0-9+/_=-]{16,}`)

// Only report decoded text that matches an instruction rule, not arbitrary
// Base64 data commonly found in comments.
func analyzeEncodedComment(seg Segment) []Finding {
	var findings []Finding
	for _, loc := range base64Token.FindAllStringIndex(seg.Text, -1) {
		token := seg.Text[loc[0]:loc[1]]
		if len(token) > maxEncodedTokenBytes {
			continue
		}
		var decoded []byte
		for _, encoding := range []*base64.Encoding{
			base64.StdEncoding.Strict(), base64.RawStdEncoding.Strict(),
			base64.URLEncoding.Strict(), base64.RawURLEncoding.Strict(),
		} {
			b, err := encoding.DecodeString(token)
			if err == nil && utf8.Valid(b) {
				decoded = b
				break
			}
		}
		if decoded == nil {
			continue
		}
		text := stripInvisible(string(decoded))
		matched := matchInstructions(text)
		if len(matched) == 0 {
			continue
		}
		f := Finding{
			SegmentID: seg.ID, RuleID: "instruction-" + matched[0].id,
			Severity: SeverityHigh, Message: "An HTML comment contains Base64-encoded text that " + matched[0].description + ".",
			Excerpt: excerptAround(seg.Text, loc), Decoded: string(decoded), HiddenReasons: seg.HiddenReasons,
		}
		for _, m := range matched {
			f.MatchedRules = append(f.MatchedRules, "instruction-"+m.id)
		}
		findings = append(findings, f)
	}
	return findings
}

const (
	maxSplitSegments  = 8
	maxSplitPartBytes = 512
)

// Analyze only consecutive hidden text segments. Cap both the number and
// length of fragments so large pages cannot cause quadratic scans.
func analyzeSplitInstructions(segments []Segment) []Finding {
	var findings []Finding
	for i, first := range segments {
		if first.Source != "text" || !first.Hidden() || first.MatchText != nil {
			continue
		}
		start := max(0, len(first.Text)-maxSplitPartBytes)
		start = runeBoundary(first.Text, start)
		parts := []string{stripInvisible(first.Text[start:])}
		for j := i + 1; j < len(segments) && j < i+maxSplitSegments; j++ {
			seg := segments[j]
			if seg.BreakBefore || seg.Source != "text" || !seg.Hidden() || seg.MatchText != nil {
				break
			}
			end := min(len(seg.Text), maxSplitPartBytes)
			end = runeBoundary(seg.Text, end)
			parts = append(parts, stripInvisible(seg.Text[:end]))
			if f, ok := splitFinding(segments[i:j+1], parts); ok {
				findings = append(findings, f)
			}
			if end < len(seg.Text) {
				break
			}
		}
	}
	return findings
}

func splitFinding(segments []Segment, parts []string) (Finding, bool) {
	for _, separator := range []string{" ", ""} {
		text := strings.Join(parts, separator)
		// RE2's case-insensitive ASCII "s" also matches Unicode long s.
		lower := strings.ReplaceAll(strings.ToLower(text), "ſ", "s")
		firstEnd := len(parts[0])
		lastStart := len(text) - len(parts[len(parts)-1])
		var matched []instructionPattern
		var firstLoc []int
		for _, pattern := range instructionPatterns {
			possible := len(pattern.hints) == 0
			for _, hint := range pattern.hints {
				if strings.Contains(lower, hint) {
					possible = true
					break
				}
			}
			if !possible {
				continue
			}
			for _, loc := range pattern.re.FindAllStringIndex(text, -1) {
				if loc[0] < firstEnd && loc[1] > lastStart {
					if firstLoc == nil {
						firstLoc = loc
					}
					matched = append(matched, pattern)
					break
				}
			}
		}
		if len(matched) == 0 {
			continue
		}
		f := Finding{
			SegmentID: segments[0].ID, RuleID: "instruction-" + matched[0].id,
			Severity: SeverityHigh, Message: "Hidden text across neighboring segments " + matched[0].description + ".",
			Excerpt: excerptAround(text, firstLoc),
		}
		reasons := make(map[string]bool)
		for i, seg := range segments {
			if i > 0 {
				f.RelatedSegmentIDs = append(f.RelatedSegmentIDs, seg.ID)
			}
			for _, reason := range seg.HiddenReasons {
				if !reasons[reason] {
					reasons[reason] = true
					f.HiddenReasons = append(f.HiddenReasons, reason)
				}
			}
		}
		for _, m := range matched {
			f.MatchedRules = append(f.MatchedRules, "instruction-"+m.id)
		}
		return f, true
	}
	return Finding{}, false
}
