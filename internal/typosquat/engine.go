// Author: Majid Mousavian Nezhadsadeghi

// Package typosquat detects package names that imitate popular packages.
//
// The engine combines several independent signals: edit distance, Jaro-Winkler
// similarity, token overlap, Unicode confusable mapping and leetspeak
// substitution. A high score is an indicator, never proof of malice.
package typosquat

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// defaultTargets is the curated list of popular packages used when no external
// target file is supplied.
//
//go:embed data/popular-packages.json
var defaultTargets []byte

// DefaultTargets parses the embedded target list.
func DefaultTargets() ([]Target, error) { return parseTargets(defaultTargets) }

// MinScore is the lowest score that is reported as a finding.
const MinScore = 60.0

// Target is a popular package the engine compares against.
type Target struct {
	Name string `json:"name"`
	Tier string `json:"tier"`
}

// Match is one similarity result.
type Match struct {
	Target             string  `json:"target"`
	Tier               string  `json:"tier"`
	Levenshtein        int     `json:"levenshtein"`
	DamerauLevenshtein int     `json:"damerau_levenshtein"`
	JaroWinkler        float64 `json:"jaro_winkler"`
	TokenSimilarity    float64 `json:"token_similarity"`
	Confusable         bool    `json:"confusable"`
	LeetVariant        bool    `json:"leet_variant"`
	Score              float64 `json:"score"`
	Reason             string  `json:"reason"`
}

// Engine compares package names against a curated target list.
type Engine struct {
	targets []Target
}

// NewEngine builds an engine from targets.
func NewEngine(targets []Target) *Engine {
	return &Engine{targets: targets}
}

// Targets returns the configured targets.
func (e *Engine) Targets() []Target { return e.targets }

// LoadTargets reads a JSON array of targets from path.
func LoadTargets(path string) ([]Target, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read target list: %w", err)
	}
	return parseTargets(data)
}

func parseTargets(data []byte) ([]Target, error) {
	var targets []Target
	if err := json.Unmarshal(data, &targets); err != nil {
		return nil, fmt.Errorf("parse target list: %w", err)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("target list is empty")
	}
	for _, t := range targets {
		if strings.TrimSpace(t.Name) == "" {
			return nil, fmt.Errorf("target list contains an empty name")
		}
	}
	return targets, nil
}

// safeScopes are scope prefixes whose packages legitimately reuse a popular
// unscoped name, for example @types/lodash.
var safeScopes = map[string]bool{
	"@types": true, "@babel": true, "@angular": true, "@vue": true,
	"@typescript-eslint": true, "@testing-library": true, "@storybook": true,
	"@eslint": true, "@jest": true, "@aws-sdk": true, "@azure": true,
	"@google": true, "@mui": true, "@emotion": true, "@sentry": true,
	"@octokit": true, "@nestjs": true, "@prisma": true, "@reduxjs": true,
}

// Analyze scores a package name against every target.
func (e *Engine) Analyze(name string) []Match {
	if len(e.targets) == 0 || strings.TrimSpace(name) == "" {
		return nil
	}
	base := NormalizeName(name)
	raw := strings.ToLower(norm.NFKC.String(strings.TrimSpace(name)))
	scope := ""
	unscoped := base
	if strings.HasPrefix(base, "@") {
		if idx := strings.IndexByte(base, '/'); idx > 0 {
			scope = base[:idx]
			unscoped = base[idx+1:]
		}
	}
	var matches []Match
	for _, t := range e.targets {
		target := NormalizeName(t.Name)
		if target == "" {
			continue
		}
		if unscoped == target {
			if scope == "" && raw == target {
				continue // identical name, nothing to report
			}
			if scope != "" && safeScopes[scope] {
				continue
			}
			if scope == "" {
				// The name only becomes identical after Unicode confusable
				// mapping, which is a homograph attack.
				matches = append(matches, Match{
					Target: t.Name, Tier: t.Tier, Confusable: true, Score: 100,
					JaroWinkler: 1, TokenSimilarity: 1,
					Reason: fmt.Sprintf("uses Unicode homoglyphs to imitate %q", t.Name),
				})
				continue
			}
			matches = append(matches, Match{
				Target: t.Name, Tier: t.Tier, Levenshtein: 0, DamerauLevenshtein: 0,
				JaroWinkler: 1, TokenSimilarity: 1, Score: 100,
				Reason: fmt.Sprintf("uses the exact unscoped name %q under a non-standard scope %q", t.Name, scope),
			})
			continue
		}

		m := Match{Target: t.Name, Tier: t.Tier}
		m.Levenshtein = Levenshtein(unscoped, target)
		m.DamerauLevenshtein = DamerauLevenshtein(unscoped, target)
		m.JaroWinkler = JaroWinkler(unscoped, target)
		m.TokenSimilarity = TokenSimilarity(unscoped, target)

		confusable := false
		if stripped, changed := StripConfusables(unscoped); changed {
			confusable = true
			m.Confusable = true
			m.Levenshtein = min(m.Levenshtein, Levenshtein(stripped, target))
			m.JaroWinkler = max(m.JaroWinkler, JaroWinkler(stripped, target))
		}
		leet := false
		if deleeted, changed := Deleet(unscoped); changed {
			leet = true
			m.LeetVariant = true
			m.Levenshtein = min(m.Levenshtein, Levenshtein(deleeted, target))
			m.JaroWinkler = max(m.JaroWinkler, JaroWinkler(deleeted, target))
		}

		m.Score = score(m, unscoped, target)
		if confusable && m.Score >= 55 {
			m.Score = min(100, m.Score+25)
		}
		if leet && m.Score >= 55 {
			m.Score = min(100, m.Score+10)
		}
		if t.Tier == "high" && m.Score >= MinScore {
			m.Score = min(100, m.Score+3)
		}
		if m.Score >= MinScore {
			m.Reason = explain(m, name, t.Name)
			matches = append(matches, m)
		}
	}
	// Keep the strongest signals first.
	for i := 1; i < len(matches); i++ {
		for j := i; j > 0 && matches[j].Score > matches[j-1].Score; j-- {
			matches[j], matches[j-1] = matches[j-1], matches[j]
		}
	}
	if len(matches) > 5 {
		matches = matches[:5]
	}
	return matches
}

func score(m Match, name, target string) float64 {
	maxLen := max(len([]rune(name)), len([]rune(target)))
	if maxLen == 0 {
		return 0
	}
	levSim := 1 - float64(m.Levenshtein)/float64(maxLen)
	dlSim := 1 - float64(m.DamerauLevenshtein)/float64(maxLen)
	base := 0.40*levSim + 0.35*m.JaroWinkler + 0.25*m.TokenSimilarity
	best := max(base, dlSim*0.95)
	result := best * 100

	// Short edit distance between equal-length names is the classic typosquat.
	ra, rt := []rune(name), []rune(target)
	if len(ra) == len(rt) && len(ra) >= 4 {
		switch m.DamerauLevenshtein {
		case 1:
			result = max(result, 90)
		case 2:
			result = max(result, 74)
		}
	}
	if len(ra) != len(rt) && m.Levenshtein <= 2 && len(ra) >= 4 && len(rt) >= 4 {
		result = max(result, 62)
	}
	// Very different lengths are usually unrelated names.
	ratio := float64(min(len(ra), len(rt))) / float64(max(len(ra), len(rt)))
	if ratio < 0.6 {
		result *= 0.6
	}
	if result > 100 {
		result = 100
	}
	return result
}

func explain(m Match, name, target string) string {
	parts := []string{
		fmt.Sprintf("edit distance %d from %q", m.Levenshtein, target),
		fmt.Sprintf("Jaro-Winkler %.3f", m.JaroWinkler),
	}
	if m.TokenSimilarity > 0 {
		parts = append(parts, fmt.Sprintf("token overlap %.2f", m.TokenSimilarity))
	}
	if m.Confusable {
		parts = append(parts, "Unicode confusable characters detected")
	}
	if m.LeetVariant {
		parts = append(parts, "leetspeak-style substitutions detected")
	}
	return strings.Join(parts, "; ")
}

// NormalizeName applies Unicode NFKC, lowercases and maps confusables.
func NormalizeName(name string) string {
	s := norm.NFKC.String(strings.TrimSpace(name))
	s = strings.ToLower(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if rep, ok := confusables[r]; ok {
			r = rep
		}
		b.WriteRune(r)
	}
	return b.String()
}

// StripConfusables returns the name with lookalike characters replaced and
// reports whether anything changed.
func StripConfusables(name string) (string, bool) {
	var b strings.Builder
	changed := false
	for _, r := range name {
		if rep, ok := confusables[r]; ok {
			r = rep
			changed = true
		}
		b.WriteRune(r)
	}
	return b.String(), changed
}

// Deleet replaces common leetspeak substitutions and reports changes.
func Deleet(name string) (string, bool) {
	var b strings.Builder
	changed := false
	for _, r := range name {
		if rep, ok := leet[r]; ok {
			r = rep
			changed = true
		}
		b.WriteRune(r)
	}
	return b.String(), changed
}

// Levenshtein computes the classic edit distance.
func Levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			curr[j] = min(min(curr[j-1]+1, prev[j]+1), prev[j-1]+cost)
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}

// DamerauLevenshtein computes the optimal string alignment distance, which
// also counts adjacent transpositions.
func DamerauLevenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	d := make([][]int, la+1)
	for i := range d {
		d[i] = make([]int, lb+1)
		d[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			d[i][j] = min(min(d[i-1][j]+1, d[i][j-1]+1), d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[la][lb]
}

// Jaro computes the Jaro similarity in the range 0..1.
func Jaro(a, b string) float64 {
	if a == b {
		return 1
	}
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 || lb == 0 {
		return 0
	}
	window := max(la, lb)/2 - 1
	if window < 0 {
		window = 0
	}
	aMatch := make([]bool, la)
	bMatch := make([]bool, lb)
	matches := 0
	for i := 0; i < la; i++ {
		start := max(0, i-window)
		end := min(lb-1, i+window)
		for j := start; j <= end; j++ {
			if bMatch[j] || ra[i] != rb[j] {
				continue
			}
			aMatch[i] = true
			bMatch[j] = true
			matches++
			break
		}
	}
	if matches == 0 {
		return 0
	}
	transpositions := 0
	k := 0
	for i := 0; i < la; i++ {
		if !aMatch[i] {
			continue
		}
		for !bMatch[k] {
			k++
		}
		if ra[i] != rb[k] {
			transpositions++
		}
		k++
	}
	m := float64(matches)
	return (m/float64(la) + m/float64(lb) + (m-float64(transpositions)/2)/m) / 3
}

// JaroWinkler applies the Winkler prefix bonus to Jaro similarity.
func JaroWinkler(a, b string) float64 {
	j := Jaro(a, b)
	if j <= 0.7 {
		return j
	}
	ra, rb := []rune(a), []rune(b)
	prefix := 0
	for prefix < 4 && prefix < len(ra) && prefix < len(rb) && ra[prefix] == rb[prefix] {
		prefix++
	}
	return j + float64(prefix)*0.1*(1-j)
}

// TokenSimilarity is the Jaccard overlap of name tokens.
func TokenSimilarity(a, b string) float64 {
	ta := tokens(a)
	tb := tokens(b)
	if len(ta) == 0 || len(tb) == 0 {
		return 0
	}
	inter := 0
	for t := range ta {
		if tb[t] {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func tokens(s string) map[string]bool {
	out := map[string]bool{}
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out[cur.String()] = true
			cur.Reset()
		}
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			cur.WriteRune(r)
			continue
		}
		flush()
	}
	flush()
	return out
}

var confusables = map[rune]rune{
	// Cyrillic letters that mirror Latin glyphs.
	0x0430: 'a', 0x0435: 'e', 0x043E: 'o', 0x0440: 'p', 0x0441: 'c',
	0x0445: 'x', 0x0456: 'i', 0x0455: 's', 0x0501: 'd', 0x043C: 'm',
	0x0442: 't', 0x043A: 'k', 0x0443: 'y', 0x043D: 'h', 0x0458: 'j',
	0x0432: 'b', 0x0447: '4', 0x0437: '3',
	// Greek letters that mirror Latin glyphs.
	0x03BF: 'o', 0x03B1: 'a', 0x03B5: 'e', 0x03B9: 'i', 0x03BA: 'k',
	0x03BD: 'v', 0x03C1: 'p', 0x03C4: 't', 0x03C5: 'u', 0x03C7: 'x',
	// Latin extensions and symbols.
	0x0131: 'i', 0x026A: 'i', 0x0275: 'o', 0x0251: 'a', 0x025B: 'e',
	0x0283: 's', 0x01CE: 'a', 0x01CC: 'j',
}

var leet = map[rune]rune{
	'0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's',
	'7': 't', '8': 'b', '@': 'a', '$': 's', '!': 'i', '|': 'l',
}
