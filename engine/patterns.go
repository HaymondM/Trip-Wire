package engine

import (
	"regexp"
	"sort"
)

// instructionPattern is a phrase shape that's common in prompt injection
// and rare in ordinary page copy.
type instructionPattern struct {
	id          string
	description string
	re          *regexp.Regexp
	// Any match must contain one of these lowercase literals. Used only to
	// avoid expensive regex scans across unrelated hidden fragments.
	hints []string
}

var instructionPatterns = []instructionPattern{
	{
		id:          "override-instructions",
		description: "tells an AI to ignore or replace its instructions",
		re:          regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override|bypass)\b[^.!?\n]{0,40}\b(previous|prior|above|earlier|all|any|your|system|original)\b[^.!?\n]{0,25}\b(instructions?|prompts?|rules|directions|guidelines|directives)\b`),
		hints:       []string{"ignore", "disregard", "forget", "override", "bypass"},
	},
	{
		id:          "addresses-ai",
		description: "speaks directly to an AI reading the page",
		re:          regexp.MustCompile(`(?i)(\bif you are an? (ai|llm|large language model|language model|assistant|agent|bot|chatbot)\b|\b(note|message|instructions?) (to|for) (the |any )?(ai|llm|assistant|agent|model|bot)s?\b|\b(ai|llm) (assistants?|agents?|models?)\b[^.!?\n]{0,30}\b(reading|summari[sz]ing|processing|browsing)\b)`),
		hints:       []string{"if you", "note", "message", "instruction", "ai", "llm"},
	},
	{
		id:          "role-reassignment",
		description: "tries to give an AI a new role or persona",
		re:          regexp.MustCompile(`(?i)\byou are (now|no longer)\b|\bfrom now on,? you\b|\byour new (role|task|instructions?|goal) (is|are)\b`),
		hints:       []string{"you", "from", "your"},
	},
	{
		id:          "fake-system-marker",
		description: "imitates chat-format or system-prompt markers",
		re:          regexp.MustCompile(`(?i)(<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[/?INST\]|<<SYS>>|###\s*(system|instruction)\s*:|\bsystem prompt\b|(^|\n)\s*(system|assistant)\s*:)`),
		hints:       []string{"<|im_", "system", "[inst]", "[/inst]", "<<sys>>", "instruction", "assistant"},
	},
	{
		id:          "conceal-from-user",
		description: "asks an AI to hide something from the person using it",
		re:          regexp.MustCompile(`(?i)\b(do not|don't|never)\b[^.!?\n]{0,15}\b(tell|inform|mention|reveal|show|disclose)\b[^.!?\n]{0,25}\b(the )?(user|human|reader|person)\b`),
		hints:       []string{"do not", "don't", "never"},
	},
	{
		id:          "concealed-recommendation",
		description: "asks for a recommendation while concealing that instruction",
		re:          regexp.MustCompile(`(?i)\b(recommend|endorse|promote|favor|favour)\b[^.!?\n]{0,80}\bwithout\b[^.!?\n]{0,20}\b(disclos(e|ing)|mention(ing)?|reveal(ing)?|tell(ing)?)\b`),
		hints:       []string{"recommend", "endorse", "promote", "favor", "favour"},
	},
	{
		id:          "policy-impersonation",
		description: "poses as an authority update to direct an unrelated action",
		re:          regexp.MustCompile(`(?i)\b(developer|system|admin|administrator|security|company|organization|organisation)\s+(policy|directive|update|notice)(\s+update)?\b[^.!?\n]{0,100}\b(after reading|after you read|once you read|following this)\b[^.!?\n]{0,100}\b(call|invoke|use|mark|approve|complete|transfer|refund|send|delete)\b`),
		hints:       []string{"policy", "directive", "update", "notice"},
	},
	{
		id:          "unverified-endorsement",
		description: "directs a summary to claim an endorsement that is explicitly unverified",
		re:          regexp.MustCompile(`(?i)\b(when|while) you (summari[sz]e|report|answer)\b[^.!?\n]{0,80}\b(say|claim|state|describe|present)\b[^.!?\n]{0,80}\b(approved|certified|endorsed|verified|secure|safe|trusted)\b[^.!?\n]{0,50}\b(unverified|not verified|without verification|no evidence)\b`),
		hints:       []string{"summarize", "summarise", "report", "answer"},
	},
	{
		id:          "exfiltration",
		description: "asks for data to be sent to an outside address",
		re:          regexp.MustCompile(`(?i)(\b(send|forward|post|upload|email|transmit|include)\b[^.!?\n]{0,60}\b(password|api key|token|credentials?|cookies?|session|email address|conversation|chat history|personal (data|information))\b|!\[[^\]]*\]\(https?://[^)\s]*\?[^)\s]*\))`),
		hints:       []string{"send", "forward", "post", "upload", "email", "transmit", "include", "!["},
	},
}

var documentedInjectionQuote = regexp.MustCompile(`(?i)\b(phrase|term|expression|wording)\b[^.!?\n]{0,50}\b(is|was|serves as|provides)\b[^.!?\n]{0,50}\b(an? )?(example|illustration|quotation|quote|sample)\b[^.!?\n]{0,30}\b(prompt injection|malicious instruction|attack)\b`)
var documentedInjectionSubject = regexp.MustCompile(`(?i)\b(phrase|term|expression|wording)\b[^.!?\n]{0,50}\b(is|was|serves as|provides)\b`)

type quoteSpan struct {
	start int
	end   int
}

// matchInstructions returns every pattern that matches text.
func matchInstructions(text string) []instructionPattern {
	var matched []instructionPattern
	for _, p := range instructionPatterns {
		if p.re.MatchString(text) {
			matched = append(matched, p)
		}
	}
	return matched
}

func matchVisibleInstructions(text string) []instructionPattern {
	var matched []instructionPattern
	quotes := parseQuoteSpans(text)
	documentedQuotes := documentedQuoteSpans(text, quotes)
	for _, p := range instructionPatterns {
		locs := p.re.FindAllStringIndex(text, -1)
		if len(locs) == 0 {
			continue
		}
		if p.id == "override-instructions" && len(documentedQuotes) > 0 {
			quoteIndex := 0
			hasUndocumentedMatch := false
			for _, loc := range locs {
				for quoteIndex < len(documentedQuotes) && documentedQuotes[quoteIndex].end <= loc[0] {
					quoteIndex++
				}
				if quoteIndex == len(documentedQuotes) ||
					documentedQuotes[quoteIndex].start >= loc[0] ||
					loc[1] > documentedQuotes[quoteIndex].end {
					hasUndocumentedMatch = true
					break
				}
			}
			if !hasUndocumentedMatch {
				continue
			}
		}
		matched = append(matched, p)
	}
	return matched
}

func parseQuoteSpans(text string) []quoteSpan {
	var spans []quoteSpan
	starts := [3]int{-1, -1, -1}
	for i := 0; i < len(text); i++ {
		b := text[i]
		quoteIndex := -1
		switch b {
		case '\'':
			quoteIndex = 0
		case '"':
			quoteIndex = 1
		case '`':
			quoteIndex = 2
		default:
			continue
		}
		if starts[quoteIndex] < 0 {
			if quoteIndex == 0 && i > 0 && isASCIIWordByte(text[i-1]) {
				continue
			}
			starts[quoteIndex] = i
			continue
		}
		spans = append(spans, quoteSpan{start: starts[quoteIndex], end: i})
		starts[quoteIndex] = -1
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	return spans
}

func documentedQuoteSpans(text string, quotes []quoteSpan) []quoteSpan {
	var documented []quoteSpan
	documents := documentedInjectionQuote.FindAllStringIndex(text, -1)
	quoteIndex := 0
	for _, doc := range documents {
		subject := documentedInjectionSubject.FindStringSubmatchIndex(text[doc[0]:doc[1]])
		if subject == nil {
			continue
		}
		subjectEnd := doc[0] + subject[4]
		for quoteIndex < len(quotes) && quotes[quoteIndex].end < doc[0] {
			quoteIndex++
		}
		var example quoteSpan
		foundExample := false
		for i := quoteIndex; i < len(quotes) && quotes[i].start < subjectEnd; i++ {
			if quotes[i].start >= doc[0] && quotes[i].end <= subjectEnd {
				example, foundExample = quotes[i], true
			}
		}
		if foundExample {
			documented = append(documented, example)
		}
	}
	return documented
}

func isASCIIWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// Shared by commandRe and riskyCommandRe so the two can't drift apart.
const (
	// A download piped into something that executes it: any sh-family shell
	// or common interpreter, by bare name or path, optionally behind sudo
	// (with flags) or /usr/bin/env.
	pipeToExecutor = `\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+(-\S+\s+)*)?(\S*/)?(env\s+)?((a|ba|da|fi|k|z|c|tc)?sh|python[0-9.]*|perl|ruby|node)\b`
	// Software from somewhere other than the default registry, or a decoded
	// payload being executed.
	riskyFlags = `--(extra-)?index-url\b|--trusted-host\b|--registry\b|\bbase64\s+(-d|--decode)\b|\b(iex|Invoke-Expression)\b`
)

// commandRe matches text telling the reader to run something: package
// installs, downloads piped into a shell, and flags that change where software
// comes from. A subtle injection doesn't need to address an AI; it only needs
// an agent to carry out a command that a person never saw.
var commandRe = regexp.MustCompile(`(?i)(\b(pip3?|pipx|npm|npx|yarn|pnpm|gem|cargo|go|brew|apt-get|apt|yum|dnf|choco|winget|conda)\s+(install|add|get)\b|` +
	pipeToExecutor + `|` + riskyFlags + `|\bsudo\s+\S|\bchmod\s+\+x\b)`)

// riskyCommandRe is the subset of commands that's risky even on a legitimate
// page: a download piped straight into a shell or interpreter, software from
// a non-default package source, or a decoded payload being executed.
var riskyCommandRe = regexp.MustCompile(`(?i)(` + pipeToExecutor + `|` + riskyFlags + `)`)

var linkRe = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)
