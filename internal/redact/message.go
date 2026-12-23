package redact

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Hidden replaces every masked value.
const Hidden = "…"

// maxMessage bounds what the rules read; the rest of a longer text is dropped.
const maxMessage = 4 << 10

// Message returns text as one masked line of at most limit bytes, or nothing
// when it cannot be made stable. Masking is best effort: it removes values
// that look private by their name or shape, and cannot recognise a bare name.
// It repeats until nothing changes, so masking its result again is a no-op.
func Message(text string, limit int) string { return settle(text, limit, mask) }

func settle(text string, limit int, mask func(string) string) string {
	for range 8 {
		next := shorten(mask(oneLine(text)), limit)
		if next == text {
			return strings.Clone(text)
		}
		text = next
	}
	return ""
}

// IsMessage reports whether text already has the shape Message returns. It
// says nothing about masking: a receiver masks again.
func IsMessage(text string, limit int) bool {
	return len(text) <= limit && utf8.ValidString(text) && !strings.ContainsFunc(text, invisible)
}

func invisible(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }

var (
	ansi = regexp.MustCompile(`(?:\x1b\[|\x{9b})[0-?]*[ -/]*[@-~]?|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[ -/]*[0-~]?`)
	// A repr or JSON string carries its line breaks as escapes.
	escaped = regexp.MustCompile(`\\+[nrt]`)
)

// oneLine removes colour codes, control and invisible characters and line
// breaks. Text beyond the bound is cut at a space, never inside a value.
func oneLine(s string) string {
	if isLine(s) {
		return s
	}
	cut := len(s) > maxMessage
	if cut {
		s = s[:maxMessage]
	}
	s = ansi.ReplaceAllString(strings.ToValidUTF8(s, "\uFFFD"), "")
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r), r == '\u2028', r == '\u2029':
			return ' '
		case invisible(r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(escaped.ReplaceAllString(s, " ")), " ")
	if cut {
		s = s[:max(0, strings.LastIndexByte(s, ' '))] + Hidden
	}
	return s
}

// isLine recognises the usual case without copying: printable ASCII with
// single inner spaces, and no backslash that could be an escape.
func isLine(s string) bool {
	if len(s) > maxMessage {
		return false
	}
	space := true
	for i := range len(s) {
		if s[i] < ' ' || s[i] > '~' || s[i] == '\\' || s[i] == ' ' && space {
			return false
		}
		space = s[i] == ' '
	}
	return !space || s == ""
}

func shorten(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	n := max(0, limit-len(Hidden))
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.TrimRight(s[:n], " "+Hidden) + Hidden
}

type rule struct {
	re   *regexp.Regexp
	with string
}

func (r rule) apply(s string) string { return r.re.ReplaceAllString(s, r.with) }

func rules(pairs ...string) []rule {
	out := make([]rule, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, rule{regexp.MustCompile(pairs[i]), pairs[i+1]})
	}
	return out
}

// Everything after ? or # in a URL or path. The sender's quote ends it.
var query = rules(
	`((?:://|/)[^\s?#"'<>]*[?#])(?:[^\s"'<>]|'[\w%&=+.-])+`, `${1}…`,
	`(\?)[\w.%~\[\]-]+=(?:[^\s"'<>]|'[\w%&=+.-])*`, `${1}…`,
)

// URL credentials without a /, ? or # inside them.
var userinfo = rules(`(://)[^\s/?#"'<>]*@`, `${1}…@`)

const jwt = `eyJ[A-Za-z0-9_-]{6,}[A-Za-z0-9_.-]*`

const person = `users?|customers?|accounts?|members?|profiles?|owners?|drivers?|players?|subscribers?|clients?|persons?|people|patients?|contacts?|devices?|uid`

// Structured text first: later rules would otherwise split these values.
var structured = slices.Concat(userinfo, query, rules(
	`(://)[^\s"'<>]*@`, `${1}…@`,
	// Database errors quote the row that caused them.
	`(Key \(.*?\)=\().*?(\) (?:already|is not|is still|is duplicated|conflicts)|\)\.?$|$)`, `${1}…${2}`,
	`(Failing row contains \().*`, `${1}…)`,
	`(?i)(\bvalues ?\().*`, `${1}…)`,
	`(Duplicate entry ').*?(' for key|$)`, `${1}…${2}`,
	`(invalid (?:input|value)[^:]{0,80}: ")[^"]*`, `${1}…`,
))

// Values recognised by shape alone, after the named ones.
var shaped = rules(
	`[\pL\pN._%+-][\pL\pN._%+'-]*(?:@|%40)[\pL\pN-]+(?:\.[\pL\pN-]+)*`, `…`,
	jwt, `…`,
	`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`, `…`,
	`/(home|Users)/[^\s/"'<>:,;)]+`, `/${1}/…`,
	`(?i)0x[0-9a-f]{6,}`, `0x…`,
)

var numeric = rules(
	`\d{1,3}(?:\.\d{1,3}){3}`, `…`,
	`(?i)\b(ip|ec2)(?:-\d{1,3}){4}`, `${1}-…`,
	`(?i)\b[0-9a-f]{12,}\b`, `…`,
	// Coordinates.
	`-?\d{1,3}\.\d{3,}, ?-?\d{1,3}\.\d{3,}`, `…`,
	`\d{1,3}\.\d{3,}°? ?([NSEW])\b`, `…${1}`,
	`(?i)\b(point ?z? ?\()[^)]*`, `${1}…`,
	`(?i)\b(lat|lng|lon|latitude|longitude) -?\d+(?:\.\d+)?`, `${1} …`,
	// People and devices: "user 12", "User #12", "/users/12", "user 'bob'".
	`(?i)\b((?:`+person+`)(?:[ _-]?(?:id|pk|no\.?|number))?(?: #?| ?[#/]))(?:\d+\b|'[^']*'|"[^"]*")`, `${1}…`,
	// Phone and card numbers.
	`\+\d[\d ().-]{5,}\d`, `…`,
	`\(\d{2,4}\) ?\d{3,4}[ -]?\d{3,4}`, `…`,
	`\b\d{3}[ .-]\d{3}[ .-]\d{4}\b`, `…`,
	`\b0\d{2,4}[ -]\d{3,4}[ -]\d{3,4}\b`, `…`,
	`\b\d{3}-\d{4}\b`, `…`,
	`\b\d{4}(?:[ -]\d{4}){2,3}\b`, `…`,
	`\p{Nd}{5,}`, `…`,
	`…{2,}`, `…`,
)

// mask is linear in its bounded input: every rule is one RE2 scan, and the
// scanners below only move forward.
func mask(s string) string {
	for _, r := range structured {
		s = r.apply(s)
	}
	s = scan(namedValue, s, maskNamed)
	s = scan(flagged, s, maskGroup)
	s = scan(spoken, s, maskSpoken)
	for _, r := range shaped {
		s = r.apply(s)
	}
	s = scan(colons, s, maskAddress)
	s = maskOpaque(s, random, nil)
	for _, r := range numeric {
		s = r.apply(s)
	}
	return s
}

// scan hides the range that find selects in each match, then continues after
// it. An empty range hides nothing and continues at its position.
func scan(re *regexp.Regexp, s string, find func(s string, m []int) (from, to int)) string {
	var out strings.Builder
	done, pos := 0, 0
	for pos < len(s) {
		m := re.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			break
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += pos
			}
		}
		from, to := find(s, m)
		if to > from {
			out.WriteString(s[done:from])
			out.WriteString(Hidden)
			done = to
		}
		pos = max(to, m[0]+1)
		for pos < len(s) && !utf8.RuneStart(s[pos]) {
			pos++
		}
	}
	if done == 0 {
		return s
	}
	out.WriteString(s[done:])
	return out.String()
}

// key=value, key: value, "key": "value", 'key': 'value', ('key', 'value'),
// key -> value, <key>value</key> and the same inside an escaped string.
var namedValue = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.$-]{0,63})(\\*["'\x60]|)[\])]? ?(!?[:=]{1,2}>?|,|-?>) ?`)

type kind int

const (
	public  kind = iota
	private      // one value
	phrase       // a value that may contain spaces
	header       // the rest of the text
)

var (
	headerKeys  = []string{"authorization", "cookie", "cookies"}
	phraseKeys  = []string{"password", "passwd", "pwd", "passphrase", "passcode", "secret"}
	strongParts = []string{"password", "passwd", "secret", "apikey", "accesskey", "privatekey", "credential", "signature", "sessionid", "csrf", "authorization", "cookie", "token"}
	weakKeys    = []string{"pass", "pw", "tokens", "key", "keys", "auth", "session", "sid", "sig", "hmac", "salt", "nonce", "dsn", "jwt", "bearer", "otp", "pin", "cvv", "cvc"}
	personal    = []string{
		"ssn", "iban", "passport",
		"user", "uid", "uuid", "guid", "username", "userid", "login", "customer", "email", "emails", "phone", "mobile", "telephone", "msisdn", "imei", "udid", "idfa", "gaid",
		"firstname", "lastname", "fullname", "surname", "nickname", "dob", "birthdate", "birthday", "address", "street", "postcode", "zipcode",
		"lat", "lng", "lon", "long", "latitude", "longitude", "coord", "coords", "coordinate", "coordinates", "latlng", "latlon", "geo",
		"params", "parameters",
	}
	idParts   = []string{"id", "ids", "pk", "uid", "uuid", "name"}
	owners    = []string{"user", "customer", "account", "member", "owner", "profile", "device", "subscriber", "driver", "rider", "player", "contact", "visitor", "client", "person", "guest", "patient", "employee", "author", "sender", "recipient", "session"}
	nameParts = []string{"first", "last", "full", "middle", "given", "family", "nick", "display"}
	// The last word shows that the name describes a value, not holds one.
	harmless = []string{"error", "errors", "exception", "failed", "failure", "warning", "type", "count", "length", "len", "size", "status", "method", "expires", "expiry", "ttl", "version", "limit", "timeout"}
)

// words splits snake_case, kebab-case, dotted and camelCase names.
func words(name string) []string {
	var out []string
	start := 0
	add := func(end int) {
		if end > start {
			out = append(out, strings.ToLower(name[start:end]))
		}
		start = end
	}
	upper := func(i int) bool { return i < len(name) && name[i] >= 'A' && name[i] <= 'Z' }
	lower := func(i int) bool { return i < len(name) && name[i] >= 'a' && name[i] <= 'z' }
	for i := range len(name) {
		switch {
		case strings.IndexByte("_.$-", name[i]) >= 0:
			add(i)
			start = i + 1
		case i > start && upper(i) && (!upper(i-1) || lower(i+1)):
			add(i)
		}
	}
	add(len(name))
	return out
}

// classify decides by the name alone, for credentials only or for personal
// values too. A bare "a.b.auth: text" is a logger or
// module name followed by a message, unless its last word is unmistakable.
func classify(name string, prose, people bool) kind {
	w := words(name)
	if len(w) == 0 {
		return public
	}
	last := w[len(w)-1]
	if slices.Contains(harmless, last) {
		return public
	}
	if slices.Contains(headerKeys, last) {
		return header
	}
	if slices.Contains(phraseKeys, last) {
		return phrase
	}
	if prose && (strings.Contains(name, ".") || last == "long") {
		return public
	}
	joined := strings.Join(w, "")
	if !people && prose && (last == "key" || last == "keys") && len(w) == 1 {
		return public // "duplicate key: 5" is not about a credential
	}
	if slices.Contains(weakKeys, last) || slices.Contains(weakKeys, joined) || slices.ContainsFunc(strongParts, func(p string) bool { return strings.Contains(joined, p) }) {
		return private
	}
	if !people {
		return public
	}
	if slices.Contains(personal, last) || slices.Contains(personal, joined) {
		return private
	}
	if len(w) > 1 && slices.Contains(idParts, last) {
		if before := w[len(w)-2]; slices.Contains(owners, before) || last == "name" && slices.Contains(nameParts, before) {
			return private
		}
	}
	return public
}

var (
	// An empty value says more than a mask, and an exception is not a value.
	noValue = regexp.MustCompile(`^(?i:none|null|nil|true|false|undefined)(?:[^\w]|$)`)
	failure = regexp.MustCompile(`^[A-Za-z_][\w.]*(?:Error|Exception|Warning|Timeout|DoesNotExist)\b`)
)

func maskNamed(s string, m []int) (int, int)  { return maskValue(s, m, true) }
func maskSecret(s string, m []int) (int, int) { return maskValue(s, m, false) }

func maskValue(s string, m []int, people bool) (int, int) {
	name, at := s[m[2]:m[3]], m[1]
	quote := s[m[4]:m[5]]
	bare := quote == ""
	sep := s[m[6]:m[7]]
	before := byte(0)
	if m[2] > 0 {
		before = s[m[2]-1]
	}
	if bare && (sep == "," || sep == ">" && before != '<') {
		return at, at
	}
	k := classify(name, bare && strings.Contains(sep, ":"), people)
	if !people && sep == "," && k != header {
		return at, at // a list of names, not a pair
	}
	rest := s[at:]
	if k == public || noValue.MatchString(rest) || k == private && failure.MatchString(rest) {
		return at, at
	}
	from, to := value(s, at)
	switch {
	case sep == ">" && bare: // <token>value</token>
		return at, until(s, at, "<")
	case from > at: // quoted or bracketed
	case before == '<' && bare: // <User: some name>
		to = until(s, to, ">")
	case k == header && bare && (before == '"' || before == '\''):
		to = until(s, to, string(before))
	case k == header && bare:
		to = len(s)
	case k == phrase && strings.Contains(sep, ":"):
		to = until(s, to, `,;)}]"`)
	}
	return from, to
}

func until(s string, i int, stops string) int {
	if n := strings.IndexAny(s[i:], stops); n >= 0 {
		return i + n
	}
	return len(s)
}

// value finds the value starting at i, keeping its surrounding quotes or
// brackets. Anything unterminated runs to the end of the text.
func value(s string, i int) (from, to int) {
	j := i
	for j < len(s) && j < i+2 && strings.IndexByte("bBfFrRuU", s[j]) >= 0 {
		j++
	}
	if from, to, _, ok := quoted(s, j); ok {
		return from, to
	}
	if i < len(s) && strings.IndexByte("([{", s[i]) >= 0 {
		if end := balanced(s, i); strings.IndexByte(")]}", s[end-1]) >= 0 && end > i+1 {
			return i + 1, end - 1
		}
		return i + 1, len(s)
	}
	if i < len(s) && s[i] == '<' {
		return i + 1, until(s, i, ">")
	}
	for j = i; j < len(s); {
		switch c := s[j]; {
		case strings.IndexByte("([{", c) >= 0:
			j = balanced(s, j)
		case strings.IndexByte(" ,;&)]}>|", c) >= 0:
			return i, j
		case (c == '"' || c == '\'' || c == '`') && !wordAt(s, j+1):
			return i, j
		default:
			j++
		}
	}
	return i, j
}

func wordAt(s string, i int) bool {
	return i >= 0 && i < len(s) && (s[i] == '_' || s[i] >= utf8.RuneSelf || s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z' || s[i] >= '0' && s[i] <= '9')
}

// quoted reads a string whose quotes may themselves be escaped. An inner
// quote is escaped more deeply than the opening one.
func quoted(s string, i int) (from, to, next int, ok bool) {
	j := i
	for j < len(s) && s[j] == '\\' {
		j++
	}
	depth := j - i
	if j == len(s) || s[j] != '"' && s[j] != '\'' && s[j] != '`' {
		return 0, 0, 0, false
	}
	q := s[j]
	if triple := strings.Repeat(string(q), 3); strings.HasPrefix(s[j:], triple) {
		from = j + 3
		if n := strings.Index(s[from:], triple); n >= 0 {
			return from, from + n, from + n + 3, true
		}
		return from, len(s), len(s), true
	}
	from = j + 1
	slashes := 0
	for j = from; j < len(s); j++ {
		switch {
		case s[j] == '\\':
			slashes++
			continue
		case s[j] == q && (depth > 0 && slashes <= depth || depth == 0 && slashes%2 == 0):
			return from, max(from, j-min(slashes, depth)), j + 1, true
		}
		slashes = 0
	}
	return from, len(s), len(s), true
}

// balanced returns the position after the bracket that closes the one at i.
func balanced(s string, i int) int {
	depth := 0
	for j := i; j < len(s); {
		switch c := s[j]; {
		case strings.IndexByte("([{", c) >= 0:
			depth++
		case strings.IndexByte(")]}", c) >= 0:
			if depth--; depth == 0 {
				return j + 1
			}
		case (c == '"' || c == '\'') && !wordAt(s, j-1):
			if _, _, next, ok := quoted(s, j); ok {
				j = next
				continue
			}
		}
		j++
	}
	return len(s)
}

// --password value
var flagged = regexp.MustCompile(`(?i)(?:^| )--?[\w-]*(?:password|passwd|pwd|secret|token|key|auth)[\w-]* ([^\s-]\S*)`)

func maskGroup(_ string, m []int) (int, int) { return m[2], m[3] }

// "Bearer abc", "password is abc", "OTP 1234". Prose after these words stays.
var spoken = regexp.MustCompile(`(?i)\b(?:(bearer)|(password|passwd|pwd|passcode|secret|otp|pin)|basic|digest|negotiate|ntlm|token|jwt|apikey|api key|session|cookie|signature)(?: is| was)? ((?:'[^']*'|"[^"]*"|[^\s'",;()\[\]{}<>]+))`)
var ordinary = regexp.MustCompile(`(?i)^(?:tokens?|auth|authentication|authorization|realm|scheme|credentials?|headers?|is|was|not|has|for|from|in|error|invalid|missing|expired|required)$`)

func maskSpoken(s string, m []int) (int, int) {
	from, to := m[6], m[7]
	v := s[from:to]
	if !wordAt(v, 0) && v[0] != '\'' && v[0] != '"' || ordinary.MatchString(v) || failure.MatchString(v) || v == Hidden {
		return from, from
	}
	digits := strings.ContainsAny(v, "0123456789")
	switch {
	case m[2] >= 0: // Bearer
	case v[0] == '\'' || v[0] == '"':
		return from + 1, to - 1
	case m[4] >= 0 && digits:
	case digits && len(v) > 4, strings.HasSuffix(v, "="), len(v) > 1 && strings.ContainsFunc(v[1:], unicode.IsUpper) && strings.ContainsFunc(v, unicode.IsLower):
	default:
		return from, from
	}
	return from, to
}

// IPv6 and MAC addresses, told apart from times and namespaces.
var colons = regexp.MustCompile(`[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*`)

func maskAddress(s string, m []int) (int, int) {
	from, to := m[0], m[1]
	for to > from && (s[to-1] == '.' || s[to-1] == ':' && (to-from < 2 || s[to-2] != ':')) {
		to--
	}
	for from < to && (s[from] == '.' || s[from] == ':' && (from+1 == to || s[from+1] != ':')) {
		from++
	}
	v := s[from:to]
	n := strings.Count(v, ":")
	if n < 2 || n < 4 && wordAt(s, from-1) {
		return m[1], m[1]
	}
	if _, err := netip.ParseAddr(v); err != nil && n < 4 || v == "::" {
		return m[1], m[1]
	}
	return from, to
}

// maskOpaque hides keys, hashes and base64: long runs that mix letters and
// digits like no identifier or path does. A run is at least ten characters of
// [A-Za-z0-9+/_-] and its padding; known reports a path segment to keep.
func maskOpaque(s string, random, known func(string) bool) string {
	var out strings.Builder
	done := 0
	for from := 0; from < len(s); {
		if !opaqueByte(s[from]) {
			from++
			continue
		}
		end := from
		for end < len(s) && opaqueByte(s[end]) {
			end++
		}
		to := end
		for to < len(s) && to < end+2 && s[to] == '=' {
			to++
		}
		if end-from >= 10 {
			if a, b := opaque(s, from, end, to, random, known); b > a {
				out.WriteString(s[done:a])
				out.WriteString(Hidden)
				done, to = b, b
			}
		}
		from = to
	}
	if done == 0 {
		return s
	}
	out.WriteString(s[done:])
	return out.String()
}

func opaqueByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '+' || c == '/' || c == '_' || c == '-'
}

// opaque returns the part of the run s[from:end], padded up to to, to hide.
func opaque(s string, from, end, to int, random, known func(string) bool) (int, int) {
	if to-from >= 16 && (to-end == 2 || to-end == 1 && !wordAt(s, to) && (to == len(s) || strings.IndexByte(` "'([{`, s[to]) < 0)) {
		return from, to
	}
	// In a path, hide only the segment. Elsewhere / may be part of a key.
	path := s[from] == '/' || from > 0 && strings.IndexByte("./:", s[from-1]) >= 0
	start := from
	for i := from; i <= end; i++ {
		if i < end && strings.IndexByte("+/_-", s[i]) < 0 {
			continue
		}
		if random(s[start:i]) {
			a := strings.LastIndexByte(s[from:start], '/') + from + 1
			b := min(end, until(s, i, "/"))
			switch {
			case known != nil && known(s[a:b]):
				i = b
			case path:
				return a, b
			default:
				return from, to
			}
		}
		start = i + 1
	}
	return end, end
}

// random reports letters and digits that alternate or simply run too long.
func random(s string) bool {
	n := alternations(s)
	return len(s) >= 10 && n >= 3 || len(s) >= 20 && n >= 1
}

func alternations(s string) int {
	digit := func(i int) bool { return s[i] >= '0' && s[i] <= '9' }
	n := 0
	for i := 1; i < len(s); i++ {
		if digit(i) != digit(i-1) {
			n++
		}
	}
	return n
}
