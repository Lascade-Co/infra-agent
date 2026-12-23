package redact

import (
	"regexp"
	"strconv"
	"strings"
)

// Limits of the readable parts of a span, in bytes.
const (
	MaxName  = 200
	maxQuery = 1000
	maxError = 500
	maxPath  = 500
)

// Text returns readable trace text as one line of at most limit bytes. Unlike
// Message it hides only credentials: secret-named values, tokens, URL user
// information and query strings. Identifiers, emails and numbers stay.
func Text(text string, limit int) string { return settle(text, limit, maskText) }

// SQL is Text for a statement whose values are already placeholders. Names,
// even secret ones, and structure stay; a literal beside a secret name goes.
func SQL(text string, limit int) string { return settle(text, limit, maskSQL) }

var (
	// user:password@ with a / in the password, but not host:80/path/a@b.
	password = rules(`(://)[^\s"'<>@/:]*:\d*[^\d\s"'<>@/][^\s"'<>]*@`, `${1}…@`)
	webToken = rules(jwt, `…`)
	uuid     = regexp.MustCompile(`^(?i:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	stems    = []string{"pass", "pw", "secret", "token", "key", "auth", "cred", "cookie", "sign", "session", "sid", "sig", "csrf", "hmac", "salt", "nonce", "dsn", "jwt", "bearer", "basic", "digest", "negotiate", "ntlm", "otp", "pin", "cvv", "cvc"}
)

func isUUID(s string) bool { return len(s) == 36 && uuid.MatchString(s) }

// longToken is stricter than random, so short references stay readable.
func longToken(s string) bool {
	n := alternations(s)
	return len(s) >= 16 && n >= 3 || len(s) >= 20 && n >= 1
}

// Every span passes here several times. Each group of rules runs only when
// the text has something it could match.
func maskText(s string) string {
	s = maskURLs(s)
	if named := strings.ContainsAny(s, ":=>,"); named || strings.Contains(s, " ") {
		lower := strings.ToLower(s)
		for _, stem := range stems {
			if strings.Contains(lower, stem) {
				if named {
					s = scan(namedValue, s, maskSecret)
				}
				s = scan(flagged, s, maskGroup)
				s = scan(spoken, s, maskSpoken)
				break
			}
		}
	}
	return maskOpaque(maskJWT(s), longToken, isUUID)
}

func maskURLs(s string) string {
	if strings.Contains(s, "://") && strings.Contains(s, "@") {
		s = userinfo[0].apply(s)
		s = password[0].apply(s)
	}
	if strings.ContainsAny(s, "?#") {
		for _, r := range query {
			s = r.apply(s)
		}
	}
	return s
}

func maskJWT(s string) string {
	if strings.Contains(s, "eyJ") {
		s = webToken[0].apply(s)
	}
	return s
}

func maskSQL(s string) string {
	if strings.Contains(s, "'") {
		s = maskLiterals(s)
	}
	s = maskJWT(maskURLs(s))
	if !strings.Contains(s, `"`) {
		return maskOpaque(s, longToken, isUUID)
	}
	// A double-quoted name can be long and generated, but it is not a value.
	parts := strings.Split(s, `"`)
	for i := 0; i < len(parts); i += 2 {
		parts[i] = maskOpaque(parts[i], longToken, isUUID)
	}
	return strings.Join(parts, `"`)
}

// maskLiterals hides every string literal of a statement that mentions a
// secret name anywhere, whatever the syntax between the two.
func maskLiterals(s string) string {
	secret := false
	for word := range strings.FieldsFuncSeq(s, func(r rune) bool {
		return r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	}) {
		if classify(word, false, false) != public {
			secret = true
			break
		}
	}
	if !secret {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); {
		q := s[i]
		if q != '\'' && q != '"' {
			out.WriteByte(q)
			i++
			continue
		}
		end := i + 1
		for end < len(s) && (s[end] != q || end+1 < len(s) && s[end+1] == q && end > i+1) {
			if q == '\'' && s[end] == '\\' {
				// Whether \' ends the literal depends on the server's settings.
				return out.String() + "'" + Hidden
			}
			if s[end] == q {
				end++
			}
			end++
		}
		switch {
		case q == '"', end == i+1:
			out.WriteString(s[i:min(end+1, len(s))])
		case end < len(s):
			out.WriteString("'" + Hidden + "'")
		default:
			out.WriteString("'" + Hidden)
		}
		i = end + 1
	}
	return out.String()
}

// Shapes of code locations, shared by spans and error logs.
const (
	MaxType     = 128
	MaxFile     = 160
	MaxFunction = 100
	MaxLine     = 10_000_000
)

var (
	exceptionType = regexp.MustCompile(`^[A-Za-z_][\w.]*$`)
	filePath      = regexp.MustCompile(`^[\pL\pN_.…+@ /-]+$`)
	functionName  = regexp.MustCompile(`^[\pL\pN_.…<>]+$`)
	database      = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,31}$`)
	address       = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]{1,253}$`)
)

func IsExceptionType(s string) bool { return len(s) <= MaxType && exceptionType.MatchString(s) }
func IsFilePath(s string) bool      { return len(s) <= MaxFile && filePath.MatchString(s) }
func IsFunction(s string) bool      { return len(s) <= MaxFunction && functionName.MatchString(s) }

// IsSpanText reports whether a span may carry this attribute, before its
// value is even looked at.
func IsSpanText(key string) bool {
	switch key {
	case "db.system.name", "db.query.text", "server.address", "url.path", "celery.task", "exception.type", "exception.message", "code.file.path", "code.line.number", "code.function.name":
		return true
	}
	return false
}

// SpanText adds the readable attributes of a span to out. Long texts are cut;
// a value with the wrong shape is dropped, never the span.
func SpanText(out, attrs map[string]string) {
	for k, v := range attrs {
		if !IsSpanText(k) {
			continue
		}
		ok := true
		switch k {
		case "db.system.name":
			ok = database.MatchString(v)
		case "db.query.text":
			v = SQL(v, maxQuery)
		case "server.address":
			ok = address.MatchString(v)
		case "url.path":
			ok = strings.HasPrefix(v, "/")
			v = Text(cutQuery(v), maxPath)
		case "celery.task":
			v = Text(v, MaxName)
		case "exception.type":
			ok = IsExceptionType(v)
		case "exception.message":
			v = Text(v, maxError)
		case "code.file.path":
			ok = IsFilePath(v)
		case "code.line.number":
			n, err := strconv.Atoi(v)
			ok = err == nil && n > 0 && n <= MaxLine && strconv.Itoa(n) == v
		case "code.function.name":
			ok = IsFunction(v)
		}
		if ok && v != "" {
			out[k] = v
		}
	}
}
