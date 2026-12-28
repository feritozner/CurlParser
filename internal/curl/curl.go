// Package curl converts cURL commands (bash/zsh, Windows cmd, PowerShell/curl.exe)
// into a raw HTTP request, preserving binary payloads and reading local upload files.
package curl

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"curlp/internal/request"
)

const maxUploadFileBytes = 25 << 20 // 25 MB safety cap when reading @file references

// Result is a cURL command converted to a request.
type Result struct {
	Method   string      `json:"method"`
	Target   string      `json:"target"`
	Path     string      `json:"path"`
	Headers  [][2]string `json:"headers"`
	Body     string      `json:"body"`
	Raw      string      `json:"raw"`
	RawB64   string      `json:"raw_b64"`
	RawBytes []byte      `json:"-"`
	Insecure bool        `json:"insecure"`
	Follow   bool        `json:"follow"`
	Timeout  int         `json:"timeout"`
	Warnings []string    `json:"warnings"`
}

const (
	shPosix = iota
	shCmd
	shPowerShell
)

var (
	reCmd        = regexp.MustCompile(`\^\r?\n|\^"`)
	reCmdNL      = regexp.MustCompile(`\^\r?\n`)
	reCaret      = regexp.MustCompile(`\^(.)`)
	reBTNL       = regexp.MustCompile("`\\r?\\n")
	rePromptLine = regexp.MustCompile(`^(?:PS\s+[^>]+>\s*|\$\s+|>\s+)`)
)

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

// Options that consume a value and change the request.
var withArg = set("-X", "--request", "-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--data-ascii",
	"--data-urlencode", "--url-query", "--json", "-F", "--form", "--form-string", "-T", "--upload-file", "-u", "--user", "-b", "--cookie",
	"-A", "--user-agent", "-e", "--referer", "--url", "-m", "--max-time", "--oauth2-bearer")

// Options that consume a value but are irrelevant for replaying a request.
var skipArg = set("-o", "--output", "-w", "--write-out", "-x", "--proxy", "--max-redirs", "--connect-timeout",
	"--cacert", "--cert", "-E", "--key", "--resolve", "--retry", "-K", "--config", "--proto", "--interface", "-c", "--cookie-jar",
	"-D", "--dump-header", "--limit-rate", "--proxy-user", "-U", "--connect-to", "--dns-servers", "--cert-type", "--keepalive-time",
	"--ciphers", "--tls-max", "--curves", "--pinnedpubkey", "--key-type", "--pass", "--engine", "--crlfile", "--issuercert",
	"--capath", "--proxy-cacert", "--proxy-cert", "--proxy-key", "--noproxy", "--doh-url", "--unix-socket", "--abstract-unix-socket",
	"--local-port", "--retry-delay", "--retry-max-time", "--speed-time", "-y", "--speed-limit", "-Y", "--expect100-timeout",
	"--happy-eyeballs-timeout-ms", "-r", "--range", "-z", "--time-cond", "-Q", "--quote", "--aws-sigv4", "--etag-compare", "--etag-save",
	"--dns-interface", "--dns-ipv4-addr", "--dns-ipv6-addr", "--oauth2-token", "--login-options", "--sasl-authzid")

// Ignored options worth reporting, because the replay will differ from the real command.
var warnIgnored = set("-x", "--proxy", "--cacert", "--cert", "-E", "--key", "--resolve", "--connect-to", "-K", "--config")

/* ---------------- byte-accurate tokenizer ---------------- */

func hexValStr(s string, i, n int) (v, used int) {
	for used < n && i+used < len(s) {
		d := strings.IndexByte("0123456789abcdef", byte(unicode.ToLower(rune(s[i+used]))))
		if d < 0 {
			break
		}
		v = v*16 + d
		used++
	}
	return
}

func octValStr(s string, i, n int) (v, used int) {
	for used < n && i+used < len(s) {
		c := s[i+used]
		if c < '0' || c > '7' {
			break
		}
		v = v*8 + int(c-'0')
		used++
	}
	return
}

func skipNL(s string, i int) int {
	if i < len(s) && s[i] == '\\' {
		if i+1 < len(s) && s[i+1] == '\n' {
			return i + 2
		}
		if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
			return i + 3
		}
	}
	return i
}

// tokenize splits a shell command into byte-exact tokens (preserving raw binary bytes in $'...').
func tokenize(src string, mode int) [][]byte {
	var out [][]byte
	var cur bytes.Buffer
	has := false
	push := func() {
		if has {
			b := make([]byte, cur.Len())
			copy(b, cur.Bytes())
			out = append(out, b)
			cur.Reset()
			has = false
		}
	}

	for i := 0; i < len(src); {
		if mode != shPowerShell {
			if next := skipNL(src, i); next != i {
				i = next
				continue
			}
		}
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			push()
			i++

		case c == '\'':
			i++
			has = true
			for i < len(src) {
				if src[i] == '\'' {
					if mode == shPowerShell && i+1 < len(src) && src[i+1] == '\'' {
						cur.WriteByte('\'')
						i += 2
						continue
					}
					break
				}
				cur.WriteByte(src[i])
				i++
			}
			if i < len(src) {
				i++ // closing quote
			}

		case c == '$' && mode == shPosix && i+1 < len(src) && src[i+1] == '\'': // ANSI-C quoting: $'...'
			i += 2
			has = true
			for i < len(src) && src[i] != '\'' {
				if src[i] == '\\' && i+1 < len(src) {
					n := src[i+1]
					i += 2
					switch {
					case n == 'a':
						cur.WriteByte('\a')
					case n == 'b':
						cur.WriteByte('\b')
					case n == 'e' || n == 'E':
						cur.WriteByte(0x1b)
					case n == 'f':
						cur.WriteByte('\f')
					case n == 'n':
						cur.WriteByte('\n')
					case n == 'r':
						cur.WriteByte('\r')
					case n == 't':
						cur.WriteByte('\t')
					case n == 'v':
						cur.WriteByte('\v')
					case n == '\\' || n == '\'' || n == '"' || n == '?':
						cur.WriteByte(n)
					case n >= '0' && n <= '7': // octal byte escape: \0, \000 .. \377
						v, k := octValStr(src, i-1, 3)
						cur.WriteByte(byte(v & 0xff))
						i = (i - 1) + k
					case n == 'x': // single raw byte: \x89, \x00, \xff
						if v, k := hexValStr(src, i, 2); k > 0 {
							cur.WriteByte(byte(v))
							i += k
						} else {
							cur.WriteString(`\x`)
						}
					case n == 'u':
						if v, k := hexValStr(src, i, 4); k > 0 {
							var buf [utf8.UTFMax]byte
							w := utf8.EncodeRune(buf[:], rune(v))
							cur.Write(buf[:w])
							i += k
						} else {
							cur.WriteString(`\u`)
						}
					case n == 'U':
						if v, k := hexValStr(src, i, 8); k > 0 {
							var buf [utf8.UTFMax]byte
							w := utf8.EncodeRune(buf[:], rune(v))
							cur.Write(buf[:w])
							i += k
						} else {
							cur.WriteString(`\U`)
						}
					case n == 'c' && i < len(src): // \cX control character
						cur.WriteByte(src[i] & 0x1f)
						i++
					default:
						cur.WriteByte(n)
					}
					continue
				}
				cur.WriteByte(src[i])
				i++
			}
			if i < len(src) {
				i++
			}

		case c == '"':
			i++
			has = true
			for i < len(src) {
				if src[i] == '"' {
					if (mode == shCmd || mode == shPowerShell) && i+1 < len(src) && src[i+1] == '"' {
						cur.WriteByte('"')
						i += 2
						continue
					}
					break
				}
				if mode != shPowerShell {
					if next := skipNL(src, i); next != i {
						i = next
						continue
					}
				}
				if mode == shPowerShell && src[i] == '`' && i+1 < len(src) {
					n := src[i+1]
					i += 2
					switch n {
					case 'n':
						cur.WriteByte('\n')
					case 't':
						cur.WriteByte('\t')
					case 'r':
						cur.WriteByte('\r')
					case '0':
						cur.WriteByte(0)
					default:
						cur.WriteByte(n)
					}
					continue
				}
				if mode != shPowerShell && src[i] == '\\' && i+1 < len(src) && strings.ContainsRune("\"\\$`", rune(src[i+1])) {
					cur.WriteByte(src[i+1])
					i += 2
					continue
				}
				cur.WriteByte(src[i])
				i++
			}
			if i < len(src) {
				i++
			}

		case c == '\\' && mode != shPowerShell:
			if i+1 < len(src) {
				cur.WriteByte(src[i+1])
				has = true
			}
			i += 2

		case c == '`' && mode == shPowerShell:
			if i+1 < len(src) {
				cur.WriteByte(src[i+1])
				has = true
			}
			i += 2

		default:
			cur.WriteByte(c)
			has = true
			i++
		}
	}
	push()
	return out
}

func detectShell(s string) int {
	switch {
	case reCmd.MatchString(s) || strings.Contains(s, `"{""`) || strings.Contains(s, `""}"`):
		return shCmd // Windows cmd "Copy as cURL": ^ line breaks, ^" and "" escapes
	case reBTNL.MatchString(s) || strings.HasPrefix(strings.ToLower(s), "curl.exe"):
		return shPowerShell // backtick line breaks / curl.exe
	}
	return shPosix // bash, zsh, Chrome/Firefox/DevTools "Copy as cURL"
}

/* ---------------- file & form helpers ---------------- */

func expandPath(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func readLocalFile(path string) ([]byte, error) {
	p := expandPath(path)
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory", path)
	}
	if st.Size() > maxUploadFileBytes {
		return nil, fmt.Errorf("%s exceeds %d MB limit", path, maxUploadFileBytes>>20)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxUploadFileBytes+1))
}

func detectMime(filename string, data []byte) string {
	if ext := filepath.Ext(filename); ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			if mediaType, _, err := mime.ParseMediaType(ct); err == nil && mediaType != "" {
				return mediaType
			}
			return ct
		}
	}
	if len(data) > 0 {
		ct := http.DetectContentType(data)
		if mediaType, _, err := mime.ParseMediaType(ct); err == nil && mediaType != "" {
			return mediaType
		}
		return ct
	}
	return "application/octet-stream"
}

// splitFormSegments splits a -F value on ';' outside double quotes.
func splitFormSegments(s string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && inQuote && i+1 < len(s) {
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if c == ';' && !inQuote {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	parts = append(parts, cur.String())
	return parts
}

func unquoteVal(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

type formEntry struct {
	raw     []byte
	literal bool // true for --form-string
}

/* ---------------- option parsing ---------------- */

type opts struct {
	method                          string
	urls                            []string
	urlQueries                      [][]byte
	headers                         [][2]string
	data                            [][]byte
	form                            []formEntry
	uploadFile                      string
	get, head, insecure, follow, js bool
	timeout                         int
	user, bearer                    string
	warnings                        []string
}

func (o *opts) warn(format string, a ...any) {
	o.warnings = append(o.warnings, fmt.Sprintf(format, a...))
}

func (o *opts) urlencArg(v []byte) []byte {
	s := string(v)
	// curl --data-urlencode supports: content, =content, name=content, @file, name@file
	if at := strings.IndexByte(s, '@'); at >= 0 && !strings.Contains(s[:at], "=") {
		name := s[:at]
		filePath := s[at+1:]
		data, err := readLocalFile(filePath)
		if err != nil {
			o.warn("--data-urlencode @%s: could not read file (%v); kept reference as text", filePath, err)
			return []byte(url.QueryEscape(s))
		}
		enc := url.QueryEscape(string(data))
		if name != "" {
			return []byte(name + "=" + enc)
		}
		return []byte(enc)
	}
	if i := strings.IndexByte(s, '='); i >= 0 {
		name := s[:i]
		val := s[i+1:]
		if name != "" {
			return []byte(name + "=" + url.QueryEscape(val))
		}
		return []byte(url.QueryEscape(val))
	}
	return []byte(url.QueryEscape(s))
}

func (o *opts) apply(f string, vb []byte) {
	v := string(vb)
	switch f {
	case "-X", "--request":
		o.method = strings.ToUpper(v)
	case "-H", "--header":
		if strings.HasPrefix(v, "@") {
			data, err := readLocalFile(v[1:])
			if err != nil {
				o.warn("header file %s could not be read (%v)", v, err)
				return
			}
			for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
				if i := strings.Index(line, ":"); i > 0 {
					o.headers = append(o.headers, [2]string{strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])})
				}
			}
			return
		}
		if i := strings.Index(v, ":"); i > 0 {
			o.headers = append(o.headers, [2]string{strings.TrimSpace(v[:i]), strings.TrimSpace(v[i+1:])})
		} else if strings.HasSuffix(v, ";") && len(v) > 1 { // "Name;" means: send an empty header
			o.headers = append(o.headers, [2]string{strings.TrimSuffix(v, ";"), ""})
		}
	case "-d", "--data", "--data-ascii":
		if len(vb) > 1 && vb[0] == '@' {
			filePath := unquoteVal(string(vb[1:]))
			if data, err := readLocalFile(filePath); err == nil {
				// curl -d @file strips CR and LF characters
				cleaned := bytes.Map(func(r rune) rune {
					if r == '\r' || r == '\n' {
						return -1
					}
					return r
				}, data)
				o.data = append(o.data, cleaned)
				return
			} else {
				o.warn("%s @%s: file not found locally (%v), kept reference as text", f, filePath, err)
			}
		}
		o.data = append(o.data, vb)
	case "--data-raw":
		o.data = append(o.data, vb)
	case "--data-binary":
		if len(vb) > 1 && vb[0] == '@' {
			filePath := unquoteVal(string(vb[1:]))
			if data, err := readLocalFile(filePath); err == nil {
				o.data = append(o.data, data)
				return
			} else {
				o.warn("--data-binary @%s: file not found locally (%v) — use 'Upload File' to attach it", filePath, err)
			}
		}
		o.data = append(o.data, vb)
	case "--data-urlencode":
		o.data = append(o.data, o.urlencArg(vb))
	case "--url-query":
		o.urlQueries = append(o.urlQueries, o.urlencArg(vb))
	case "--json":
		if len(vb) > 1 && vb[0] == '@' {
			filePath := unquoteVal(string(vb[1:]))
			if data, err := readLocalFile(filePath); err == nil {
				o.data = append(o.data, data)
				o.js = true
				return
			}
		}
		o.data = append(o.data, vb)
		o.js = true
	case "-F", "--form":
		o.form = append(o.form, formEntry{raw: vb, literal: false})
	case "--form-string":
		o.form = append(o.form, formEntry{raw: vb, literal: true})
	case "-T", "--upload-file":
		o.uploadFile = unquoteVal(v)
	case "-u", "--user":
		o.user = v
	case "--oauth2-bearer":
		o.bearer = v
	case "-b", "--cookie":
		if strings.Contains(v, "=") {
			o.headers = append(o.headers, [2]string{"Cookie", v})
		} else if data, err := readLocalFile(v); err == nil {
			o.headers = append(o.headers, [2]string{"Cookie", strings.TrimSpace(string(data))})
		} else {
			o.warn("cookie file %s was not read", v)
		}
	case "-A", "--user-agent":
		o.headers = append(o.headers, [2]string{"User-Agent", v})
	case "-e", "--referer":
		o.headers = append(o.headers, [2]string{"Referer", v})
	case "--url":
		o.urls = append(o.urls, v)
	case "-m", "--max-time":
		if n, err := strconv.ParseFloat(v, 64); err == nil {
			o.timeout = int(math.Ceil(n))
		}
	case "-I", "--head":
		o.head = true
	case "-G", "--get":
		o.get = true
	case "-k", "--insecure":
		o.insecure = true
	case "-L", "--location":
		o.follow = true
	default:
		if warnIgnored[f] {
			o.warn("option %s is ignored (the request is replayed without it)", f)
		}
	}
}

func baseName(s string) string {
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	return s
}

func stripCommentsAndPrompt(input string) string {
	lines := strings.Split(strings.TrimSpace(input), "\n")
	for len(lines) > 0 {
		trimmed := strings.TrimSpace(lines[0])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			lines = lines[1:]
			continue
		}
		break
	}
	src := strings.TrimSpace(strings.Join(lines, "\n"))
	return rePromptLine.ReplaceAllString(src, "")
}

// Parse converts a cURL command (bash, zsh, Windows cmd, PowerShell/curl.exe) to a request.
func Parse(input string) (*Result, error) {
	src := stripCommentsAndPrompt(input)
	mode := detectShell(src)
	switch mode {
	case shCmd:
		src = reCaret.ReplaceAllString(reCmdNL.ReplaceAllString(src, " "), "$1")
	case shPowerShell:
		src = reBTNL.ReplaceAllString(src, " ")
	}

	t := tokenize(src, mode)
	if mode == shPowerShell { // curl.exe receives \" as a literal quote
		for i := range t {
			t[i] = bytes.ReplaceAll(t[i], []byte(`\"`), []byte(`"`))
		}
	}
	if len(t) == 0 {
		return nil, errors.New("the command is empty")
	}
	if b := strings.ToLower(baseName(string(t[0]))); b != "curl" && b != "curl.exe" {
		return nil, errors.New(`the command must start with "curl"`)
	}

	o := &opts{}
	for i := 1; i < len(t); i++ {
		ab := t[i]
		a := string(ab)
		switch {
		case a == "-" || a == "--":
			// stdin marker / end of options
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := a, []byte(nil), false
			if eq := bytes.IndexByte(ab, '='); eq > 0 {
				name, val, hasVal = string(ab[:eq]), ab[eq+1:], true
			}
			if withArg[name] || skipArg[name] {
				if !hasVal && i+1 < len(t) {
					i++
					val = t[i]
				}
				o.apply(name, val)
			} else {
				o.apply(a, nil)
			}
		case len(ab) > 1 && ab[0] == '-':
			for k := 1; k < len(ab); k++ { // clusters (-sSLk) and attached values (-XPOST, -H'A: b')
				f := "-" + string(ab[k])
				if withArg[f] || skipArg[f] {
					val := ab[k+1:]
					if len(val) == 0 && i+1 < len(t) {
						i++
						val = t[i]
					}
					o.apply(f, val)
					break
				}
				o.apply(f, nil)
			}
		default:
			if b := strings.ToLower(baseName(a)); (b == "curl" || b == "curl.exe") && len(o.urls) > 0 && i+1 < len(t) {
				o = &opts{}
				o.warn("multiple curl commands detected, parsed the latest command")
				continue
			}
			o.urls = append(o.urls, a)
		}
	}
	return o.build()
}

func (o *opts) buildMultipart() ([]byte, string) {
	boundary := "----curlp" + strconv.FormatInt(time.Now().UnixNano(), 16)
	var b bytes.Buffer
	for _, fe := range o.form {
		eq := bytes.IndexByte(fe.raw, '=')
		var name string
		var rest []byte
		if eq >= 0 {
			name = string(fe.raw[:eq])
			rest = fe.raw[eq+1:]
		} else {
			name = string(fe.raw)
		}

		disp := `form-data; name="` + name + `"`
		partCT := ""
		var partBody []byte
		var extraHeaders []string

		if fe.literal {
			partBody = rest
		} else {
			segs := splitFormSegments(string(rest))
			valSpec := segs[0]
			customFilename := ""
			hasCustomFilename := false
			for _, mod := range segs[1:] {
				mk, mv, ok := strings.Cut(strings.TrimSpace(mod), "=")
				if !ok {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(mk)) {
				case "type":
					partCT = unquoteVal(mv)
				case "filename":
					customFilename = unquoteVal(mv)
					hasCustomFilename = true
				case "headers":
					extraHeaders = append(extraHeaders, unquoteVal(mv))
				}
			}

			if strings.HasPrefix(valSpec, "@") || strings.HasPrefix(valSpec, "<") {
				isUpload := valSpec[0] == '@'
				filePath := unquoteVal(valSpec[1:])
				fname := baseName(filePath)
				if hasCustomFilename {
					fname = customFilename
				}
				if isUpload {
					disp += `; filename="` + fname + `"`
				} else if hasCustomFilename {
					disp += `; filename="` + customFilename + `"`
				}
				data, err := readLocalFile(filePath)
				if err != nil {
					o.warn("upload file %q could not be read locally (%v) — attach the file in the Request pane", filePath, err)
					if partCT == "" && isUpload {
						partCT = detectMime(fname, nil)
					}
					partBody = []byte{}
				} else {
					partBody = data
					if partCT == "" && isUpload {
						partCT = detectMime(fname, data)
					}
				}
			} else {
				// Non-file field; recover exact bytes before ';' modifiers if only 1 segment
				if len(segs) == 1 {
					partBody = rest
				} else {
					partBody = []byte(unquoteVal(valSpec))
				}
				if hasCustomFilename {
					disp += `; filename="` + customFilename + `"`
				}
			}
		}

		b.WriteString("--" + boundary + "\r\nContent-Disposition: " + disp + "\r\n")
		if partCT != "" {
			b.WriteString("Content-Type: " + partCT + "\r\n")
		}
		for _, eh := range extraHeaders {
			if strings.Contains(eh, ":") {
				b.WriteString(eh + "\r\n")
			}
		}
		b.WriteString("\r\n")
		b.Write(partBody)
		b.WriteString("\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.Bytes(), boundary
}

func (o *opts) build() (*Result, error) {
	if len(o.urls) == 0 {
		return nil, errors.New("no URL found in the command")
	}
	u := o.urls[0]
	if len(o.urls) > 1 {
		for _, cand := range o.urls {
			if request.SchemeRe.MatchString(cand) {
				u = cand
				break
			}
		}
		o.warn("multiple URLs found, using %s", u)
	}
	if !request.SchemeRe.MatchString(u) {
		u = "http://" + u // curl's default scheme
	}
	pu, err := url.Parse(u)
	if err != nil || pu.Host == "" {
		return nil, fmt.Errorf("invalid URL: %s", u)
	}
	if len(o.urlQueries) > 0 {
		extraQ := string(bytes.Join(o.urlQueries, []byte("&")))
		if pu.RawQuery != "" {
			pu.RawQuery += "&" + extraQ
		} else {
			pu.RawQuery = extraQ
		}
	}

	headers := append([][2]string(nil), o.headers...)
	var bodyBytes []byte
	if len(o.data) > 0 {
		bodyBytes = bytes.Join(o.data, []byte("&")) // curl joins several -d values with &
	}
	if o.get && len(bodyBytes) > 0 {
		if pu.RawQuery != "" {
			pu.RawQuery += "&" + string(bodyBytes)
		} else {
			pu.RawQuery = string(bodyBytes)
		}
		bodyBytes = nil
	}

	if o.uploadFile != "" {
		fname := baseName(o.uploadFile)
		if (pu.Path == "" || strings.HasSuffix(pu.Path, "/")) && fname != "" {
			if pu.Path == "" {
				pu.Path = "/" + fname
			} else {
				pu.Path += fname
			}
		}
		if data, err := readLocalFile(o.uploadFile); err == nil {
			bodyBytes = data
			if !request.HasHeader(headers, "Content-Type") {
				headers = append(headers, [2]string{"Content-Type", detectMime(fname, data)})
			}
		} else {
			o.warn("-T %q: file not found locally (%v) — attach the file in the Request pane", o.uploadFile, err)
		}
	}

	if len(o.form) > 0 {
		mpBody, boundary := o.buildMultipart()
		bodyBytes = mpBody
		// Replace or add multipart Content-Type with the generated boundary
		replaced := false
		for i := range headers {
			if strings.EqualFold(headers[i][0], "Content-Type") {
				headers[i][1] = "multipart/form-data; boundary=" + boundary
				replaced = true
				break
			}
		}
		if !replaced {
			headers = append(headers, [2]string{"Content-Type", "multipart/form-data; boundary=" + boundary})
		}
	}

	if o.user != "" {
		cred := o.user
		if !strings.Contains(cred, ":") {
			cred += ":"
		}
		headers = append(headers, [2]string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(cred))})
	}
	if o.bearer != "" {
		headers = append(headers, [2]string{"Authorization", "Bearer " + o.bearer})
	}
	if o.js {
		if !request.HasHeader(headers, "Content-Type") {
			headers = append(headers, [2]string{"Content-Type", "application/json"})
		}
		if !request.HasHeader(headers, "Accept") {
			headers = append(headers, [2]string{"Accept", "application/json"})
		}
	}
	if len(bodyBytes) > 0 && !request.HasHeader(headers, "Content-Type") && o.uploadFile == "" {
		headers = append(headers, [2]string{"Content-Type", "application/x-www-form-urlencoded"}) // curl's default for -d
	}
	if !request.HasHeader(headers, "Host") {
		headers = append([][2]string{{"Host", pu.Host}}, headers...)
	}

	method := o.method
	if method == "" {
		switch {
		case o.head:
			method = "HEAD"
		case o.uploadFile != "":
			method = "PUT"
		case len(bodyBytes) > 0 || len(o.form) > 0:
			method = "POST"
		default:
			method = "GET"
		}
	}
	path := pu.RequestURI()
	msg := request.Message{Method: method, Path: path, Headers: headers, Body: string(bodyBytes), BodyBytes: bodyBytes}
	rawBytes := request.BuildBytes(msg)
	return &Result{
		Method: method, Target: pu.Scheme + "://" + pu.Host, Path: path, Headers: headers,
		Body:     string(bodyBytes),
		Raw:      request.Build(msg),
		RawB64:   base64.StdEncoding.EncodeToString(rawBytes),
		RawBytes: rawBytes,
		Insecure: o.insecure, Follow: o.follow, Timeout: o.timeout,
		Warnings: o.warnings,
	}, nil
}
