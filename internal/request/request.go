// Package request parses, renders and converts raw HTTP/1.1 request text and bytes,
// the format Burp Repeater shows ("GET /path HTTP/1.1", headers, blank line, body).
package request

import (
	"bytes"
	"errors"
	"fmt"
	"mime"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	// SchemeRe matches an absolute URL prefix such as "https://".
	SchemeRe  = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)
	reqLineRe = regexp.MustCompile(`^(\S+)\s+(\S+)(?:\s+HTTP/[\d.]+)?\s*$`)
)

// Message is a parsed request: request line, ordered headers and body.
// BodyBytes holds the exact raw payload bytes (preserving binary uploads);
// Body mirrors BodyBytes as string when constructed from text.
type Message struct {
	Method    string
	Path      string
	Headers   [][2]string
	Body      string
	BodyBytes []byte
}

func (m Message) payload() []byte {
	if m.BodyBytes != nil {
		return m.BodyBytes
	}
	return []byte(m.Body)
}

// HasHeader reports whether a header exists (case-insensitive).
func HasHeader(h [][2]string, name string) bool {
	for _, x := range h {
		if strings.EqualFold(x[0], name) {
			return true
		}
	}
	return false
}

// HeaderValue returns the first value of a header, or "".
func HeaderValue(h [][2]string, name string) string {
	for _, x := range h {
		if strings.EqualFold(x[0], name) {
			return x[1]
		}
	}
	return ""
}

// Build renders a message the way the text editor shows it (LF header lines).
func Build(m Message) string {
	var b strings.Builder
	b.WriteString(m.Method + " " + m.Path + " HTTP/1.1\n")
	for _, h := range m.Headers {
		b.WriteString(h[0] + ": " + h[1] + "\n")
	}
	b.WriteString("\n")
	b.Write(m.payload())
	return b.String()
}

// BuildBytes renders a message as wire-accurate HTTP/1.1 bytes (CRLF header lines + exact body bytes).
func BuildBytes(m Message) []byte {
	var b bytes.Buffer
	b.WriteString(m.Method + " " + m.Path + " HTTP/1.1\r\n")
	for _, h := range m.Headers {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")
	b.Write(m.payload())
	return b.Bytes()
}

// Parse reads raw request text (LF or CRLF line endings).
func Parse(raw string) (Message, error) {
	return ParseBytes([]byte(raw))
}

// ParseBytes reads raw request bytes (LF or CRLF header line endings) without altering a single byte of the body.
func ParseBytes(raw []byte) (Message, error) {
	// Skip leading blank lines (\r or \n) before the request line.
	start := 0
	for start < len(raw) && (raw[start] == '\r' || raw[start] == '\n') {
		start++
	}
	s := raw[start:]

	// Scan header lines up to the first empty line (\r\n\r\n or \n\n).
	var headLines []string
	var body []byte
	pos := 0
	for pos <= len(s) {
		nl := bytes.IndexByte(s[pos:], '\n')
		var lineBytes []byte
		nextPos := len(s) + 1
		if nl >= 0 {
			lineBytes = s[pos : pos+nl]
			nextPos = pos + nl + 1
		} else {
			lineBytes = s[pos:]
		}
		if len(lineBytes) > 0 && lineBytes[len(lineBytes)-1] == '\r' {
			lineBytes = lineBytes[:len(lineBytes)-1]
		}
		if len(lineBytes) == 0 && len(headLines) > 0 {
			if nl >= 0 && nextPos <= len(s) {
				body = append([]byte(nil), s[nextPos:]...)
			} else {
				body = []byte{}
			}
			break
		}
		headLines = append(headLines, string(lineBytes))
		pos = nextPos
	}

	if len(headLines) == 0 {
		return Message{}, errors.New("invalid request line, expected: METHOD /path HTTP/1.1")
	}
	m := reqLineRe.FindStringSubmatch(strings.TrimSpace(headLines[0]))
	if m == nil {
		return Message{}, errors.New("invalid request line, expected: METHOD /path HTTP/1.1")
	}
	if body == nil {
		body = []byte{}
	}
	msg := Message{
		Method:    strings.ToUpper(m[1]),
		Path:      m[2],
		Body:      string(body),
		BodyBytes: body,
	}
	for _, l := range headLines[1:] {
		if k := strings.Index(l, ":"); k > 0 {
			msg.Headers = append(msg.Headers, [2]string{strings.TrimSpace(l[:k]), strings.TrimSpace(l[k+1:])})
		}
	}
	return msg, nil
}

// NormalizeMultipartBytes ensures multipart boundary lines and part headers end with CRLF
// while preserving binary file bytes inside each part payload untouched.
func NormalizeMultipartBytes(body []byte, contentType string) []byte {
	if len(body) == 0 {
		return body
	}
	_, params, err := mime.ParseMediaType(contentType)
	boundary := ""
	if err == nil {
		boundary = params["boundary"]
	}
	if boundary == "" {
		// Fallback manual extraction if Content-Type has extra quirks.
		lower := strings.ToLower(contentType)
		if idx := strings.Index(lower, "boundary="); idx >= 0 {
			b := strings.TrimSpace(contentType[idx+len("boundary="):])
			if semi := strings.IndexByte(b, ';'); semi >= 0 {
				b = b[:semi]
			}
			boundary = strings.Trim(strings.TrimSpace(b), `"`)
		}
	}
	if boundary == "" {
		return body
	}

	delim := []byte("--" + boundary)
	first := bytes.Index(body, delim)
	if first < 0 {
		return body
	}

	var out bytes.Buffer
	if first > 0 {
		out.Write(body[:first])
	}

	cur := first
	for cur < len(body) {
		// Write "--boundary"
		out.Write(delim)
		cur += len(delim)

		// Closing "--boundary--"
		if cur+2 <= len(body) && body[cur] == '-' && body[cur+1] == '-' {
			out.WriteString("--")
			cur += 2
			if cur < len(body) && body[cur] == '\r' {
				cur++
			}
			if cur < len(body) && body[cur] == '\n' {
				cur++
			}
			out.WriteString("\r\n")
			if cur < len(body) {
				out.Write(body[cur:])
			}
			break
		}

		// Consume line break after "--boundary"
		if cur < len(body) && body[cur] == '\r' {
			cur++
		}
		if cur < len(body) && body[cur] == '\n' {
			cur++
		}
		out.WriteString("\r\n")

		// Read part headers until blank line (\r\n or \n)
		for cur < len(body) {
			nl := bytes.IndexByte(body[cur:], '\n')
			if nl < 0 {
				out.Write(body[cur:])
				return out.Bytes()
			}
			line := body[cur : cur+nl]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			cur += nl + 1
			out.Write(line)
			out.WriteString("\r\n")
			if len(line) == 0 {
				break // End of part headers; raw part payload begins at cur
			}
		}

		// Find next "\n--boundary" (with optional preceding \r)
		nextRel := -1
		searchFrom := cur
		for searchFrom < len(body) {
			idx := bytes.Index(body[searchFrom:], delim)
			if idx < 0 {
				break
			}
			abs := searchFrom + idx
			if abs == cur || (abs > 0 && body[abs-1] == '\n') {
				nextRel = abs
				break
			}
			searchFrom = abs + len(delim)
		}

		if nextRel < 0 {
			// Malformed / unclosed part: preserve remaining bytes verbatim.
			out.Write(body[cur:])
			break
		}

		payloadEnd := nextRel
		if payloadEnd > cur && body[payloadEnd-1] == '\n' {
			payloadEnd--
			if payloadEnd > cur && body[payloadEnd-1] == '\r' {
				payloadEnd--
			}
		}
		// Write exact binary part payload untouched, then CRLF before next boundary.
		out.Write(body[cur:payloadEnd])
		out.WriteString("\r\n")
		cur = nextRel
	}

	return out.Bytes()
}

// ResolveURL combines the Target field with the request-line path.
// An absolute URL in the path wins; an empty target falls back to the Host header.
func ResolveURL(target, path string, headers [][2]string) (string, error) {
	if SchemeRe.MatchString(path) {
		return path, nil
	}
	t := strings.TrimSpace(target)
	if t == "" {
		t = HeaderValue(headers, "Host")
	}
	if t == "" {
		return "", errors.New("set a target (for example https://example.com) or add a Host header")
	}
	if !SchemeRe.MatchString(t) {
		t = "https://" + t
	}
	pu, err := url.Parse(t)
	if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https") {
		return "", fmt.Errorf("invalid target: %s", target)
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return pu.Scheme + "://" + pu.Host + path, nil
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func needsBinaryQuote(b []byte) bool {
	if !utf8.Valid(b) {
		return true
	}
	for _, c := range b {
		if c == '\r' || (c < 0x20 && c != '\n' && c != '\t') || c == 0x7f {
			return true
		}
	}
	return false
}

func ansiCQuote(b []byte) string {
	var out strings.Builder
	out.WriteString("$'")
	for _, c := range b {
		switch c {
		case '\\':
			out.WriteString(`\\`)
		case '\'':
			out.WriteString(`\'`)
		case '\r':
			out.WriteString(`\r`)
		case '\n':
			out.WriteString(`\n`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if c >= 0x20 && c < 0x7f {
				out.WriteByte(c)
			} else {
				fmt.Fprintf(&out, `\x%02x`, c)
			}
		}
	}
	out.WriteByte('\'')
	return out.String()
}

// ToCurl converts raw request text and a target into a bash cURL command.
func ToCurl(target, raw string, insecure, follow bool) (string, error) {
	return ToCurlBytes(target, []byte(raw), insecure, follow)
}

// ToCurlBytes converts raw request bytes and a target into a bash cURL command,
// preserving binary/CRLF bodies via --data-binary $'...'.
func ToCurlBytes(target string, raw []byte, insecure, follow bool) (string, error) {
	msg, err := ParseBytes(raw)
	if err != nil {
		return "", err
	}
	full, err := ResolveURL(target, msg.Path, msg.Headers)
	if err != nil {
		return "", err
	}
	host := ""
	if pu, e := url.Parse(full); e == nil {
		host = pu.Host
	}
	var c strings.Builder
	c.WriteString("curl " + shQuote(full))
	if msg.Method != "GET" {
		c.WriteString(" -X " + msg.Method)
	}
	for _, h := range msg.Headers {
		if strings.EqualFold(h[0], "Host") && h[1] == host {
			continue
		}
		c.WriteString(" \\\n  -H " + shQuote(h[0]+": "+h[1]))
	}
	payload := msg.payload()
	if len(payload) > 0 {
		if needsBinaryQuote(payload) {
			c.WriteString(" \\\n  --data-binary " + ansiCQuote(payload))
		} else {
			c.WriteString(" \\\n  --data-raw " + shQuote(string(payload)))
		}
	}
	if insecure {
		c.WriteString(" -k")
	}
	if follow {
		c.WriteString(" -L")
	}
	return c.String(), nil
}
