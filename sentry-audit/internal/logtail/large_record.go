package logtail

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

// Read only the metadata needed by Filter.Parse. The request and response can
// contain entire Kubernetes objects, including large strings or patch arrays.
type auditFields map[string]auditFields

var errMetadataLimit = errors.New("audit metadata exceeds 1 MiB")

var largeAuditFields = auditFields{
	"kind": nil, "apiVersion": nil, "auditID": nil, "stage": nil, "verb": nil, "requestURI": nil,
	"user": {"username": nil, "groups": nil}, "impersonatedUser": {"username": nil, "groups": nil},
	"sourceIPs": nil, "userAgent": nil, "requestReceivedTimestamp": nil, "stageTimestamp": nil,
	"objectRef":      {"resource": nil, "namespace": nil, "name": nil, "subresource": nil, "uid": nil, "resourceVersion": nil},
	"responseStatus": {"code": nil, "details": {"uid": nil}},
	"requestObject":  {"dryRun": nil},
	"responseObject": {"metadata": {"uid": nil, "resourceVersion": nil}},
	"annotations":    {},
}

func auditAnnotation(key string) bool {
	return strings.HasSuffix(key, eventIDAnnotation) || strings.Contains(key, "/block-hit-") ||
		strings.HasSuffix(key, "/block-policy-alert") || key == "validation.policy.admission.k8s.io/validation_failure" ||
		key == webhook.ObjectUIDAnnotation || key == webhook.ChangedAnnotation || key == webhook.PreviousRevisionAnnotation
}

type auditProjection struct {
	source    *io.SectionReader
	reader    *bufio.Reader
	remaining int64
}

func projectAuditLine(source *io.SectionReader) ([]byte, error) {
	raw, err := selectAuditFields(source, largeAuditFields)
	if !errors.Is(err, errMetadataLimit) {
		return raw, err
	}
	// Long optional fields (for example userAgent) must not hide a policy hit.
	// Keep the event identity, verdict and policy attribution on this pass.
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return selectAuditFields(source, auditFields{
		"kind": nil, "apiVersion": nil, "auditID": nil, "verb": nil, "stage": nil,
		"objectRef": largeAuditFields["objectRef"], "annotations": {},
		"user": {"username": nil}, "impersonatedUser": {"username": nil},
		"responseStatus": largeAuditFields["responseStatus"], "responseObject": largeAuditFields["responseObject"],
		"requestObject": largeAuditFields["requestObject"], "requestURI": nil,
		"requestReceivedTimestamp": nil, "stageTimestamp": nil,
	})
}

func selectAuditFields(source *io.SectionReader, fields auditFields) ([]byte, error) {
	p := auditProjection{source: source, reader: bufio.NewReaderSize(source, 32<<10), remaining: maxLineBytes}
	c, err := p.next()
	if err != nil {
		return nil, err
	}
	if c != '{' {
		return nil, errors.New("expected an audit object")
	}
	obj, err := p.object(fields, false, 1)
	if err != nil {
		return nil, err
	}
	if _, err := p.next(); err == nil {
		return nil, errors.New("invalid data after audit object")
	} else if err != io.EOF {
		return nil, err
	}
	return json.Marshal(obj)
}

func (p *auditProjection) position() int64 {
	offset, _ := p.source.Seek(0, io.SeekCurrent)
	return offset - int64(p.reader.Buffered())
}

func (p *auditProjection) next() (byte, error) {
	for {
		c, err := p.reader.ReadByte()
		if err != nil || (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
			return c, err
		}
	}
}

func (p *auditProjection) span(start, size int64) ([]byte, error) {
	data := make([]byte, int(size))
	_, err := p.source.ReadAt(data, start)
	return data, err
}

// A discarded JSON string can exceed the metadata budget by itself. Validate
// and consume it in place, including escape sequences that cross read buffers.
func (p *auditProjection) skipString() error {
	for {
		c, err := p.reader.ReadByte()
		if err != nil {
			return err
		}
		switch {
		case c == '"':
			return nil
		case c < ' ':
			return errors.New("control character in JSON string")
		case c == '\\':
			esc, err := p.reader.ReadByte()
			if err != nil {
				return err
			}
			if strings.ContainsRune(`"\/bfnrt`, rune(esc)) {
				continue
			}
			if esc != 'u' {
				return errors.New("invalid JSON escape")
			}
			for i := 0; i < 4; i++ {
				h, err := p.reader.ReadByte()
				if err != nil {
					return err
				}
				isHex := h >= '0' && h <= '9' || h >= 'a' && h <= 'f' || h >= 'A' && h <= 'F'
				if !isHex {
					return errors.New("invalid JSON unicode escape")
				}
			}
		}
	}
}

func (p *auditProjection) object(fields auditFields, annotations bool, depth int) (map[string]any, error) {
	var out map[string]any
	if fields != nil {
		out = make(map[string]any)
	}
	c, err := p.next()
	if err == nil && c == '}' {
		return out, nil
	}
	for err == nil {
		if c != '"' {
			return nil, errors.New("expected JSON object key")
		}
		start := p.position() - 1
		if err = p.skipString(); err != nil {
			return nil, err
		}
		var key string
		// All recognized audit field and Kubernetes annotation names fit here,
		// including JSON unicode escapes.
		if n := p.position() - start; fields != nil && n <= 2048 {
			raw, err := p.span(start, n)
			if err != nil {
				return nil, err
			}
			if err = json.Unmarshal(raw, &key); err != nil {
				return nil, err
			}
		}
		if c, err = p.next(); err != nil {
			return nil, err
		}
		if c != ':' {
			return nil, errors.New("expected JSON colon")
		}
		if c, err = p.next(); err != nil {
			return nil, err
		}
		start = p.position() - 1
		children, keep := fields[key]
		if annotations {
			keep = auditAnnotation(key)
		}
		if children != nil && c == '{' {
			obj, err := p.object(children, key == "annotations", depth+1)
			if err != nil {
				return nil, err
			}
			out[key] = obj
		} else {
			if err = p.skipValue(c, depth+1); err != nil {
				return nil, err
			}
			if keep && children == nil {
				n := p.position() - start
				p.remaining -= n + int64(len(key)) + 4
				if p.remaining < 0 {
					return nil, errMetadataLimit
				}
				data, err := p.span(start, n)
				if err != nil {
					return nil, err
				}
				out[key] = json.RawMessage(data)
			}
		}
		if c, err = p.next(); err != nil {
			return nil, err
		}
		if c == '}' {
			return out, nil
		}
		if c != ',' {
			return nil, errors.New("expected JSON object separator")
		}
		c, err = p.next()
	}
	return nil, err
}

func (p *auditProjection) skipValue(c byte, depth int) error {
	if depth > 256 {
		return errors.New("audit JSON nesting exceeds 256 levels")
	}
	switch c {
	case '"':
		return p.skipString()
	case '{':
		_, err := p.object(nil, false, depth)
		return err
	case '[':
		c, err := p.next()
		if err == nil && c == ']' {
			return nil
		}
		for err == nil {
			if err = p.skipValue(c, depth+1); err != nil {
				return err
			}
			if c, err = p.next(); err != nil {
				return err
			}
			if c == ']' {
				return nil
			}
			if c != ',' {
				return errors.New("expected JSON array separator")
			}
			c, err = p.next()
		}
		return err
	default:
		var literal [256]byte
		literal[0] = c
		n := 1
		for {
			b, err := p.reader.Peek(1)
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if strings.IndexByte(",}] \t\r\n", b[0]) >= 0 {
				break
			}
			if n == len(literal) {
				return errors.New("invalid or oversized JSON literal")
			}
			literal[n], _ = p.reader.ReadByte()
			n++
		}
		if !json.Valid(literal[:n]) {
			return fmt.Errorf("invalid audit JSON literal at byte %d", p.position())
		}
		return nil
	}
}
