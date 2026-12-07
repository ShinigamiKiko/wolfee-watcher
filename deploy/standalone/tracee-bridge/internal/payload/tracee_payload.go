package payload

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

var ErrReadBody = errors.New("reading Tracee request body")
var ErrTooLarge = errors.New("payload exceeds size limit")

func ParseTraceePayloadStream(r io.Reader, maxBytes int64) ([]*mapper.TraceeEvent, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReadBody, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, ErrTooLarge
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, errors.New("empty payload")
	}
	var records []json.RawMessage
	switch raw[0] {
	case '[':
		if err := json.Unmarshal(raw, &records); err != nil {
			return nil, err
		}
	case '{':
		records = []json.RawMessage{raw}
	default:
		return nil, errors.New("payload must be JSON object or array")
	}
	events := make([]*mapper.TraceeEvent, 0, len(records))
	for _, record := range records {
		if len(record) == 0 || record[0] != '{' {
			return nil, errors.New("event must be an object")
		}
		var ev mapper.TraceeEvent
		if err := json.Unmarshal(record, &ev); err != nil {
			return nil, err
		}
		ev.Original = append(json.RawMessage(nil), record...)
		events = append(events, &ev)
	}
	return events, nil
}
