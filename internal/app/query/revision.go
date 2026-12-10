package query

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// RunsListRevisionSchema is the domain tag of the native runs list revision. It
// is the observation schema ID, so the native and observation revisions agree.
const RunsListRevisionSchema = "mulgae.runs-list/v1"

// ObservationRevision returns "sha256:" and the lowercase hex SHA-256 of the
// canonical JSON array [schemaID, selectors, data]. Selectors hold only the
// normalized request selectors; data is the document without its revision.
func ObservationRevision(schemaID string, selectors, data any) (string, error) {
	canonical, err := canonicalJSON([]any{schemaID, selectors, data})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// canonicalJSON re-emits value with sorted object keys, no insignificant
// whitespace, strings encoded without HTML escaping, and integer number tokens
// copied verbatim, so uint64 values above MaxInt64 keep every digit. A
// fraction or exponent is rejected: no revision input carries one.
func canonicalJSON(value any) ([]byte, error) {
	encoded, err := encodeWithoutHTMLEscape(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("canonical JSON: %w", err)
	}
	var output bytes.Buffer
	if err := writeCanonicalJSON(&output, decoded); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func writeCanonicalJSON(output *bytes.Buffer, value any) error {
	switch typed := value.(type) {
	case nil:
		output.WriteString("null")
	case bool:
		if typed {
			output.WriteString("true")
		} else {
			output.WriteString("false")
		}
	case json.Number:
		if !jsonIntegerToken(json.RawMessage(typed)) {
			return errors.New("canonical JSON: non-integer number")
		}
		output.WriteString(string(typed))
	case string:
		encoded, err := encodeWithoutHTMLEscape(typed)
		if err != nil {
			return err
		}
		output.Write(encoded)
	case []any:
		output.WriteByte('[')
		for index, element := range typed {
			if index > 0 {
				output.WriteByte(',')
			}
			if err := writeCanonicalJSON(output, element); err != nil {
				return err
			}
		}
		output.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		output.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				output.WriteByte(',')
			}
			encoded, err := encodeWithoutHTMLEscape(key)
			if err != nil {
				return err
			}
			output.Write(encoded)
			output.WriteByte(':')
			if err := writeCanonicalJSON(output, typed[key]); err != nil {
				return err
			}
		}
		output.WriteByte('}')
	default:
		return fmt.Errorf("canonical JSON: unsupported value %T", value)
	}
	return nil
}

func encodeWithoutHTMLEscape(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, fmt.Errorf("canonical JSON: %w", err)
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}
