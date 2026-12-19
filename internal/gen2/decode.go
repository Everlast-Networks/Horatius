package gen2

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

func Decode(data []byte) (Batch, error) {
	var batch Batch
	if len(data) == 0 || len(data) > 65535 || !utf8.Valid(data) {
		return batch, errors.New("invalid observation size or encoding")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if !uniqueFields(decoder, 0) {
		return batch, errors.New("invalid observation or repeated field")
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&batch) != nil || decoder.Decode(new(any)) != io.EOF {
		return Batch{}, errors.New("check the observation fields and types")
	}
	return batch, nil
}

func uniqueFields(decoder *json.Decoder, depth int) bool {
	if depth > 6 {
		return false
	}
	token, err := decoder.Token()
	if err != nil || token == nil {
		return false
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return true
	}
	if delim != '{' && delim != '[' {
		return false
	}
	keys := map[string]bool{}
	for decoder.More() {
		if delim == '{' {
			token, err := decoder.Token()
			key, ok := token.(string)
			if err != nil || !ok || keys[key] {
				return false
			}
			for _, character := range key {
				if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '_') {
					return false
				}
			}
			keys[key] = true
		}
		if !uniqueFields(decoder, depth+1) {
			return false
		}
	}
	_, err = decoder.Token()
	return err == nil
}
