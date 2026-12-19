package forest

import (
	"bytes"
	"encoding/json"
	"regexp"
	"unicode/utf8"
)

var compatible = regexp.MustCompile(`^horatius-agent-([2-9]|[1-9][0-9]+)\.[0-9]+$`)

func exactKeys(raw []byte, schema int, support float64) bool {
	if !utf8.Valid(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var check func(int) bool
	check = func(depth int) bool {
		if depth > 4 {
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
		if delim == '[' {
			for decoder.More() {
				if !check(depth + 1) {
					return false
				}
			}
		} else if delim == '{' {
			var keys map[string]bool
			switch depth {
			case 0:
				keys = map[string]bool{"Schema": true, "Kind": true, "Fields": true, "Width": true, "Trees": true, "Threshold": true, "Traces": true}
				if schema == 23 {
					keys["Centres"] = true
					keys["RadiusSquared"] = true
				}
				if schema == 22 || schema == 23 {
					keys["ConfirmBelow"] = true
					if support > 0 {
						keys["Support"] = true
					}
				}
			case 3:
				keys = map[string]bool{"F": true, "L": true, "R": true, "V": true}
			default:
				return false
			}
			for decoder.More() {
				token, err := decoder.Token()
				name, ok := token.(string)
				if err != nil || !ok || !keys[name] || !check(depth+1) {
					return false
				}
				delete(keys, name)
			}
			if len(keys) > 0 {
				return false
			}
		} else {
			return false
		}
		_, err = decoder.Token()
		return err == nil
	}
	return check(0)
}

func validPolicy(schema int, cut, high float64) bool {
	return schema == 21 && high == 0 || (schema == 22 || schema == 23) && high > cut && high <= 1
}
