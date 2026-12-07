// Package ordered is a JSON object that keeps its key order (Go maps marshal with sorted keys).
// The UI builds menus from some objects in /api/meta, so their order matters.
package ordered

import (
	"bytes"
	"encoding/json"
)

type entry struct {
	Key   string
	Value any
}

type Map []entry

// Set appends a key (or replaces its value) and returns the map.
func (m Map) Set(key string, value any) Map {
	for i := range m {
		if m[i].Key == key {
			m[i].Value = value
			return m
		}
	}
	return append(m, entry{key, value})
}

func (m Map) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, e := range m {
		if i > 0 {
			b.WriteByte(',')
		}
		k, err := json.Marshal(e.Key)
		if err != nil {
			return nil, err
		}
		v, err := json.Marshal(e.Value)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}
