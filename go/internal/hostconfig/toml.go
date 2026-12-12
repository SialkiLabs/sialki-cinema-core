package hostconfig

import (
	"bytes"
	"slices"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

var cinemaTable = []string{"mcp_servers", ServerName}

func writeTOML(data []byte, doc, entry map[string]any, remove bool) ([]byte, error) {
	expected, err := toml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	// Ordinary table syntax allows edits without rewriting unrelated sections.
	draft := withoutCinemaTable(data)
	if !remove {
		fields, err := toml.Marshal(entry)
		if err != nil {
			return nil, err
		}
		draft = appendTable(draft, "[mcp_servers."+ServerName+"]", fields)
	}
	if sameTOML(draft, expected) {
		return draft, nil
	}
	if remove && len(doc["mcp_servers"].(map[string]any)) == 0 {
		draft = appendTable(draft, "[mcp_servers]", nil)
		if sameTOML(draft, expected) {
			return draft, nil
		}
	}
	// Inline and dotted tables may share an expression with unrelated entries.
	return expected, nil
}

func appendTable(data []byte, header string, fields []byte) []byte {
	if len(data) != 0 {
		if data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		if len(data) < 2 || data[len(data)-2] != '\n' {
			data = append(data, '\n')
		}
	}
	data = append(data, header...)
	data = append(data, '\n')
	return append(data, fields...)
}

func sameTOML(data, expected []byte) bool {
	var decoded map[string]any
	if toml.Unmarshal(data, &decoded) != nil {
		return false
	}
	encoded, err := toml.Marshal(decoded)
	return err == nil && bytes.Equal(encoded, expected)
}

func withoutCinemaTable(data []byte) []byte {
	var parser unstable.Parser
	parser.KeepComments = true
	parser.Reset(data)
	var out bytes.Buffer
	var start int
	var previousOwned, inCinemaTable bool
	for parser.NextExpression() {
		node := parser.Expression()
		var offset uint32
		var path []string
		if node.Kind == unstable.Comment {
			offset = node.Raw.Offset
		} else {
			keys := node.Key()
			for keys.Next() {
				key := keys.Node()
				if len(path) == 0 {
					offset = key.Raw.Offset
				}
				path = append(path, string(key.Data))
			}
		}
		line := bytes.LastIndexByte(data[:offset], '\n') + 1
		if !previousOwned {
			out.Write(data[start:line])
		}
		switch node.Kind {
		case unstable.Table, unstable.ArrayTable:
			inCinemaTable = len(path) >= len(cinemaTable) && slices.Equal(path[:len(cinemaTable)], cinemaTable)
			previousOwned = inCinemaTable
		case unstable.KeyValue:
			previousOwned = inCinemaTable
		default:
			previousOwned = false
		}
		start = line
	}
	if parser.Error() != nil {
		return bytes.Clone(data)
	}
	if !previousOwned {
		out.Write(data[start:])
	}
	return out.Bytes()
}
