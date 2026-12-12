package hostconfig

import (
	"bytes"
	"errors"
	"reflect"
	"slices"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

var cinemaTable = []string{"mcp_servers", ServerName}
var errTOMLEdit = errors.New("cannot edit cinema settings without changing unrelated TOML")

func writeTOML(data []byte, doc, entry map[string]any, remove bool) ([]byte, error) {
	draft, inline, err := editTOMLSpans(data, entry, remove)
	if err != nil {
		return nil, err
	}
	if !inline && !remove {
		fields, err := toml.Marshal(entry)
		if err != nil {
			return nil, err
		}
		draft = appendTable(draft, "[mcp_servers."+ServerName+"]", fields)
	}
	if sameTOML(draft, doc) {
		return draft, nil
	}
	if !inline && remove && len(doc["mcp_servers"].(map[string]any)) == 0 {
		draft = appendTable(draft, "[mcp_servers]", nil)
		if sameTOML(draft, doc) {
			return draft, nil
		}
	}
	return nil, errTOMLEdit
}

func appendTable(data []byte, header string, fields []byte) []byte {
	if len(data) != 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	data = append(data, header...)
	data = append(data, '\n')
	return append(data, fields...)
}

func sameTOML(data []byte, expected map[string]any) bool {
	var decoded map[string]any
	return toml.Unmarshal(data, &decoded) == nil && reflect.DeepEqual(decoded, expected)
}

func tomlKey(node *unstable.Node) ([]string, int) {
	var path []string
	var start int
	for keys := node.Key(); keys.Next(); {
		key := keys.Node()
		if len(path) == 0 {
			start = int(key.Raw.Offset)
		}
		path = append(path, string(key.Data))
	}
	return path, start
}

func editTOMLSpans(data []byte, entry map[string]any, remove bool) ([]byte, bool, error) {
	var parser unstable.Parser
	parser.KeepComments = true
	parser.Reset(data)
	var out bytes.Buffer
	var table []string
	last := 0
	for parser.NextExpression() {
		node := parser.Expression()
		if node.Kind == unstable.Comment {
			continue
		}
		key, start := tomlKey(node)
		line := bytes.LastIndexByte(data[:start], '\n') + 1
		if node.Kind != unstable.KeyValue {
			table = key
			start = line + len(data[line:start]) - len(bytes.TrimLeft(data[line:start], " \t"))
		} else if len(table) == 0 && slices.Equal(key, cinemaTable[:1]) {
			if node.Value().Kind != unstable.InlineTable {
				return nil, true, errTOMLEdit
			}
			draft, err := editInlineServers(data, node.Value(), entry, remove)
			return draft, true, err
		} else {
			key = slices.Concat(table, key)
		}
		if len(key) < len(cinemaTable) || !slices.Equal(key[:len(cinemaTable)], cinemaTable) {
			continue
		}
		end := tomlDelimiter(data, start, false)
		if comment := node.Next(); comment != nil && comment.Kind == unstable.Comment {
			// An end of line comment can stand on its own after the value is removed.
			end = trimTOMLSpace(data, start, int(comment.Raw.Offset))
		} else {
			start = line
			if end < len(data) && data[end] == '\r' {
				end++
			}
			if end < len(data) && data[end] == '\n' {
				end++
			}
		}
		out.Write(data[last:start])
		last = end
	}
	if parser.Error() != nil {
		return nil, false, errTOMLEdit
	}
	out.Write(data[last:])
	return out.Bytes(), false, nil
}

func editInlineServers(data []byte, table *unstable.Node, entry map[string]any, remove bool) ([]byte, error) {
	var rendered bytes.Buffer
	if !remove {
		if err := toml.NewEncoder(&rendered).SetTablesInline(true).Encode(map[string]any{ServerName: entry}); err != nil {
			return nil, err
		}
	}
	replacement := bytes.TrimRight(rendered.Bytes(), "\r\n")
	insertion := int(table.Raw.Offset) + 1
	var found bool
	var draft []byte
	for members := table.Children(); members.Next(); {
		key, start := tomlKey(members.Node())
		separator := tomlDelimiter(data, start, true)
		if separator == len(data) || (data[separator] != ',' && data[separator] != '}') {
			return nil, errTOMLEdit
		}
		end := trimTOMLSpace(data, start, separator)
		if key[0] == ServerName {
			if len(key) != 1 || found {
				return nil, errTOMLEdit
			}
			found = true
			if remove {
				if data[separator] == ',' {
					end = separator + 1
				} else if insertion != int(table.Raw.Offset)+1 {
					start = insertion
				}
			}
			draft = slices.Concat(data[:start], replacement, data[end:])
		}
		insertion = end
	}
	if found {
		return draft, nil
	}
	if remove {
		return nil, errTOMLEdit
	}
	if insertion != int(table.Raw.Offset)+1 {
		replacement = slices.Concat([]byte(", "), replacement)
	}
	return slices.Concat(data[:insertion], replacement, data[insertion:]), nil
}

func trimTOMLSpace(data []byte, start, end int) int {
	return start + len(bytes.TrimRight(data[start:end], " \t"))
}

// The parser validates the document. This scan locates delimiters omitted
// from its expression ranges, skipping quoted text and nested values.
func tomlDelimiter(data []byte, start int, inline bool) int {
	depth := 0
	for i := start; i < len(data); i++ {
		switch data[i] {
		case '"', '\'':
			i = tomlQuotedEnd(data, i) - 1
		case '[', '{':
			depth++
		case ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ',':
			if inline && depth == 0 {
				return i
			}
		case '#':
			if depth == 0 {
				return i
			}
			for i+1 < len(data) && data[i+1] != '\n' {
				i++
			}
		case '\r', '\n':
			if depth == 0 {
				return i
			}
		}
	}
	return len(data)
}

func tomlQuotedEnd(data []byte, start int) int {
	quote := data[start]
	width := 1
	if start+2 < len(data) && data[start+1] == quote && data[start+2] == quote {
		width = 3
	}
	for i := start + width; i < len(data); i++ {
		if quote == '"' && data[i] == '\\' {
			i++
		} else if data[i] == quote {
			end := i + 1
			if width == 1 {
				return end
			}
			for end < len(data) && data[end] == quote {
				end++
			}
			if end-i >= width {
				return end
			}
			i = end - 1
		}
	}
	return len(data)
}
