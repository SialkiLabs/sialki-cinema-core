package hostconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"

	"github.com/pelletier/go-toml/v2"
	"github.com/tailscale/hujson"
	"go.yaml.in/yaml/v3"
)

func editConfig(host string, data []byte, exists bool, conn connection, remove bool) ([]byte, error) {
	switch host {
	case "codex-cli":
		return editTOML(data, conn, remove)
	case "deepseek-harness":
		return editYAML(data, conn, remove)
	default:
		return editJSON(host, data, exists, conn, remove)
	}
}

func entryFor(host string, conn connection) map[string]any {
	entry := map[string]any{"command": conn.command, "args": conn.args}
	if conn.url != "" {
		entry = map[string]any{"url": conn.url}
	}
	switch host {
	case "claude-code", "qoder":
		entry["type"] = "stdio"
		if conn.url != "" {
			entry["type"] = "http"
		}
		if host == "qoder" {
			entry["protocolVersion"] = ProtocolVersion
		}
	case "claude-desktop":
		if conn.url != "" {
			return map[string]any{"command": conn.command, "args": []string{"--bridge-http", conn.url}}
		}
	case "opencode":
		if conn.url != "" {
			return map[string]any{"type": "remote", "url": conn.url, "oauth": false}
		}
		return map[string]any{"type": "local", "command": append([]string{conn.command}, conn.args...)}
	case "windsurf":
		if conn.url != "" {
			return map[string]any{"serverUrl": conn.url}
		}
	case "deepseek-harness":
		entry["serverName"] = ServerName
		entry["transport"] = "stdio"
		if conn.url != "" {
			entry["transport"] = "streamable-http"
		}
	}
	return entry
}

func editJSON(host string, data []byte, exists bool, conn connection, remove bool) ([]byte, error) {
	source := data
	if !exists {
		source = []byte("{}")
	}
	doc, err := hujson.Parse(bytes.Clone(source))
	if err != nil || (host != "opencode" && !json.Valid(source)) {
		return nil, errors.New("existing configuration contains invalid JSON")
	}
	if _, ok := doc.Value.(*hujson.Object); !ok || !uniqueJSONKeys(&doc) {
		return nil, errors.New("configuration must be an object with unique JSON keys")
	}

	group := "/mcpServers"
	if host == "opencode" {
		group = "/mcp"
	}
	if v := doc.Find(group); v != nil {
		if _, ok := v.Value.(*hujson.Object); !ok {
			return nil, errors.New("MCP settings must be an object")
		}
	}
	entry := entryFor(host, conn)
	if host == "opencode" {
		v2, err := openCodeV2(doc.Find(group))
		if err != nil {
			return nil, err
		}
		if v2 {
			if doc.Find(group) == nil && !remove {
				return patchJSON(&doc, group, map[string]any{"servers": map[string]any{ServerName: entry}}, false, !exists)
			}
			group += "/servers"
		}
	}
	format := host != "opencode" || !exists
	path := group + "/" + ServerName
	existing := doc.Find(path)
	if existing != nil {
		if _, ok := existing.Value.(*hujson.Object); !ok {
			return nil, errors.New("cinema server settings must be an object")
		}
	}
	if remove {
		if existing == nil {
			return data, nil
		}
		return patchJSON(&doc, path, nil, true, format)
	}
	if doc.Find(group) == nil {
		return patchJSON(&doc, group, map[string]any{ServerName: entry}, false, format)
	}
	if existing != nil {
		a := existing.Clone()
		a.Standardize()
		var current, desired map[string]any
		encoded, err := json.Marshal(entry)
		if err != nil {
			return nil, err
		}
		if json.Unmarshal(a.Pack(), &current) == nil &&
			json.Unmarshal(encoded, &desired) == nil && reflect.DeepEqual(current, desired) {
			return data, nil
		}
	}
	return patchJSON(&doc, path, entry, false, format)
}

func openCodeV2(mcp *hujson.Value) (bool, error) {
	if mcp == nil || len(mcp.Value.(*hujson.Object).Members) == 0 {
		return true, nil
	}
	v1, v2 := true, true
	for _, member := range mcp.Value.(*hujson.Object).Members {
		v1 = v1 && openCodeServer(&member.Value)
		switch member.Name.Value.(hujson.Literal).String() {
		case "servers":
			if serverMap, ok := member.Value.Value.(*hujson.Object); ok {
				for _, server := range serverMap.Members {
					v2 = v2 && openCodeServer(&server.Value)
				}
			} else {
				v2 = false
			}
		case "enabled":
			value, ok := member.Value.Value.(hujson.Literal)
			v2 = v2 && ok && (value.Kind() == 't' || value.Kind() == 'f')
		default:
			v2 = false
		}
	}
	if v1 == v2 {
		return false, errors.New("cannot determine the OpenCode MCP settings layout")
	}
	return v2, nil
}

func openCodeServer(value *hujson.Value) bool {
	switch v := value.Value.(type) {
	case hujson.Literal:
		return v.Kind() == 'f'
	case *hujson.Object:
		kind := value.Find("/type")
		if kind == nil {
			return false
		}
		label, ok := kind.Value.(hujson.Literal)
		return ok && label.Kind() == '"' && (label.String() == "local" || label.String() == "remote")
	default:
		return false
	}
}

func patchJSON(doc *hujson.Value, path string, value any, remove, format bool) ([]byte, error) {
	type operation struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value,omitempty"`
	}
	op := "add"
	if remove {
		op = "remove"
	}
	patch, err := json.Marshal([]operation{{op, path, value}})
	if err != nil {
		return nil, err
	}
	if err := doc.Patch(patch); err != nil {
		return nil, err
	}
	if format {
		doc.Format()
	}
	return doc.Pack(), nil
}

func uniqueJSONKeys(node *hujson.Value) bool {
	switch value := node.Value.(type) {
	case *hujson.Object:
		seen := make(map[string]bool, len(value.Members))
		for _, member := range value.Members {
			name := member.Name.Value.(hujson.Literal).String()
			if seen[name] || !uniqueJSONKeys(&member.Value) {
				return false
			}
			seen[name] = true
		}
	case *hujson.Array:
		for _, item := range value.Elements {
			if !uniqueJSONKeys(&item) {
				return false
			}
		}
	}
	return true
}

func editTOML(data []byte, conn connection, remove bool) ([]byte, error) {
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("existing configuration contains invalid TOML")
	}
	servers, ok := doc["mcp_servers"].(map[string]any)
	if !ok {
		if _, exists := doc["mcp_servers"]; exists {
			return nil, errors.New("mcp_servers must be a TOML table")
		}
		servers = make(map[string]any)
		if doc == nil {
			doc = make(map[string]any)
		}
		doc["mcp_servers"] = servers
	}
	entry := entryFor("codex-cli", conn)
	old, exists := servers[ServerName]
	if _, ok := old.(map[string]any); exists && !ok {
		return nil, errors.New("cinema server settings must be a TOML table")
	}
	if remove {
		if !exists {
			return data, nil
		}
		delete(servers, ServerName)
	} else {
		encoded, err := toml.Marshal(entry)
		if err != nil {
			return nil, err
		}
		var normalized map[string]any
		if err := toml.Unmarshal(encoded, &normalized); err != nil {
			return nil, err
		}
		if reflect.DeepEqual(old, normalized) {
			return data, nil
		}
		servers[ServerName] = normalized
	}
	return writeTOML(data, doc, entry, remove)
}

const (
	harnessRow    = "mcp-" + ServerName
	harnessPlugin = "@deepseek-ai/dsh-mcp-client"
)

func editYAML(data []byte, conn connection, remove bool) ([]byte, error) {
	var document, other yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	err := decoder.Decode(&document)
	switch {
	case errors.Is(err, io.EOF):
		document.Content = []*yaml.Node{{Kind: yaml.SequenceNode, Tag: "!!seq"}}
	case err != nil || !errors.Is(decoder.Decode(&other), io.EOF):
		return nil, errors.New("existing configuration contains invalid or multiple YAML documents")
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.SequenceNode ||
		!uniqueYAMLKeys(document.Content[0]) {
		return nil, errors.New("DeepSeek settings require a single sequence of patches with unique keys")
	}
	rows := document.Content[0]
	var replacement yaml.Node
	if !remove {
		err := replacement.Encode(map[string]any{"id": harnessRow, "name": harnessPlugin, "config": entryFor("deepseek-harness", conn)})
		if err != nil {
			return nil, err
		}
	}
	var owner *yaml.Node
	var ownerIndex, topIndex int
	for i, row := range rows.Content {
		if row.Kind != yaml.MappingNode {
			return nil, errors.New("DeepSeek patch must be a mapping")
		}
		if id := yamlField(row, "id"); id != nil && id.Value == harnessRow {
			return nil, errors.New("DeepSeek settings contain a conflicting cinema patch")
		}
		container := yamlField(row, "insert")
		if container == nil {
			continue
		}
		if container.Kind != yaml.SequenceNode {
			return nil, errors.New("DeepSeek insert patch must be a sequence")
		}
		for j, item := range container.Content {
			if item.Kind != yaml.MappingNode {
				return nil, errors.New("DeepSeek insert entry must be a mapping")
			}
			if key := yamlField(item, "id"); key != nil && key.Value == harnessRow {
				plugin := yamlField(item, "name")
				if owner != nil || plugin == nil || plugin.Value != harnessPlugin {
					return nil, errors.New("DeepSeek settings contain a conflicting cinema patch")
				}
				owner, ownerIndex, topIndex = container, j, i
			}
		}
	}
	if owner == nil {
		if remove {
			return data, nil
		}
		var patch yaml.Node
		if err := patch.Encode(map[string]any{"insert": []*yaml.Node{&replacement}}); err != nil {
			return nil, err
		}
		rows.Content = append(rows.Content, &patch)
	} else if remove {
		row := rows.Content[topIndex]
		if len(owner.Content) == 1 && len(row.Content) == 2 {
			rows.Content = append(rows.Content[:topIndex], rows.Content[topIndex+1:]...)
		} else {
			owner.Content = append(owner.Content[:ownerIndex], owner.Content[ownerIndex+1:]...)
		}
	} else {
		var current, desired map[string]any
		if owner.Content[ownerIndex].Decode(&current) == nil &&
			replacement.Decode(&desired) == nil && reflect.DeepEqual(current, desired) {
			return data, nil
		}
		owner.Content[ownerIndex] = &replacement
	}
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(rows); err != nil {
		return nil, fmt.Errorf("encode DeepSeek settings: %w", err)
	}
	return output.Bytes(), encoder.Close()
}

func yamlField(node *yaml.Node, key string) *yaml.Node {
	if node.Kind == yaml.MappingNode {
		for i := 0; i < len(node.Content); i += 2 {
			if node.Content[i].Value == key {
				return node.Content[i+1]
			}
		}
	}
	return nil
}

func uniqueYAMLKeys(node *yaml.Node) bool {
	if node.Kind == yaml.MappingNode {
		seen := make(map[string]bool, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || seen[key.Value] {
				return false
			}
			seen[key.Value] = true
		}
	}
	for _, child := range node.Content {
		if !uniqueYAMLKeys(child) {
			return false
		}
	}
	return true
}
