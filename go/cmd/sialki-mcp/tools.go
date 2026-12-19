package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	pb "github.com/sialki-labs/sialki-cinema-core/go/gen/sialki/cinema/v1"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/catalog"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
)

type kernelCaller interface {
	Call(context.Context, *pb.KernelRequest) (*pb.KernelResponse, error)
}

var outputJSON = protojson.MarshalOptions{UseProtoNames: true, EmitDefaultValues: true}

func newServer(kernel kernelCaller) *mcp.Server {
	return scopedServer(kernel, "")
}

// Only the operator can select the process mode. A tool cannot opt into cloud access.
func scopedServer(kernel kernelCaller, hybridProject string) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "sialki-cinema", Version: version}, nil)
	envelopeFields := (&pb.KernelRequest{}).ProtoReflect().Descriptor().Fields()
	for _, tool := range catalog.Tools {
		operation := envelopeFields.ByName(protoreflect.Name(strings.TrimPrefix(tool.Name, "cinema_")))
		schema := inputSchema(operation, tool.Required)
		server.AddTool(&mcp.Tool{Name: tool.Name, Description: tool.Description, InputSchema: schema},
			func(ctx context.Context, call *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				request, err := decodeToolArguments(operation, call.Params.Arguments)
				if err != nil {
					return toolFailure("INVALID_ARGUMENT", err.Error()), nil
				}
				body := request.ProtoReflect().Get(operation).Message()
				allowed := pb.PrivacyMode_PRIVACY_MODE_SOVEREIGN
				if hybridProject != "" {
					allowed = pb.PrivacyMode_PRIVACY_MODE_HYBRID
					if field := body.Descriptor().Fields().ByName("project_id"); field != nil && body.Get(field).String() != hybridProject {
						return toolFailure("CONSENT_SCOPE_MISMATCH", "Project outside operator scope."), nil
					}
				}
				if field := body.Descriptor().Fields().ByName("privacy_mode"); field != nil && body.Has(field) && pb.PrivacyMode(body.Get(field).Enum()) != allowed {
					return toolFailure("CONSENT_SCOPE_MISMATCH", "Mode outside operator scope."), nil
				}
				payload, failure := callKernel(ctx, kernel, operation.Name(), request)
				if failure != nil {
					return toolFailure(failure.GetCode(), failure.GetMessage()), nil
				}
				result := &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(payload)}}}
				// A second base64 copy of a full PDF or OTIO would exceed the bridge limit.
				format := request.GetExportInterchange().GetFormat()
				if format != pb.ExportFormat_EXPORT_FORMAT_PDF && format != pb.ExportFormat_EXPORT_FORMAT_OTIO {
					result.StructuredContent = payload
				}
				return result, nil
			})
	}
	return server
}

func inputSchema(operation protoreflect.FieldDescriptor, required []string) toolSchema {
	envelope := (&pb.KernelRequest{}).ProtoReflect().Descriptor().Fields()
	schema := messageSchema(operation.Message())
	schema.Required = required
	schema.Properties["seat_token"] = fieldSchema(envelope.ByName("seat_token"))
	proof := fieldSchema(envelope.ByName("controller_proof"))
	proof.Description = "Base64 encoded controller proof for a trusted local operator."
	schema.Properties["controller_proof"] = proof
	schema.Not = &toolSchema{Required: []string{"seat_token", "controller_proof"}}
	return schema
}

func callKernel(ctx context.Context, kernel kernelCaller, operation protoreflect.Name, request *pb.KernelRequest) (json.RawMessage, *pb.KernelError) {
	response, err := kernel.Call(ctx, request)
	if err != nil || response == nil {
		return nil, &pb.KernelError{Code: "KERNEL_UNAVAILABLE", Message: "Local kernel request could not complete."}
	}
	if failure := response.GetError(); failure != nil {
		return nil, failure
	}
	reflected := response.ProtoReflect()
	field := reflected.Descriptor().Fields().ByName(operation)
	if field == nil || !reflected.Has(field) {
		return nil, &pb.KernelError{Code: "IPC_PROTOCOL_ERROR", Message: "Local kernel returned an unexpected result."}
	}
	payload, err := outputJSON.Marshal(reflected.Get(field).Message().Interface())
	if err != nil {
		return nil, &pb.KernelError{Code: "IPC_PROTOCOL_ERROR", Message: "Local kernel result could not be encoded."}
	}
	return payload, nil
}

func toolFailure(code, message string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		IsError:           true,
		Content:           []mcp.Content{&mcp.TextContent{Text: code + ": " + message}},
		StructuredContent: map[string]string{"code": code, "message": message},
	}
}

func decodeToolArguments(operation protoreflect.FieldDescriptor, arguments json.RawMessage) (*pb.KernelRequest, error) {
	if len(arguments) == 0 {
		arguments = json.RawMessage("{}")
	}
	var required []string
	for _, tool := range catalog.Tools {
		if tool.Name == "cinema_"+string(operation.Name()) {
			required = tool.Required
			break
		}
	}
	arguments, err := validateArguments(inputSchema(operation, required), arguments)
	if err != nil {
		return nil, err
	}
	var input map[string]json.RawMessage
	if err := json.Unmarshal(arguments, &input); err != nil {
		return nil, errors.New("Tool arguments contain invalid JSON.")
	}
	token, hasToken := input["seat_token"]
	proof, hasProof := input["controller_proof"]
	delete(input, "seat_token")
	delete(input, "controller_proof")
	for name, raw := range input {
		input[name] = normalizeExportFormat(operation.Message().Fields().ByName(protoreflect.Name(name)), raw)
	}
	operationJSON, err := json.Marshal(input)
	if err != nil {
		return nil, errors.New("Tool arguments could not be encoded.")
	}
	request := new(pb.KernelRequest)
	body := request.ProtoReflect().Mutable(operation).Message().Interface()
	if err := protojson.Unmarshal(operationJSON, body); err != nil {
		return nil, errors.New("Tool arguments do not match the tool schema.")
	}
	if hasToken {
		request.SeatToken = new(pb.SeatTokenClaims)
		if protojson.Unmarshal(token, request.SeatToken) != nil {
			return nil, errors.New("Seat token format is invalid.")
		}
	}
	if hasProof {
		var encoded string
		if err := json.Unmarshal(proof, &encoded); err != nil || len(encoded) != base64.StdEncoding.EncodedLen(32) {
			return nil, errors.New("Controller proof format is invalid.")
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(decoded) != 32 {
			return nil, errors.New("Controller proof format is invalid.")
		}
		request.ControllerProof = decoded
	}
	return request, nil
}

func validateArguments(schema toolSchema, arguments json.RawMessage) (json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(arguments))
	decoder.UseNumber()
	var normalized bytes.Buffer
	var copied int64
	replaceInteger := func(end int64, raw, integer string) {
		if raw == integer {
			return
		}
		normalized.Write(arguments[copied : end-int64(len(raw))])
		normalized.WriteString(integer)
		copied = end
	}
	if err := validateJSONValue(schema, decoder, replaceInteger); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("Tool arguments must contain one JSON object.")
	}
	if copied == 0 {
		return arguments, nil
	}
	normalized.Write(arguments[copied:])
	return normalized.Bytes(), nil
}

func validateJSONValue(schema toolSchema, decoder *json.Decoder, replaceInteger func(int64, string, string)) error {
	invalid := errors.New("Tool arguments do not match the tool schema.")
	token, err := decoder.Token()
	if err != nil {
		return invalid
	}
	switch schema.Type {
	case "object":
		if token != json.Delim('{') {
			return invalid
		}
		seen := make(map[string]bool, len(schema.Properties))
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			property, known := schema.Properties[name]
			if err != nil || !ok || !known || seen[name] {
				return errors.New("Tool arguments contain an unknown or duplicate field.")
			}
			seen[name] = true
			if err := validateJSONValue(property, decoder, replaceInteger); err != nil {
				return err
			}
		}
		for _, required := range schema.Required {
			if !seen[required] {
				return errors.New("Tool arguments omit a required field.")
			}
		}
		if schema.Not != nil && seen["seat_token"] && seen["controller_proof"] {
			return errors.New("Supply either a seat token or a controller proof.")
		}
		if close, err := decoder.Token(); err != nil || close != json.Delim('}') {
			return invalid
		}
	case "array":
		if token != json.Delim('[') {
			return invalid
		}
		for decoder.More() {
			if err := validateJSONValue(*schema.Items, decoder, replaceInteger); err != nil {
				return err
			}
		}
		if close, err := decoder.Token(); err != nil || close != json.Delim(']') {
			return invalid
		}
	case "integer":
		number, ok := token.(json.Number)
		if !ok {
			return invalid
		}
		integer, ok := exactJSONInteger(number.String())
		if !ok {
			return invalid
		}
		replaceInteger(decoder.InputOffset(), number.String(), integer)
	case "boolean":
		if _, ok := token.(bool); !ok {
			return invalid
		}
	case "string":
		value, ok := token.(string)
		if !ok || (len(schema.Enum) != 0 && !slices.Contains(schema.Enum, value)) {
			return invalid
		}
	}
	return nil
}

// Reduce the decimal token before constructing a rational to bound arithmetic work.
func exactJSONInteger(raw string) (string, bool) {
	const maxSafeInteger = 1<<53 - 1
	const maxDigits = 16
	mantissa, exponent := raw, "0"
	if index := strings.IndexAny(raw, "eE"); index >= 0 {
		mantissa, exponent = raw[:index], raw[index+1:]
	}
	unsigned, negative := strings.CutPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(unsigned, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return "0", true
	}
	significant := strings.TrimRight(digits, "0")
	if len(significant) > maxDigits {
		return "", false
	}
	power, err := strconv.ParseInt(exponent, 10, 64)
	bound := int64(len(mantissa)) + maxDigits
	if err != nil || power < -bound || power > bound {
		return "", false
	}
	power += int64(len(digits) - len(significant) - len(fraction))
	if power < -maxDigits || power > int64(maxDigits-len(significant)) {
		return "", false
	}
	if negative {
		significant = "-" + significant
	}
	number, ok := new(big.Rat).SetString(significant + "e" + strconv.FormatInt(power, 10))
	if !ok || !number.IsInt() {
		return "", false
	}
	integer := number.Num().Int64()
	if integer < -maxSafeInteger || integer > maxSafeInteger {
		return "", false
	}
	return number.Num().String(), true
}

var interchangeFormats = map[string]pb.ExportFormat{
	"fountain":  pb.ExportFormat_EXPORT_FORMAT_FOUNTAIN,
	"fdx":       pb.ExportFormat_EXPORT_FORMAT_FDX,
	"pdf_typst": pb.ExportFormat_EXPORT_FORMAT_PDF,
	"otio":      pb.ExportFormat_EXPORT_FORMAT_OTIO,
}

func normalizeExportFormat(field protoreflect.FieldDescriptor, value json.RawMessage) json.RawMessage {
	if field.Enum() == nil || field.Enum().FullName() != "sialki.cinema.v1.ExportFormat" {
		return value
	}
	var name string
	if err := json.Unmarshal(value, &name); err != nil {
		return value
	}
	format, ok := interchangeFormats[name]
	if !ok {
		return value
	}
	return json.RawMessage(`"` + format.String() + `"`)
}

type toolSchema struct {
	Type                 string                `json:"type,omitempty"`
	Description          string                `json:"description,omitempty"`
	Properties           map[string]toolSchema `json:"properties,omitempty"`
	Required             []string              `json:"required,omitempty"`
	AdditionalProperties *bool                 `json:"additionalProperties,omitempty"`
	Enum                 []string              `json:"enum,omitempty"`
	Items                *toolSchema           `json:"items,omitempty"`
	Not                  *toolSchema           `json:"not,omitempty"`
}

func messageSchema(message protoreflect.MessageDescriptor) toolSchema {
	allowAdditional := false
	properties := make(map[string]toolSchema, message.Fields().Len())
	for i := 0; i < message.Fields().Len(); i++ {
		field := message.Fields().Get(i)
		properties[string(field.Name())] = fieldSchema(field)
	}
	return toolSchema{Type: "object", Properties: properties, AdditionalProperties: &allowAdditional}
}

func fieldSchema(field protoreflect.FieldDescriptor) toolSchema {
	var schema toolSchema
	switch field.Kind() {
	case protoreflect.MessageKind:
		schema = messageSchema(field.Message())
	case protoreflect.EnumKind:
		schema.Type = "string"
		values := field.Enum().Values()
		for i := 0; i < values.Len(); i++ {
			if values.Get(i).Number() != 0 {
				schema.Enum = append(schema.Enum, string(values.Get(i).Name()))
			}
		}
		if field.Enum().FullName() == "sialki.cinema.v1.ExportFormat" {
			schema.Enum = append(schema.Enum, "fountain", "fdx", "pdf_typst", "otio")
		}
	case protoreflect.BoolKind:
		schema.Type = "boolean"
	case protoreflect.Int32Kind, protoreflect.Uint32Kind:
		schema.Type = "integer"
	case protoreflect.BytesKind:
		schema.Type = "string"
		schema.Description = "Base64 encoded bytes."
	case protoreflect.Int64Kind, protoreflect.Uint64Kind:
		schema.Type = "string"
		schema.Description = "Decimal integer encoded as a string."
	default:
		schema.Type = "string"
	}
	if field.IsList() {
		return toolSchema{Type: "array", Items: &schema}
	}
	return schema
}
