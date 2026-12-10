package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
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
	server := mcp.NewServer(&mcp.Implementation{Name: "sialki-cinema", Version: version}, nil)
	envelopeFields := (&pb.KernelRequest{}).ProtoReflect().Descriptor().Fields()
	for _, tool := range catalog.Tools {
		operation := envelopeFields.ByName(protoreflect.Name(strings.TrimPrefix(tool.Name, "cinema_")))
		schema := messageSchema(operation.Message())
		schema.Required = tool.Required
		schema.Properties["seat_token"] = fieldSchema(envelopeFields.ByName("seat_token"))
		proof := fieldSchema(envelopeFields.ByName("controller_proof"))
		proof.Description = "Base64 encoded controller proof for a trusted local operator."
		schema.Properties["controller_proof"] = proof
		server.AddTool(&mcp.Tool{Name: tool.Name, Description: tool.Description, InputSchema: schema},
			func(ctx context.Context, call *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				request, err := decodeToolArguments(operation, call.Params.Arguments)
				if err != nil {
					return toolFailure("INVALID_ARGUMENT", err.Error()), nil
				}
				payload, failure := callKernel(ctx, kernel, operation.Name(), request)
				if failure != nil {
					return toolFailure(failure.GetCode(), failure.GetMessage()), nil
				}
				return &mcp.CallToolResult{
					Content:           []mcp.Content{&mcp.TextContent{Text: string(payload)}},
					StructuredContent: payload,
				}, nil
			})
	}
	return server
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
	decoder := json.NewDecoder(bytes.NewReader(arguments))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return nil, errors.New("Tool arguments must be a JSON object.")
	}
	credentials := make(map[string]json.RawMessage)
	input := make(map[string]json.RawMessage)
	for decoder.More() {
		key, err := decoder.Token()
		name, isString := key.(string)
		var value json.RawMessage
		if err != nil || !isString || decoder.Decode(&value) != nil {
			return nil, errors.New("Tool arguments contain invalid JSON.")
		}
		switch name {
		case "seat_token", "controller_proof":
			if _, repeated := credentials[name]; repeated {
				return nil, errors.New("Tool arguments contain a duplicate credential field.")
			}
			credentials[name] = value
		default:
			if _, repeated := input[name]; repeated {
				return nil, errors.New("Tool arguments contain a duplicate field.")
			}
			field := operation.Message().Fields().ByName(protoreflect.Name(name))
			if field == nil {
				return nil, errors.New("Tool arguments contain an unknown field.")
			}
			input[name] = normalizeExportFormat(field, value)
		}
	}
	if closeToken, err := decoder.Token(); err != nil || closeToken != json.Delim('}') {
		return nil, errors.New("Tool arguments contain invalid JSON.")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("Tool arguments must contain one JSON object.")
	}
	token, hasToken := credentials["seat_token"]
	proof, hasProof := credentials["controller_proof"]
	if hasToken && hasProof {
		return nil, errors.New("Supply either a seat token or a controller proof.")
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
		if bytes.Equal(token, []byte("null")) || protojson.Unmarshal(token, request.SeatToken) != nil {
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
	Type                 string                `json:"type"`
	Description          string                `json:"description,omitempty"`
	Properties           map[string]toolSchema `json:"properties,omitempty"`
	Required             []string              `json:"required,omitempty"`
	AdditionalProperties *bool                 `json:"additionalProperties,omitempty"`
	Enum                 []string              `json:"enum,omitempty"`
	Items                *toolSchema           `json:"items,omitempty"`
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
