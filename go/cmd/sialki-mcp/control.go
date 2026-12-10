package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	pb "github.com/sialki-labs/sialki-cinema-core/go/gen/sialki/cinema/v1"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/ipc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const maxControlInput = 64 << 10

func runSeatControl(ctx context.Context, command string, args []string, input io.Reader, output io.Writer) (int, error) {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	endpoint := flags.String("control-endpoint-file", "", "owner only IPC descriptor published by the running gateway")
	proofFile := flags.String("controller-proof-file", "", "owner only file containing the 32 byte controller proof")
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "Usage: sialki-mcp %s [flags]\n", command)
		fmt.Fprintln(flags.Output(), "Read the control request as Protobuf JSON on stdin and write the result on stdout.")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	if *endpoint == "" || *proofFile == "" || flags.NArg() != 0 {
		return 2, errors.New("Seat control requires the endpoint and controller proof files.")
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxControlInput+1))
	if err != nil || len(raw) > maxControlInput {
		return 2, errors.New("Seat control request could not be read or exceeds its size limit.")
	}
	proof, err := ipc.ReadControllerProof(*proofFile)
	if err != nil {
		return 2, fmt.Errorf("read controller proof: %w", err)
	}
	defer clear(proof[:])
	request := &pb.KernelRequest{ControllerProof: proof[:]}
	reflected := request.ProtoReflect()
	operation := protoreflect.Name(strings.ReplaceAll(command, "-", "_"))
	field := reflected.Descriptor().Fields().ByName(operation)
	if err := protojson.Unmarshal(raw, reflected.Mutable(field).Message().Interface()); err != nil {
		return 2, errors.New("Seat control arguments do not match the request schema.")
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client, err := ipc.Attach(ctx, *endpoint)
	if err != nil {
		return 1, fmt.Errorf("attach to cinema kernel: %w", err)
	}
	defer client.Close()
	payload, failure := callKernel(ctx, client, operation, request)
	if failure != nil {
		return 1, fmt.Errorf("%s: %s", failure.GetCode(), failure.GetMessage())
	}
	if _, err := fmt.Fprintln(output, string(payload)); err != nil {
		return 1, fmt.Errorf("write seat control result: %w", err)
	}
	return 0, nil
}
