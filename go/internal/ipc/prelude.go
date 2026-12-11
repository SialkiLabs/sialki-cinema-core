package ipc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net"

	pb "github.com/sialki-labs/sialki-cinema-core/go/gen/sialki/cinema/v1"
	"google.golang.org/protobuf/proto"
)

const preludeLimit = 128

func (c *Client) authenticate(conn net.Conn) error {
	if err := verifyServerPeer(conn, c.pid); err != nil {
		return err
	}
	var nonce [secretBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	raw, err := proto.Marshal(&pb.KernelClientHello{ClientNonce: nonce[:]})
	if err != nil {
		return err
	}
	if err := writeFrame(conn, raw); err != nil {
		return err
	}
	raw, err = readBoundedFrame(conn, preludeLimit)
	if err != nil {
		return err
	}
	var hello pb.KernelServerHello
	if err := proto.Unmarshal(raw, &hello); err != nil {
		return err
	}
	if len(hello.ServerNonce) != secretBytes ||
		!hmac.Equal(hello.ServerProof, c.preludeMAC("sialki-ipc-v1 server\x00", nonce[:], hello.ServerNonce)) {
		return errors.New("kernel server did not prove its launch identity")
	}
	raw, err = proto.Marshal(&pb.KernelClientProof{
		ClientProof: c.preludeMAC("sialki-ipc-v1 client\x00", nonce[:], hello.ServerNonce),
	})
	if err != nil {
		return err
	}
	return writeFrame(conn, raw)
}

func (c *Client) preludeMAC(label string, clientNonce, serverNonce []byte) []byte {
	mac := hmac.New(sha256.New, c.bearer[:])
	mac.Write([]byte(label))
	mac.Write(clientNonce)
	mac.Write(serverNonce)
	return mac.Sum(nil)
}
