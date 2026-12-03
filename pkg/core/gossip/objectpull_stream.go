package gossip

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/vmihailenco/msgpack/v5"
)

// ObjectPullALPN identifies the bidirectional protocol on the existing TCP listener.
const (
	ObjectPullALPN          = "photon-gossip-object-pull/2"
	ObjectPullCatalogALPN   = "photon-gossip-object-pull/2+catalog"
	ObjectPullBootstrapALPN = "photon-gossip-object-pull/2+bootstrap"
)

const maxObjectPullFrame = (8 << 20) + 1024

// ObjectPullFrame IDs are allocated independently by each requester. A response
// echoes the request ID and is only matched against locally originated requests.
type ObjectPullFrame struct {
	ID       uint64              `msgpack:"i"`
	Request  *ObjectPullRequest  `msgpack:"q,omitempty"`
	Response *ObjectPullResponse `msgpack:"r,omitempty"`
}

func ReadObjectPullFrame(r io.Reader) (ObjectPullFrame, error) {
	payload, err := readLengthPrefixed(r, maxObjectPullFrame)
	if err != nil {
		return ObjectPullFrame{}, err
	}
	var frame ObjectPullFrame
	if err := msgpack.Unmarshal(payload, &frame); err != nil {
		return ObjectPullFrame{}, err
	}
	if frame.ID == 0 || (frame.Request == nil) == (frame.Response == nil) {
		return ObjectPullFrame{}, errors.New("invalid gossip object-pull frame")
	}
	if frame.Response != nil {
		frame.Response.FrameBytes = 4 + len(payload)
	}
	return frame, nil
}

func WriteObjectPullFrame(w io.Writer, frame ObjectPullFrame) error {
	payload, err := msgpack.Marshal(&frame)
	if err != nil {
		return err
	}
	if len(payload) > maxObjectPullFrame {
		return errors.New("gossip object-pull frame exceeds size limit")
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}
