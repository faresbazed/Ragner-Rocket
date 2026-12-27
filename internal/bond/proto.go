// Package bond implements the ragnar-bond byte-level multipath protocol:
// one logical stream striped across several independent transport lanes,
// with sequence numbers, a bounded reorder buffer, cumulative-plus-holes
// acknowledgements and retransmission when a lane stalls or dies.
//
// The wire format is shared verbatim with the Ragnar-Panel ragnar-bond
// daemon (core/ragnar-bond/bond). Any change here must be mirrored there.
//
// Lane framing (all integers big-endian):
//
//	Handshake client→server: "RBND1" + ver(1) + sid(16)
//	Handshake server→client: "RBND1" + ver(1) + status(1)
//	Frame DATA  (1): seq(8) + len(4) + payload
//	Frame ACK   (2): ack(8) + holes(4) + (start(8) + count(4)) per hole
//	Frame CLOSE (3): final(8)
//	Frame PING  (4): sent(8, unix microseconds)
//	Frame PONG  (5): sent(8, echoed unchanged)
package bond

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// ProtocolVersion is the ragnar-bond wire version. The magic prefix is
// routed by the panel's fe_slowdns HAProxy entry to the ragnar-bond
// daemon; it deliberately matches none of the other first-byte markers
// ("SSH-", 0x00, 56-hex+CRLF, a TLS ClientHello or an HTTP request line).
const (
	ProtocolVersion = 1
	Magic           = "RBND1"
	magicLen        = len(Magic)
)

const (
	frameData  = 1
	frameAck   = 2
	frameClose = 3
	framePing  = 4
	framePong  = 5
)

// Handshake sizes.
const (
	clientHelloLen = magicLen + 1 + 16
	serverHelloLen = magicLen + 1 + 1
)

// maxHoles caps the selective ranges an ACK reports; a fuller reorder
// queue simply reports the first ones and relies on retransmission.
const maxHoles = 32

// ErrNotBonded reports a lane that did not answer with the ragnar-bond
// handshake (the server has no ragnar-bond behind its SlowDNS entry).
var ErrNotBonded = errors.New("ragnar-bond is not available on this server")

// maxPayload bounds one DATA frame's payload so a corrupt length cannot
// make the reader allocate without limit.
const maxPayload = 1 << 20

var errFrame = errors.New("ragnar-bond: malformed frame")

// hole is one selectively-acknowledged contiguous received range beyond
// the cumulative ack point.
type hole struct {
	start uint64
	count uint32
}

func encodeData(dst []byte, seq uint64, payload []byte) []byte {
	var hdr [13]byte
	hdr[0] = frameData
	binary.BigEndian.PutUint64(hdr[1:], seq)
	binary.BigEndian.PutUint32(hdr[9:], uint32(len(payload)))
	dst = append(dst, hdr[:]...)
	return append(dst, payload...)
}

func encodeAck(dst []byte, ack uint64, holes []hole) []byte {
	var hdr [13]byte
	hdr[0] = frameAck
	binary.BigEndian.PutUint64(hdr[1:], ack)
	n := min(len(holes), maxHoles)
	binary.BigEndian.PutUint32(hdr[9:], uint32(n))
	dst = append(dst, hdr[:]...)
	var range_ [12]byte
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint64(range_[:8], holes[i].start)
		binary.BigEndian.PutUint32(range_[8:], holes[i].count)
		dst = append(dst, range_[:]...)
	}
	return dst
}

func encodeClose(dst []byte, final uint64) []byte {
	var hdr [9]byte
	hdr[0] = frameClose
	binary.BigEndian.PutUint64(hdr[1:], final)
	return append(dst, hdr[:]...)
}

func encodePingPong(dst []byte, kind byte, sent uint64) []byte {
	var hdr [9]byte
	hdr[0] = kind
	binary.BigEndian.PutUint64(hdr[1:], sent)
	return append(dst, hdr[:]...)
}

func grow(dst []byte, n int) []byte {
	if cap(dst) < n {
		return make([]byte, n)
	}
	return dst[:n]
}

// helloClient builds the lane registration the client sends first.
func helloClient(dst []byte, sid [16]byte) []byte {
	dst = grow(dst, clientHelloLen)
	copy(dst, Magic)
	dst[magicLen] = ProtocolVersion
	copy(dst[magicLen+1:], sid[:])
	return dst
}

// readServerHello reads the daemon's reply and reports whether it is a
// valid ragnar-bond accept. Anything else means the far end is not a
// bond daemon (typically the SSH backend answering with its banner, or
// a socket it resets without reading the lane's hello - a server that
// closes with unread data sends an RST, which aborts this read on
// Windows before any banner bytes arrive). Every failure therefore
// reports ErrNotBonded with the cause, so the caller falls back to the
// single-lane path either way.
func readServerHello(r io.Reader) error {
	var buf [serverHelloLen]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return fmt.Errorf("%w: no bond reply: %v", ErrNotBonded, err)
	}
	if string(buf[:magicLen]) != Magic {
		return fmt.Errorf("%w: peer answered %q", ErrNotBonded, firstLine(buf[:]))
	}
	if buf[magicLen] != ProtocolVersion {
		return fmt.Errorf("ragnar-bond protocol version %d (want %d)", buf[magicLen], ProtocolVersion)
	}
	if status := buf[magicLen+1]; status != 0 {
		return fmt.Errorf("ragnar-bond refused the lane (status %d)", status)
	}
	return nil
}

// writeServerHello answers a lane registration.
func writeServerHello(w io.Writer) error {
	var buf [serverHelloLen]byte
	copy(buf[:], Magic)
	buf[magicLen] = ProtocolVersion
	buf[magicLen+1] = 0
	_, err := w.Write(buf[:])
	return err
}

// readClientHello reads a lane registration from a connection that just
// accepted. It returns the session id the lane belongs to.
func readClientHello(r io.Reader) (sid [16]byte, err error) {
	var buf [clientHelloLen]byte
	if _, err = io.ReadFull(r, buf[:]); err != nil {
		return sid, err
	}
	if string(buf[:magicLen]) != Magic {
		return sid, errFrame
	}
	if buf[magicLen] != ProtocolVersion {
		return sid, errFrame
	}
	copy(sid[:], buf[magicLen+1:])
	return sid, nil
}

// frame is one parsed lane frame. For DATA, seq is the payload's byte
// offset and payload its bytes; for ACK, seq is the cumulative ack point
// and holes the selectively acknowledged ranges; for CLOSE, seq is the
// final byte offset; for PING/PONG, seq is the timestamp echoed.
type frame struct {
	kind    byte
	seq     uint64
	payload []byte
	holes   []hole
}

// readFrame reads one lane frame. The five-minute read deadline lets a
// lane whose far end silently vanished still be reaped.
func readFrame(conn net.Conn) (f frame, err error) {
	conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
	var hdr [13]byte
	if _, err = io.ReadFull(conn, hdr[:1]); err != nil {
		return f, err
	}
	f.kind = hdr[0]
	switch f.kind {
	case frameData:
		if _, err = io.ReadFull(conn, hdr[1:13]); err != nil {
			return f, err
		}
		f.seq = binary64(hdr[1:9])
		n := binary32(hdr[9:13])
		if n > maxPayload {
			return f, errFrame
		}
		f.payload = make([]byte, n)
		_, err = io.ReadFull(conn, f.payload)
		return f, err
	case frameAck:
		if _, err = io.ReadFull(conn, hdr[1:13]); err != nil {
			return f, err
		}
		f.seq = binary64(hdr[1:9])
		count := int(binary32(hdr[9:13]))
		if count > maxHoles {
			return f, errFrame
		}
		if count > 0 {
			buf := make([]byte, 12*count)
			if _, err = io.ReadFull(conn, buf); err != nil {
				return f, err
			}
			for i := 0; i < count; i++ {
				f.holes = append(f.holes, hole{start: binary64(buf[12*i:]), count: binary32(buf[12*i+8:])})
			}
		}
		return f, nil
	case frameClose:
		if _, err = io.ReadFull(conn, hdr[1:9]); err != nil {
			return f, err
		}
		f.seq = binary64(hdr[1:9])
		return f, nil
	case framePing, framePong:
		if _, err = io.ReadFull(conn, hdr[1:9]); err != nil {
			return f, err
		}
		f.seq = binary64(hdr[1:9])
		return f, nil
	default:
		return f, errFrame
	}
}

// firstLine renders the beginning of a non-bond reply for diagnostics.
func firstLine(b []byte) string {
	s := string(b)
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			return s[:i]
		}
	}
	return s
}
