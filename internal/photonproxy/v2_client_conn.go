package photonproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HiggsNet/photon/internal/trusttunnel"
)

// The two independent in-memory pipes give the HTTP/2 stream reversible
// deadlines and TCP half-close without opening a local listening socket.
type v2StreamConn struct {
	reader  net.Conn
	writer  net.Conn
	remote  proxyAddr
	stop    func() error
	readErr atomic.Pointer[error]
}

type proxyAddr struct{ network, address string }

func (a proxyAddr) Network() string { return a.network }
func (a proxyAddr) String() string  { return a.address }

func newV2StreamConn(stream *tunnelStream, target string, closeStream func() error) *v2StreamConn {
	reader, download := net.Pipe()
	writer, upload := net.Pipe()
	conn := &v2StreamConn{reader: reader, writer: writer, remote: proxyAddr{"tcp", target}}
	stop := context.AfterFunc(stream.ctx, func() {
		// Closing the bridge endpoints keeps all goroutines unblocked when
		// the directory revokes this stream.
		_ = upload.Close()
		_ = download.Close()
	})
	conn.stop = sync.OnceValue(func() error {
		_ = reader.Close()
		_ = writer.Close()
		_ = upload.Close()
		_ = download.Close()
		stop()
		return closeStream()
	})
	var finished atomic.Int32
	drained := func() {
		if finished.Add(1) == 2 {
			stop()
			_ = closeStream()
		}
	}
	go func() {
		defer drained()
		defer download.Close()
		if _, err := io.Copy(download, stream); err != nil && !errors.Is(err, io.ErrClosedPipe) {
			conn.readErr.Store(&err)
		}
	}()
	go func() {
		defer drained()
		defer upload.Close()
		if _, err := io.Copy(stream, upload); err != nil {
			_ = closeStream()
			return
		}
		_ = stream.CloseWrite()
	}()
	return conn
}

func (c *v2StreamConn) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	if errors.Is(err, io.EOF) {
		if upstream := c.readErr.Load(); upstream != nil {
			return n, *upstream
		}
	}
	return n, err
}

func (c *v2StreamConn) Write(p []byte) (int, error) { return c.writer.Write(p) }
func (c *v2StreamConn) CloseWrite() error           { return c.writer.Close() }
func (c *v2StreamConn) Close() error                { return c.stop() }
func (c *v2StreamConn) LocalAddr() net.Addr         { return proxyAddr{"tcp", "photon"} }
func (c *v2StreamConn) RemoteAddr() net.Addr        { return c.remote }
func (c *v2StreamConn) SetReadDeadline(t time.Time) error {
	return c.reader.SetReadDeadline(t)
}
func (c *v2StreamConn) SetWriteDeadline(t time.Time) error {
	return c.writer.SetWriteDeadline(t)
}
func (c *v2StreamConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

// A single CONNECT stream is a separate UDP association at the peer. The
// source token is only used to associate replies within this stream.
var v2PacketSource = netip.MustParseAddrPort("127.0.0.1:1")

type v2PacketConn struct {
	stream *v2StreamConn
	input  *bufio.Reader
	readMu sync.Mutex
}

func newV2PacketConn(stream *tunnelStream, closeStream func() error) *v2PacketConn {
	conn := newV2StreamConn(stream, trusttunnel.UDPAuthority, closeStream)
	return &v2PacketConn{stream: conn, input: bufio.NewReaderSize(conn, trusttunnel.MaxResponseFrameSize)}
}

func (c *v2PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		packet, err := trusttunnel.ReadBufferedResponse(c.input)
		if err != nil {
			return 0, nil, err
		}
		if packet.Destination == v2PacketSource {
			return copy(p, packet.Payload), net.UDPAddrFromAddrPort(packet.Source), nil
		}
	}
}

func (c *v2PacketConn) WriteTo(p []byte, address net.Addr) (int, error) {
	target, ok := address.(*net.UDPAddr)
	if !ok || target == nil || !target.AddrPort().IsValid() || target.Port <= 0 || target.Port > 65535 {
		return 0, errors.New("Proxy v2 UDP destination must be an IP address and port")
	}
	writer := v2PacketWriter{Writer: c.stream}
	err := trusttunnel.WriteRequest(&writer, trusttunnel.Datagram{
		Source: v2PacketSource, Destination: target.AddrPort(), Payload: p,
	})
	if err != nil {
		// A partially written datagram has already committed its frame length.
		if writer.written != 0 {
			_ = c.Close()
		}
		return 0, err
	}
	return len(p), nil
}

func (c *v2PacketConn) Close() error                       { return c.stream.Close() }
func (c *v2PacketConn) LocalAddr() net.Addr                { return net.UDPAddrFromAddrPort(v2PacketSource) }
func (c *v2PacketConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *v2PacketConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *v2PacketConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

type v2PacketWriter struct {
	io.Writer
	written int
}

func (w *v2PacketWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.written += n
	return n, err
}
