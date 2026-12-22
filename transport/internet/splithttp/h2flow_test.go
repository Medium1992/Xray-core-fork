package splithttp

import (
	"bytes"
	"errors"
	mrand "math/rand/v2"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2"
)

// scriptConn stands in for the connection under a governor: Read serves the
// bytes the test queued as the client's and then reports a timeout, Write
// records what reaches the client.
type scriptConn struct {
	net.Conn
	mu      sync.Mutex
	in, out bytes.Buffer
	closed  bool
}

func (c *scriptConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 443}
}

func (c *scriptConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.in.Len() == 0 {
		return 0, os.ErrDeadlineExceeded
	}
	return c.in.Read(b)
}

func (c *scriptConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	return c.out.Write(b)
}

func (c *scriptConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

func frames(f func(fr *http2.Framer)) []byte {
	var b bytes.Buffer
	fr := http2.NewFramer(&b, nil)
	fr.AllowIllegalWrites = true
	f(fr)
	return b.Bytes()
}

func writeDataSplit(fr *http2.Framer, id uint32, n int) {
	for n > 0 {
		m := min(n, h2MinMaxFrameSize)
		fr.WriteData(id, false, make([]byte, m))
		n -= m
	}
}

// flowHarness drives a governor through its real Read and Write paths.
type flowHarness struct {
	t       testing.TB
	conn    *scriptConn
	c       *flowConn
	buf     int
	readErr error
}

func newFlowHarnessWindow(t testing.TB, sendWindow int64) *flowHarness {
	sc := &scriptConn{}
	h := &flowHarness{t: t, conn: sc, c: newFlowConn(sc, flowDefault), buf: 64 << 10}
	h.c.sendWindow = sendWindow
	return h
}

func newFlowHarness(t testing.TB) *flowHarness { return newFlowHarnessWindow(t, 0) }

// fromClientRaw hands b to the governor as bytes the client sent and returns
// what the server's stack reads. A read error other than the script running
// dry is kept in readErr.
func (h *flowHarness) fromClientRaw(b []byte) (got []byte) {
	h.conn.in.Write(b)
	buf := make([]byte, h.buf)
	for {
		n, err := h.c.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				h.readErr = err
			}
			return got
		}
	}
}

func (h *flowHarness) fromClient(f func(fr *http2.Framer)) []byte {
	return h.fromClientRaw(frames(f))
}

// fromServer has the server's stack send frames and returns what the client
// gets.
func (h *flowHarness) fromServer(f func(fr *http2.Framer)) []byte {
	h.conn.out.Reset()
	if _, err := h.c.Write(frames(f)); err != nil {
		h.t.Fatal(err)
	}
	return bytes.Clone(h.conn.out.Bytes())
}

// goPreface is what a Go client opens a connection with.
func goPreface(stream, conn uint32) []byte {
	return append([]byte(h2Preface), frames(func(fr *http2.Framer) {
		fr.WriteSettings(
			http2.Setting{ID: http2.SettingEnablePush, Val: 0},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: stream},
			http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: 10 << 20},
		)
		if conn > 0 {
			fr.WriteWindowUpdate(0, conn)
		}
	})...)
}

func (h *flowHarness) openRequest(id uint32) []byte {
	return h.fromClient(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true, EndStream: true})
	})
}

// start is a Go client's connection with a download on stream 1 whose request
// the XHTTP handler accepted.
func (h *flowHarness) start() {
	h.fromClientRaw(goPreface(flowGoStreamWindow, flowGoConnWindow))
	h.fromServer(func(fr *http2.Framer) { fr.WriteSettings(); fr.WriteSettingsAck() })
	h.openRequest(1)
	h.c.requestAccepted(false)
}

// credits adds up the WINDOW_UPDATEs in b by stream.
func credits(t testing.TB, b []byte) map[uint32]int64 {
	got := map[uint32]int64{}
	fr := http2.NewFramer(nil, bytes.NewReader(b))
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return got
		}
		if w, ok := f.(*http2.WindowUpdateFrame); ok {
			got[w.StreamID] += int64(w.Increment)
		}
	}
}

// A client that does not announce a Go client's windows gets what it would
// without the governor, byte for byte, and so does the server.
func TestFlowLeavesOtherClientsAlone(t *testing.T) {
	for name, window := range map[string]uint32{"Chromium and Xray": 6 << 20, "Firefox": 131072, "the default": 0} {
		t.Run(name, func(t *testing.T) {
			h := newFlowHarnessWindow(t, flowServerSendWindow)
			client := append([]byte(h2Preface), frames(func(fr *http2.Framer) {
				if window == 0 {
					fr.WriteSettings()
				} else {
					fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
				}
				fr.WriteWindowUpdate(0, flowGoConnWindow)
				for id := uint32(1); id < 20; id += 2 {
					fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true})
					fr.WriteData(id, false, make([]byte, 1000))
					fr.WriteWindowUpdate(id, 70000)
				}
				fr.WritePing(true, [8]byte{1})
			})...)
			if got := h.fromClientRaw(client); !bytes.Equal(got, client) {
				t.Fatalf("the server got %d bytes that differ from the client's %d", len(got), len(client))
			}
			h.c.requestAccepted(false)
			server := frames(func(fr *http2.Framer) {
				fr.WriteSettings()
				writeDataSplit(fr, 1, 100<<10)
			})
			for _, b := range server {
				if _, err := h.c.Write([]byte{b}); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(h.conn.out.Bytes(), server) {
				t.Fatal("the client got other bytes than the server sent")
			}
		})
	}
}

// One with Go's stream window and another connection window shows only at its
// second frame: it is handed all of its credit, and gets no PING.
func TestFlowOtherConnectionWindowIsNotHeld(t *testing.T) {
	h := newFlowHarnessWindow(t, flowServerSendWindow)
	h.fromClientRaw(goPreface(flowGoStreamWindow, 15<<20))
	for id := uint32(1); id < 40; id += 2 {
		if got := flowShown + credits(t, h.openRequest(id))[id]; got != flowGoStreamWindow {
			t.Fatalf("stream %d: the server may send %d, the client granted %d", id, got, flowGoStreamWindow)
		}
	}
	h.c.requestAccepted(false)
	data := frames(func(fr *http2.Framer) { writeDataSplit(fr, 1, 100<<10) })
	if got := h.fromServer(func(fr *http2.Framer) { writeDataSplit(fr, 1, 100<<10) }); !bytes.Equal(got, data) {
		t.Fatal("the governor added to what the server sent")
	}
	got := credits(t, h.fromClient(func(fr *http2.Framer) { fr.WriteWindowUpdate(1, 5000) }))
	if got[1] != 5000 {
		t.Fatalf("5000 bytes of credit reached the server as %d", got[1])
	}
}

// A Go proxy that carries many users on one connection is not held to one
// client's budget: once a request says so, all of its credit goes on.
func TestFlowProxyIsNotHeld(t *testing.T) {
	h := newFlowHarnessWindow(t, flowServerSendWindow)
	h.start()
	h.c.requestAccepted(true)
	if got := flowShown + credits(t, h.openRequest(3))[3]; got != flowGoStreamWindow {
		t.Fatalf("a new stream may take %d", got)
	}
	h.fromServer(func(fr *http2.Framer) { writeDataSplit(fr, 1, 8<<10) })
	h.fromClient(func(fr *http2.Framer) { fr.WriteWindowUpdate(1, 8<<10) })
	if got := h.c.window(h.c.streams[1]); got != flowGoStreamWindow {
		t.Fatalf("a stream opened before may take %d after its next credit", got)
	}
}

// The governor pings once a request was accepted, not before, and keeps the
// ACK from the stack. A PING of the stack's own is none of its business.
func TestFlowPingsOnlyAfterAnAcceptedRequest(t *testing.T) {
	h := newFlowHarness(t)
	h.fromClientRaw(goPreface(flowGoStreamWindow, flowGoConnWindow))
	h.openRequest(1)
	answer := func(fr *http2.Framer) { writeDataSplit(fr, 1, 100) }
	if got := h.fromServer(answer); !bytes.Equal(got, frames(answer)) {
		t.Fatal("something was added before a request was accepted")
	}
	h.c.requestAccepted(false)
	rest, ok := bytes.CutPrefix(h.fromServer(answer), frames(answer))
	f, err := http2.NewFramer(nil, bytes.NewReader(rest)).ReadFrame()
	ping, isPing := f.(*http2.PingFrame)
	if !ok || err != nil || !isPing || ping.IsAck() {
		t.Fatalf("after the answer the client got %x, want a PING", rest)
	}
	if got := h.fromClient(func(fr *http2.Framer) { fr.WritePing(true, ping.Data) }); len(got) != 0 {
		t.Fatalf("the ACK reached the stack: %x", got)
	}
	foreign := func(fr *http2.Framer) { fr.WritePing(true, [8]byte{9}) }
	if got := h.fromClient(foreign); !bytes.Equal(got, frames(foreign)) {
		t.Fatalf("the ACK of the stack's PING reached it as %x", got)
	}
	if h.c.rttBase == 0 {
		t.Fatal("no round trip measured")
	}
}

// A PING goes between two frames only, however the stack's writes are cut.
func TestFlowPingKeepsFramesWhole(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFlowHarness(t)
		h.start()
		h.conn.out.Reset()
		data := frames(func(fr *http2.Framer) { writeDataSplit(fr, 1, 300<<10) })
		pings := 0
		for rest := data; len(rest) > 0; {
			n := min(len(rest), 1+mrand.IntN(3*h2MinMaxFrameSize))
			if _, err := h.c.Write(rest[:n]); err != nil {
				t.Fatal(err)
			}
			rest = rest[n:]
			time.Sleep(flowPingTimeout)
		}
		var got []byte
		fr := http2.NewFramer(nil, &h.conn.out)
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				break
			}
			switch f := f.(type) {
			case *http2.DataFrame:
				got = append(got, f.Data()...)
			case *http2.PingFrame:
				pings++
			default:
				t.Fatalf("unexpected %v", f)
			}
		}
		if len(got) != 300<<10 || pings == 0 {
			t.Fatalf("%d bytes of data and %d PINGs came through", len(got), pings)
		}
	})
}

// A Go client's later SETTINGS move the window the stack was shown so that it
// never stands above the client's, and where that is impossible the
// connection ends.
func TestFlowClientChangesItsWindow(t *testing.T) {
	settings := func(v uint32) func(fr *http2.Framer) {
		return func(fr *http2.Framer) {
			fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: v})
		}
	}
	h := newFlowHarness(t)
	h.start()
	stack := func() int64 { return h.c.window(h.c.streams[1]) }
	before := stack()
	h.fromClient(settings(8 << 20))
	if got := stack(); got < before || got > 8<<20 {
		t.Fatalf("after the window was raised the server may send %d, before %d", got, before)
	}
	h.fromClient(settings(2 << 20))
	if got := stack(); got > 2<<20 || h.readErr != nil {
		t.Fatalf("the server may send %d of a 2 MiB window, read error %v", got, h.readErr)
	}
	h.fromClient(settings(1000))
	if !errors.Is(h.readErr, errFlowGivenUp) || !h.conn.closed {
		t.Fatalf("a window lowered under the credit handed on: read error %v, closed %v", h.readErr, h.conn.closed)
	}
}

// Malformed SETTINGS reach the stack as they came, for it to refuse.
func TestFlowMalformedSettingsReachTheStack(t *testing.T) {
	bad := func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 31})
	}
	h := newFlowHarness(t)
	h.start()
	if got := h.fromClient(bad); !bytes.Equal(got, frames(bad)) {
		t.Fatalf("got %x", got)
	}
}

// After GOAWAY the governor follows the stack: streams past the last are gone
// and none is taken up.
func TestFlowGoAway(t *testing.T) {
	h := newFlowHarnessWindow(t, flowServerSendWindow)
	h.start()
	h.openRequest(3)
	h.fromServer(func(fr *http2.Framer) { fr.WriteGoAway(1, http2.ErrCodeNo, nil) })
	if got := credits(t, h.openRequest(5)); len(got) != 0 || len(h.c.streams) != 1 || h.c.streams[1] == nil {
		t.Fatalf("%d streams tracked, credit %v", len(h.c.streams), got)
	}
	if held := h.c.held(h.c.streams[1]); h.c.liveHeld != held {
		t.Fatalf("%d counted as held, stream 1 holds %d", h.c.liveHeld, held)
	}
}

func TestFlowTooManyStreamsEndTheConnection(t *testing.T) {
	h := newFlowHarnessWindow(t, flowServerSendWindow)
	h.start()
	for i := uint32(1); i <= flowMaxStreams && h.readErr == nil; i++ {
		h.openRequest(1 + 2*i)
	}
	if !errors.Is(h.readErr, errFlowGivenUp) {
		t.Fatalf("read error %v", h.readErr)
	}
}

// Read never puts what the governor adds past the buffer it was given.
func TestFlowReadStaysInBuffer(t *testing.T) {
	sc := &scriptConn{}
	c := newFlowConn(sc, flowDefault)
	in := append(goPreface(flowGoStreamWindow, flowGoConnWindow), frames(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x82}, EndHeaders: true})
	})...)
	sc.in.Write(in)
	buf := bytes.Repeat([]byte{0xee}, 1024)
	if _, err := c.Read(buf[:len(in)]); err != nil {
		t.Fatal(err)
	}
	if i := bytes.IndexFunc(buf[len(in):], func(r rune) bool { return r != 0xfffd }); i >= 0 {
		t.Fatalf("Read wrote past the %d-byte buffer it was given, at %d", len(in), len(in)+i)
	}
}

func FuzzFlowConn(f *testing.F) {
	f.Add(goPreface(flowGoStreamWindow, flowGoConnWindow), []byte{3, 200, 1})
	f.Add(goPreface(6<<20, 15<<20), []byte{9})
	f.Fuzz(func(t *testing.T, in, cuts []byte) {
		h := newFlowHarnessWindow(t, flowServerSendWindow)
		h.buf = 1 + len(in)%700
		if len(cuts) > 0 && cuts[0]%2 == 0 {
			h.fromClientRaw(goPreface(flowGoStreamWindow, flowGoConnWindow))
			h.openRequest(1)
			h.c.requestAccepted(false)
		}
		var sent []byte
		for i, n := range cuts {
			k := min(int(n), len(in))
			part := in[:k]
			in = in[k:]
			if i%3 == 2 {
				h.conn.out.Reset()
				if n, err := h.c.Write(part); err == nil && (n != k || !bytes.HasPrefix(h.conn.out.Bytes(), part)) {
					t.Fatalf("the client got %x of the server's %x", h.conn.out.Bytes(), part)
				}
				continue
			}
			sent = append(sent, h.fromClientRaw(part)...)
		}
		if h.c.liveHeld < 0 || h.c.closed && len(h.c.streams) > 0 {
			t.Fatalf("%d held by live downloads, %d streams after the end", h.c.liveHeld, len(h.c.streams))
		}
	})
}
