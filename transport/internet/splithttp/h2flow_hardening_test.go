package splithttp

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/log"
	"golang.org/x/net/http2"
)

func TestMain(m *testing.M) {
	// Most tests drive the governor without the XHTTP handler, which is what
	// accepts a request, see requestAccepted.
	flowAcceptAll = true
	os.Exit(m.Run())
}

// newUnacceptedHarness is a server harness whose connection has not had a
// request accepted yet, as each one starts outside tests.
func newUnacceptedHarness(t *testing.T) *flowHarness {
	t.Helper()
	sc := &scriptConn{}
	c := newFlowConn(sc, flowDefault, flowDefault)
	c.accepted = false
	h := &flowHarness{t: t, conn: sc, c: c}
	if got := h.fromClientRaw([]byte(h2Preface)); string(got) != h2Preface {
		t.Fatalf("preface reached the server as %q", got)
	}
	return h
}

// TestFlowServerPingsOnlyForAnAcceptedRequest: a client that only opens
// HTTP/2 and sends requests the handler refuses, such as a probe on plain
// TLS, sees no PING; the first accepted request gets the tagged PING ahead of
// its response, where a governed client looks for it.
func TestFlowServerPingsOnlyForAnAcceptedRequest(t *testing.T) {
	h := newUnacceptedHarness(t)
	var got []byte
	got = append(got, h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 4 << 20})
	})...)
	got = append(got, h.fromServer(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20})
		fr.WriteSettingsAck()
	})...)
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x82}, EndHeaders: true, EndStream: true})
	})
	// A refused request: 404, then nothing else.
	got = h.fromServer(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x8d}, EndHeaders: true, EndStream: true})
	})
	h.dueForPing()
	got = append(got, h.fromServer(func(fr *http2.Framer) { fr.WritePing(false, [8]byte{}) })...)
	for _, p := range pings(t, got) {
		if p != ([8]byte{}) {
			t.Fatalf("a connection without an accepted request got the governor's PING %x", p)
		}
	}

	h.fromClient(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: []byte{0x82}, EndHeaders: true})
	})
	h.c.requestAccepted()
	h.sync()
	got = append(h.conn.take(), h.fromServer(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: []byte{0x88}, EndHeaders: true})
	})...)
	fr := http2.NewFramer(nil, bytes.NewReader(got))
	first, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	ping, ok := first.(*http2.PingFrame)
	if !ok || ping.IsAck() {
		t.Fatalf("the accepted request's response came after %v, want the governor's PING first", first.Header())
	}
	if binary.BigEndian.Uint32(ping.Data[:]) != flowPingTag {
		t.Fatalf("first PING %x is not tagged", ping.Data)
	}
	if _, err := fr.ReadFrame(); err != nil {
		t.Fatalf("response after the PING: %v", err)
	}

	// The next accepted request sends no second PING.
	h.c.requestAccepted()
	h.sync()
	if got := h.conn.take(); len(got) > 0 {
		t.Fatalf("a second accepted request sent %x", got)
	}
}

// TestFlowConnContextKeysTheGovernor: the handler finds the governor of its
// request's connection, bare or over TLS.
func TestFlowConnContextKeysTheGovernor(t *testing.T) {
	c := newFlowConn(&scriptConn{}, flowDefault, flowDefault)
	for _, conn := range []net.Conn{c, flowTLSConn{c}} {
		if got, _ := flowConnContext(context.Background(), conn).Value(flowConnKey{}).(*flowConn); got != c {
			t.Fatalf("%T: context holds %v", conn, got)
		}
	}
	if got := flowConnContext(context.Background(), &scriptConn{}).Value(flowConnKey{}); got != nil {
		t.Fatalf("an ungoverned connection's context holds %v", got)
	}
}

// TestFlowOversizedFrameIsTheStacksToRefuse: a DATA frame over the 16 KiB the
// client was told reaches the stack even past its stream's window; one of
// 16 KiB there is dropped and its stream reset.
func TestFlowOversizedFrameIsTheStacksToRefuse(t *testing.T) {
	for _, over := range []int{1, 0} {
		h := newFlowHarness(t)
		h.openStream(4 << 20)
		h.c.serverShown = 0
		in := frames(func(fr *http2.Framer) { fr.WriteData(1, false, make([]byte, h2MinMaxFrameSize+over)) })
		got := h.fromClientRaw(in)
		if passed := bytes.HasPrefix(got, in); passed != (over > 0) {
			t.Fatalf("%d bytes over: reached the stack %v", over, passed)
		}
		if h.c.isBroken() {
			t.Fatalf("%d bytes over: the governor ended the connection", over)
		}
	}
}

// TestFlowOversizedFrameIsAnsweredAsStock: h2Flow does not show in the answer
// to a frame over the advertised size, on a request the handler refuses.
func TestFlowOversizedFrameIsAnsweredAsStock(t *testing.T) {
	react := func(governed bool) string {
		conf := &http.HTTP2Config{MaxReadFrameSize: h2MinMaxFrameSize}
		up, down := flowLimit{}, flowLimit{}
		if governed {
			up, down = testUp, testDown
			var err error
			// A configured frame size is not what the governor shows either.
			c := &Config{H2Flow: &H2FlowConfig{Mode: 1}, H2Params: []byte(`{"MaxReadFrameSize": 1048576}`)}
			if conf, err = c.serverHTTP2Config(); err != nil {
				t.Fatal(err)
			}
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		protocols := new(http.Protocols)
		protocols.SetUnencryptedHTTP2(true)
		srv := &http.Server{Handler: http.NotFoundHandler(), Protocols: protocols, HTTP2: conf}
		go srv.Serve(&testListener{Listener: ln, up: up, down: down})
		defer srv.Close()
		return h2Reaction(t, ln.Addr().String(), frames(func(fr *http2.Framer) {
			fr.WriteSettings()
			// POST http://a/
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x83, 0x86, 0x84, 0x41, 1, 'a'}, EndHeaders: true})
			fr.WriteData(1, false, make([]byte, h2MinMaxFrameSize+1))
		}))
	}
	want := react(false)
	if !strings.Contains(want, "goaway FRAME_SIZE_ERROR") {
		t.Fatalf("stock server: %s", want)
	}
	if got := react(true); got != want {
		t.Fatalf("governed server: %s; stock: %s", got, want)
	}
}

// TestFlowGuardWaitsForAnAcceptedRequest: the guard sends no PING before a
// request is accepted.
func TestFlowGuardWaitsForAnAcceptedRequest(t *testing.T) {
	c := newFlowConn(&scriptConn{}, flowDefault, flowDefault)
	c.settingsSent, c.accepted, c.downParked = true, false, 1
	c.mode.Store(flowH2)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.fireGuard()
	if c.guardProbe || len(c.wqueue) > 0 {
		t.Fatal("the guard sent a PING before any accepted request")
	}
	c.accepted = true
	c.fireGuard()
	if !c.guardProbe || len(c.wqueue) == 0 {
		t.Fatal("the guard sent no PING after one")
	}
}

// TestFlowResetQueueIsBounded: a client that keeps opening streams and
// sending past their windows while it reads nothing cannot grow the queue of
// resets for it without end.
func TestFlowResetQueueIsBounded(t *testing.T) {
	h := newFlowHarness(t)
	h.openStream(4 << 20)
	h.c.mu.Lock()
	shown := int(h.c.serverShown)
	h.c.mu.Unlock()
	// Hold the write side, as a client that reads nothing does.
	h.c.wmu.Lock()
	defer h.c.wmu.Unlock()
	resets := 0
	for id := uint32(3); id < 1<<20 && !h.c.isBroken(); id += 2 {
		// The server reads each body and hands its connection credit back,
		// so the connection window always has room for the next stream.
		h.c.mu.Lock()
		h.c.upConnForwarded += int64(shown) + h2MinMaxFrameSize
		h.c.mu.Unlock()
		// Read as the server does, without waiting for the held write side.
		h.conn.feed(frames(func(fr *http2.Framer) {
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true})
			for sent := 0; sent <= shown; sent += h2MinMaxFrameSize {
				fr.WriteData(id, false, make([]byte, h2MinMaxFrameSize))
			}
		}))
		buf := make([]byte, 64<<10)
		for {
			if _, err := h.c.Read(buf); err != nil {
				break
			}
		}
		h.c.mu.Lock()
		queued := len(h.c.wqueue)
		h.c.mu.Unlock()
		if !h.c.isBroken() {
			resets++
		}
		if queued > flowQueueMax+h2FrameHeader+4 {
			t.Fatalf("%d bytes queued for a client that reads nothing", queued)
		}
	}
	if !h.c.isBroken() {
		t.Fatal("the client was never given up on")
	}
	if want := flowQueueMax / (h2FrameHeader + 4) / 2; resets < want {
		t.Fatalf("given up on after %d resets, want the queue's bound (%d) to end it", resets, want)
	}
}

// TestFlowGuardProbeIsNotLostBehindResets: a reset queued for the client does
// not keep the guard's PING from being sent once it is noted as sent.
func TestFlowGuardProbeIsNotLostBehindResets(t *testing.T) {
	c := newFlowConn(&scriptConn{}, flowDefault, flowDefault)
	c.settingsSent = true
	c.mode.Store(flowH2)
	c.streams[1] = &flowStream{}
	c.downParked = 1
	c.wmu.Lock()
	c.wqueue = appendRSTStream(c.wqueue, 3, h2ErrFlowControl)
	c.fireGuard()
	c.mu.Lock()
	probe, queued := c.guardProbe, c.wqueue
	c.mu.Unlock()
	c.wmu.Unlock()
	if !probe {
		t.Fatal("the guard sent no probe while a reset was queued")
	}
	fr := http2.NewFramer(nil, bytes.NewReader(queued))
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal("the probe noted as sent is not in the queue")
		}
		if p, ok := f.(*http2.PingFrame); ok && !p.IsAck() {
			break
		}
	}
	// A guard that fires again before the probe is written queues no second.
	c.wmu.Lock()
	before := len(c.wqueue)
	c.fireGuard()
	after := len(c.wqueue)
	c.wmu.Unlock()
	if after != before {
		t.Fatalf("a second probe was queued: %d bytes, then %d", before, after)
	}
}

type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) Handle(msg log.Message) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, msg.String())
}

// with returns the lines that contain part.
func (l *logLines) with(part string) (lines []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, part) {
			lines = append(lines, line)
		}
	}
	return lines
}

func captureLog(t *testing.T) *logLines {
	l := &logLines{}
	log.RegisterHandler(l)
	t.Cleanup(func() { log.RegisterHandler(&logLines{}) })
	return l
}

// TestFlowGiveUpSaysWhyOnce: a connection the governor gives up leaves one
// debug line with its peer and the reason.
func TestFlowGiveUpSaysWhyOnce(t *testing.T) {
	lines := captureLog(t)
	h := newFlowHarness(t)
	h.openStream(4 << 20)
	for range 2 {
		h.fromClient(func(fr *http2.Framer) { writeDataSplit(fr, 1, 2<<20) })
		h.c.Write(frames(func(fr *http2.Framer) { fr.WriteSettingsAck() }))
	}
	if !h.c.isBroken() {
		t.Fatal("a client past the connection window was not given up on")
	}
	got := lines.with("XHTTP h2Flow: closing")
	if len(got) != 1 || !strings.Contains(got[0], "192.0.2.7:443: the client sent past the connection window") || !strings.Contains(got[0], "[Debug]") {
		t.Fatalf("logged %q", got)
	}
}

// TestFlowIgnoredFrameSizeIsWarnedAbout: h2Params' frame size has no effect
// with h2Flow on, and only then is said to be ignored.
func TestFlowIgnoredFrameSizeIsWarnedAbout(t *testing.T) {
	for _, tc := range []struct {
		mode   int32
		params string
		warn   bool
	}{
		{1, `{"MaxReadFrameSize": 1048576}`, true},
		{1, `{"MaxReadFrameSize": 16384}`, false},
		{1, `{"MaxConcurrentStreams": 100}`, false},
		{2, `{"MaxReadFrameSize": 1048576}`, false},
	} {
		lines := captureLog(t)
		c := &Config{H2Flow: &H2FlowConfig{Mode: tc.mode}, H2Params: []byte(tc.params)}
		if _, err := c.serverHTTP2Config(); err != nil {
			t.Fatal(err)
		}
		if got := lines.with("MaxReadFrameSize"); (len(got) == 1) != tc.warn || len(got) > 1 {
			t.Errorf("mode %d, %s: logged %q", tc.mode, tc.params, got)
		}
	}
}

// TestFlowLeavesDownloadSettingsUngoverned: h2Flow does not reach
// downloadSettings that say nothing of it.
func TestFlowLeavesDownloadSettingsUngoverned(t *testing.T) {
	flow := func(mode int32) *Config { return &Config{H2Flow: &H2FlowConfig{Mode: mode}} }
	for _, tc := range []struct {
		name         string
		outer, inner *Config
		want         bool
	}{
		{"on, unset", flow(1), &Config{}, true},
		{"on, only windows set", flow(1), flow(0), true},
		{"on, on", flow(1), flow(1), false},
		{"on, off", flow(1), flow(2), false},
		{"unset, unset", &Config{}, &Config{}, false},
	} {
		if got := tc.outer.leavesUngoverned(tc.inner); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	defer flowEnabled.Store(flowEnabled.Load())
	flowEnabled.Store(true)
	if flow(1).leavesUngoverned(&Config{}) {
		t.Error("the environment turns it on for both")
	}
}

// TestFlowNoDownloadCreditBeforeAnAcceptedRequest: the stack gets no download
// credit past the window it was shown before a request is accepted, so a
// client may lower its window to 0 and keep the connection.
func TestFlowNoDownloadCreditBeforeAnAcceptedRequest(t *testing.T) {
	h := newUnacceptedHarness(t)
	opened := h.openStream(1 << 20)
	credited := func(b []byte, id uint32) bool {
		fr := http2.NewFramer(nil, bytes.NewReader(b))
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return false
			}
			if w, ok := f.(*http2.WindowUpdateFrame); ok && w.StreamID == id {
				return true
			}
		}
	}
	if credited(opened, 1) {
		t.Fatal("credit for a request not accepted")
	}
	h.fromClient(func(fr *http2.Framer) { fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}) })
	if h.c.isBroken() {
		t.Fatal("a client lowered its window and was given up")
	}
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20})
	})
	h.c.mu.Lock()
	h.c.accepted = true
	h.c.mu.Unlock()
	if out := h.fromClient(func(fr *http2.Framer) { fr.WriteWindowUpdate(1, 1) }); !credited(out, 1) {
		t.Fatal("no credit once accepted")
	}
}

// TestFlowPastTheConnectionWindowGetsAGoAway: the frames before the error
// reach the stack, then the client gets the GOAWAY FLOW_CONTROL_ERROR a stack
// would send, naming its last stream, and the connection ends.
func TestFlowPastTheConnectionWindowGetsAGoAway(t *testing.T) {
	h := newFlowHarness(t)
	h.openStream(4 << 20)
	in := frames(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: []byte{0x83}, EndHeaders: true})
		writeDataSplit(fr, 3, 2<<20)
	})
	got := h.fromClientRaw(in)
	if !h.c.isBroken() {
		t.Fatal("a client past the connection window was not given up on")
	}
	if !bytes.HasPrefix(in, got[:9]) || len(got) >= len(in) {
		t.Fatalf("the stack read %d of %d bytes", len(got), len(in))
	}
	fr := http2.NewFramer(nil, bytes.NewReader(h.conn.take()))
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("no GOAWAY: %v", err)
		}
		if g, ok := f.(*http2.GoAwayFrame); ok {
			if g.ErrCode != http2.ErrCodeFlowControl || g.LastStreamID != 3 {
				t.Fatalf("GOAWAY %v, last stream %d", g.ErrCode, g.LastStreamID)
			}
			break
		}
	}
}

// TestFlowLoweredWindowIsAnsweredAsStock: a client may lower its initial
// window (RFC 9113 section 6.9.2): with h2Flow and without, a refused request
// is answered and the connection stays open.
func TestFlowLoweredWindowIsAnsweredAsStock(t *testing.T) {
	react := func(governed bool) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		protocols := new(http.Protocols)
		protocols.SetUnencryptedHTTP2(true)
		srv := &http.Server{Handler: http.NotFoundHandler(), Protocols: protocols}
		var l net.Listener = ln
		if governed {
			l = &unacceptedListener{ln}
		}
		go srv.Serve(l)
		defer srv.Close()
		return h2Reaction(t, ln.Addr().String(), frames(func(fr *http2.Framer) {
			fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20})
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x82, 0x86, 0x84, 0x41, 1, 'a'}, EndHeaders: true, EndStream: true})
			fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
		}))
	}
	want := react(false)
	if want != "settings acked true, goaway none, connection left open" {
		t.Fatalf("stock server: %s", want)
	}
	if got := react(true); got != want {
		t.Fatalf("governed server: %s; stock: %s", got, want)
	}
}

// unacceptedListener governs its connections as a server whose XHTTP handler
// has accepted no request yet.
type unacceptedListener struct{ net.Listener }

func (l *unacceptedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	fc := newFlowConn(c, testUp, testDown)
	fc.accepted = false
	return fc, nil
}

// TestFlowFirstDownloadDoesNotWaitForTheGuard: a client that credits only
// past half its window (Chromium) gets the first download on a governed
// connection without waiting for the guard: the credit held back until the
// request was accepted goes out with its next frame.
func TestFlowFirstDownloadDoesNotWaitForTheGuard(t *testing.T) {
	const size = 1 << 20
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conf, err := (&Config{H2Flow: &H2FlowConfig{Mode: 1}}).serverHTTP2Config()
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Protocols:   protocols,
		HTTP2:       conf,
		ConnContext: flowConnContext,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Context().Value(flowConnKey{}).(*flowConn).requestAccepted()
			w.Write(make([]byte, size))
		}),
	}
	go srv.Serve(&unacceptedListener{ln})
	defer srv.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	started := time.Now()
	conn.Write(append([]byte(h2Preface), frames(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6 << 20})
		fr.WriteWindowUpdate(0, 15<<20-h2InitWindow)
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x82, 0x86, 0x84, 0x41, 1, 'a'}, EndHeaders: true, EndStream: true})
	})...))
	fr := http2.NewFramer(conn, conn)
	got := 0
	for got < size {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("after %d bytes in %v: %v", got, time.Since(started), err)
		}
		switch f := f.(type) {
		case *http2.DataFrame:
			got += len(f.Data())
		case *http2.PingFrame:
			if !f.IsAck() {
				fr.WritePing(true, f.Data)
			}
		case *http2.SettingsFrame:
			if !f.IsAck() {
				fr.WriteSettingsAck()
			}
		}
	}
	if took := time.Since(started); took > 400*time.Millisecond {
		t.Fatalf("%d bytes took %v", size, took)
	}
}
