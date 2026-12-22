package splithttp

import (
	"context"
	gotls "crypto/tls"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	xerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/platform"
)

// flowConn sits between a TLS/REALITY connection and the HTTP/2 server on it
// and governs the downloads of one kind of client: Go's own HTTP/2 client,
// which is what Xray used before v26.12.22. It lets a server send 4 MiB on
// every stream and 1 GiB on the connection, and all of what its reader has not
// taken stays in its memory. Such a client is told by the windows it
// announces, see flowGoStreamWindow. Any other is left alone: its bytes pass
// as they are, both ways.
//
// The server is shown a small window for each stream and is handed the
// client's credit only while what the client may hold stays under
//   - the stream's cap, which follows what its reader takes per round trip and
//     the queue on the path, see adjust and pi;
//   - the connection's budget and limit, see credit.
// It never sees a window larger than the client granted. A Go client returns
// credit for every few KiB it reads, so a stream that may hold one frame
// always goes on, and nothing has to probe for a stuck one.

const (
	h2Preface     = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	h2FrameHeader = 9
	h2InitWindow  = 65535
	h2MaxWindow   = 1<<31 - 1

	h2Data         = 0x0
	h2Headers      = 0x1
	h2RSTStream    = 0x3
	h2Settings     = 0x4
	h2PushPromise  = 0x5
	h2Ping         = 0x6
	h2GoAway       = 0x7
	h2WindowUpdate = 0x8
	h2Continuation = 0x9

	h2FlagEndStream  = 0x1
	h2FlagAck        = 0x1
	h2FlagEndHeaders = 0x4

	h2SettingInitialWindowSize = 0x4
	h2MinMaxFrameSize          = 16384

	// The windows a Go client announces unless told otherwise, x/net's
	// transportDefaultStreamFlow and transportDefaultConnFlow. No browser
	// announces them, nor does Xray's client since v26.12.22.
	flowGoStreamWindow = 4 << 20
	flowGoConnWindow   = 1 << 30

	flowPingSlots    = 4
	flowPingInterval = time.Second
	flowPingTimeout  = 10 * time.Second
	flowDefaultRTT   = 200 * time.Millisecond
	flowRTTWindow    = 10 * time.Second
	flowMinRTT       = time.Millisecond
	flowLearnHalf    = time.Minute
	// flowStartWindow is the cap a download starts with, where the budget is
	// four times that or more: a short answer then needs no credit at all.
	flowStartWindow = 1 << 20
	// flowMaxStreams bounds the streams one connection makes the governor
	// track; stock HTTP/2 refuses far fewer concurrent ones.
	flowMaxStreams = 4096
	// flowShown is the initial window the server's HTTP/2 stack is shown, one
	// frame: what a stream may hold whatever the others do. The rest of its
	// window comes as credit when it opens. Never seen on the wire.
	flowShown         = h2MinMaxFrameSize
	flowShrinkAfter   = 3
	flowKernelEvery   = 20 * time.Millisecond
	flowQueueHold     = 15 * time.Millisecond
	flowQueueShrink   = 40 * time.Millisecond
	flowModelMinRound = 20 * time.Millisecond
	// flowQuietMin is the least time without data or credit after which a
	// download counts as quiet, see settle.
	flowQuietMin = 200 * time.Millisecond
	// flowUnused is how long a server that has data leaves window unused.
	flowUnused = 5 * time.Millisecond

	flowUndecided = 0
	flowH2        = 1
	flowPlain     = 2
)

type flowLimit struct {
	init, max int32
}

// flowEnabled is the default for XHTTP connections whose "h2Flow" does not
// say: off unless XRAY_XHTTP_FLOW is on, true or 1. It is read again when the
// config's "env" changes the environment.
var flowEnabled atomic.Bool

func reloadFlowEnv() error {
	switch strings.ToLower(strings.TrimSpace(platform.NewEnvFlag(platform.XHTTPFlow).GetValue(func() string { return "" }))) {
	case "on", "true", "1":
		flowEnabled.Store(true)
	default:
		flowEnabled.Store(false)
	}
	return nil
}

func init() {
	platform.RegisterEnvReload(reloadFlowEnv)
}

// flowDefault never lets a cap shrink below the initial window HTTP/2 itself
// defines, and lets it grow to 1 GiB. What the server is handed never goes
// past what the client really granted, see credit.
var flowDefault = flowLimit{init: h2InitWindow, max: 1 << 30}

type tcpStats struct {
	rtt, minRTT, rttVar time.Duration
	// inFlight is the bytes sent and not yet acknowledged.
	inFlight int64
}

type flowListener struct {
	net.Listener
	down flowLimit
	// sendWindow is what the client may hold for the downloads that go on, 0
	// for no limit, see flowConn.credit.
	sendWindow int64
	// noQueueCuts leaves the queue on the path to TCP, see
	// flowConn.noQueueCuts.
	noQueueCuts bool
}

func (l *flowListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	fc := newFlowConn(c, l.down)
	fc.sendWindow, fc.noQueueCuts = l.sendWindow, l.noQueueCuts
	return fc.wrap(), nil
}

// flowConnKey keys the governor of a request's connection in its context,
// see flowConnContext.
type flowConnKey struct{}

// flowConnContext gives the requests of a governed connection its governor,
// so the handler can tell it a request was accepted, see requestAccepted.
func flowConnContext(ctx context.Context, c net.Conn) context.Context {
	switch fc := c.(type) {
	case *flowConn:
		return context.WithValue(ctx, flowConnKey{}, fc)
	case flowTLSConn:
		return context.WithValue(ctx, flowConnKey{}, fc.flowConn)
	}
	return ctx
}

// flowTLSConn is the governor over a TLS connection. It shows net/http the
// TLS state and handshake, so the server treats it as TLS exactly as it would
// the bare connection: it answers plaintext probes, picks the protocol by
// ALPN and sends its SETTINGS before the client preface.
type flowTLSConn struct {
	*flowConn
}

func (c flowTLSConn) ConnectionState() gotls.ConnectionState {
	return c.tlsConn.ConnectionState()
}

func (c flowTLSConn) HandshakeContext(ctx context.Context) error {
	err := c.tlsConn.HandshakeContext(ctx)
	c.followALPN()
	return err
}

// wrap returns c as net/http should see it: with the TLS interfaces where
// the connection under it is TLS.
func (c *flowConn) wrap() net.Conn {
	if tc, ok := c.Conn.(*gotls.Conn); ok {
		c.tlsConn = tc
		return flowTLSConn{c}
	}
	return c
}

// followALPN settles the mode of a TLS connection once its handshake is
// done, as net/http does: HTTP/2 only where ALPN picked h2, so the server's
// SETTINGS, written before the client preface, are governed, and anything
// else passes untouched even if it looks like a preface.
func (c *flowConn) followALPN() {
	if c.tlsConn == nil || c.alpnDone.Load() {
		return
	}
	st := c.tlsConn.ConnectionState()
	if !st.HandshakeComplete {
		return
	}
	if st.NegotiatedProtocol == "h2" {
		c.alpnH2.Store(true)
	} else {
		c.mode.Store(flowPlain)
	}
	c.alpnDone.Store(true)
}

// CloseWrite lets net/http end the stream after an error response at once,
// as it does on the bare connection.
func (c *flowConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type h2Frame struct {
	typ, flags byte
	stream     uint32
	length     int
}

// control reports whether the governor inspects f. Anything malformed by the
// stock rules, such as SETTINGS or PING off stream 0, passes on byte for
// byte, so the receiving stack fails it as it would without the governor.
func (f h2Frame) control() bool {
	switch f.typ {
	case h2Settings:
		return f.stream == 0 && f.length%6 == 0 && f.length <= h2MinMaxFrameSize
	case h2Ping:
		return f.stream == 0 && f.length == 8
	case h2GoAway:
		return f.stream == 0 && f.length >= 8 && f.length <= h2MinMaxFrameSize
	case h2WindowUpdate:
		return f.length == 4
	}
	return false
}

// validSettings reports whether every value in a SETTINGS payload is one the
// stock HTTP/2 stack accepts.
func validSettings(payload []byte) bool {
	for i := 0; i+6 <= len(payload); i += 6 {
		s := http2.Setting{ID: http2.SettingID(binary.BigEndian.Uint16(payload[i:])), Val: binary.BigEndian.Uint32(payload[i+2:])}
		if s.Valid() != nil {
			return false
		}
	}
	return true
}

// frame sees each frame's header before its payload passes on.
type frameHandler interface {
	frame(f h2Frame)
	control(f h2Frame, header, payload, out []byte) []byte
	boundary(out []byte) []byte
}

type frameParser struct {
	f       h2Frame
	hdr     [h2FrameHeader]byte
	hdrLen  int
	ctrl    []byte
	remain  int
	collect bool
	inBlock bool
	// stop has everything after the current frame pass on unread; mute
	// follows frames without passing them on.
	stop, mute bool
}

func (p *frameParser) atBoundary() bool {
	return p.hdrLen == 0 && p.remain == 0 && !p.collect && !p.inBlock
}

func (p *frameParser) feed(in, out []byte, h frameHandler) []byte {
	for len(in) > 0 {
		if p.stop {
			return append(out, in...)
		}
		switch {
		case p.remain > 0:
			n := min(p.remain, len(in))
			if !p.mute {
				out = append(out, in[:n]...)
			}
			in, p.remain = in[n:], p.remain-n
			if p.remain == 0 {
				out = p.done(out, h)
			}
		case p.collect:
			n := min(p.f.length-len(p.ctrl), len(in))
			p.ctrl = append(p.ctrl, in[:n]...)
			in = in[n:]
			if len(p.ctrl) == p.f.length {
				out = p.finishControl(out, h)
			}
		default:
			n := copy(p.hdr[p.hdrLen:], in)
			p.hdrLen += n
			in = in[n:]
			if p.hdrLen < h2FrameHeader {
				continue
			}
			p.hdrLen = 0
			p.f = h2Frame{
				typ:    p.hdr[3],
				flags:  p.hdr[4],
				stream: binary.BigEndian.Uint32(p.hdr[5:]) & 0x7fffffff,
				length: int(p.hdr[0])<<16 | int(p.hdr[1])<<8 | int(p.hdr[2]),
			}
			// Inside a header block nothing but CONTINUATION may come;
			// whatever does passes on unread and whole for the stack to
			// reject.
			if !p.inBlock && p.f.control() {
				p.collect = true
				if p.f.length == 0 {
					out = p.finishControl(out, h)
				}
				continue
			}
			if !p.inBlock {
				h.frame(p.f)
			}
			if !p.mute {
				out = append(out, p.hdr[:]...)
			}
			p.remain = p.f.length
			if p.remain == 0 {
				out = p.done(out, h)
			}
		}
	}
	return out
}

func (p *frameParser) finishControl(out []byte, h frameHandler) []byte {
	out = h.control(p.f, p.hdr[:], p.ctrl, out)
	p.ctrl = p.ctrl[:0]
	p.collect = false
	return p.done(out, h)
}

func (p *frameParser) done(out []byte, h frameHandler) []byte {
	switch p.f.typ {
	case h2Headers, h2PushPromise, h2Continuation:
		p.inBlock = p.f.flags&h2FlagEndHeaders == 0
	}
	if p.inBlock {
		return out
	}
	return h.boundary(out)
}

// flowWindow is a download's cap and what it follows.
type flowWindow struct {
	cap      int32
	returned int64
	mark     time.Time
	markBase int64
	slow     int
	prev     int64
	measured bool
	ramped   bool
	qAt      time.Time
	flat     int
	piPrev   float64
	piRTT    time.Duration
	// rate is what the reader took per second over pi's last round, and
	// capped whether the cap held it then: it took a quarter of the cap.
	rate   float64
	capped bool
	// noted is returned as of the connection's last flowEffect note, and
	// tookAt when it last grew.
	noted  int64
	tookAt time.Time
}

// adjust sets the cap to twice what the reader consumed over the last round
// trip: at once when that is more, and by a quarter at a time, never below
// init, once the reader has kept well under it for flowShrinkAfter round trips.
// Until the first round trip is measured the cap opens with every credit, and
// while the reader keeps speeding up it also covers the sender doubling its
// rate, as Linux receive autotuning does. hold keeps the cap from growing.
//
// One round trip without growth ends that: ramped. A reader that takes a
// little, irregularly, would otherwise have every larger round taken for a
// ramp.
func (w *flowWindow) adjust(now time.Time, rtt time.Duration, init, limit int32, hold bool) {
	if w.mark.IsZero() {
		w.mark, w.markBase = now, w.returned
		return
	}
	if !w.measured && !hold {
		if open := int64(init) + 2*w.returned; open > int64(w.cap) {
			w.cap = int32(min(open, int64(limit)))
		}
	}
	if now.Sub(w.mark) < rtt {
		return
	}
	copied := w.returned - w.markBase
	s := 2 * copied
	grow := s
	if w.prev > 0 && copied <= w.prev {
		w.ramped = true
	}
	if !w.ramped && w.prev > 0 {
		// In floats: credit a hostile client returns has no bound, and the
		// product of two such rounds would wrap.
		grow += int64(min(2*float64(s)*float64(copied-w.prev)/float64(w.prev), float64(limit)))
	}
	if hold {
		grow = min(grow, int64(w.cap))
	}
	if w.prev > 0 && 4*copied < 5*w.prev {
		w.flat++
	} else {
		w.flat = 0
	}
	w.prev, w.measured = copied, true
	w.mark, w.markBase = now, w.returned
	switch {
	case grow > int64(w.cap):
		w.cap = int32(min(grow, int64(limit)))
		w.slow = 0
	case 2*s < int64(w.cap):
		if w.slow++; w.slow >= flowShrinkAfter {
			w.cap = int32(max(int64(init), s, int64(w.cap)*3/4))
			w.slow = 0
		}
	default:
		w.slow = 0
	}
}

// Once the reader's rate has grown by less than a quarter for flowFullRounds
// round trips in a row, the path is full, as BBR judges it, and a download
// window on a server is held by a PI controller on the queue the kernel sees.
// The error is a fraction of the setpoint and a step a fraction of the bytes
// the setpoint holds at the reader's rate, once per round trip, so the loop
// gain is the controller's own and the same gains fit any bandwidth and RTT.
const (
	flowFullRounds = 3
	flowPIKi       = 0.3
	flowPIKp       = 0.2
	flowPIMaxStep  = 0.5
	flowPIMinSet   = 5 * time.Millisecond
)

// pi moves the cap once per round trip so that the queue settles at a quarter
// of the empty path's round trip, or at four times the RTT variance where the
// path jitters more: the floor is the lowest sample ever, deep in the jitter's
// tail, while the smoothed RTT sits at its middle, and that gap is no queue.
// In velocity form it adds Ki times the error and Kp times its change. With
// the queue under a quarter of the setpoint the cap may also grow by a
// quarter per round trip, so that it catches up with a path that got faster.
// A reader that takes less than a quarter of what the window gives it per
// round limits itself: the cap does not grow then, and shrinks by a quarter
// after flowShrinkAfter such rounds.
// Cuts are scaled by gain, see flowEffect, and pi returns the bytes it cut
// against the queue.
//
// A step up is taken at share, the mean rate of the connection's downloads
// that their caps hold, where there are several: steps down in proportion
// to each one's rate and steps up in proportion to each one's own would keep
// whatever split the downloads started with, and a download that starts
// beside another would keep the share it found. The steps add up to what
// they did, so the queue sees the same loop.
func (w *flowWindow) pi(now time.Time, st tcpStats, init, limit int32, gain, share float64) (cut float64) {
	round := now.Sub(w.mark)
	if round < max(st.minRTT, flowModelMinRound) {
		return 0
	}
	copied := w.returned - w.markBase
	w.mark, w.markBase = now, w.returned
	w.rate = float64(copied) / round.Seconds()
	set := max(st.minRTT/4, 4*st.rttVar, flowPIMinSet)
	e := min(max(float64(set-(st.rtt-st.minRTT))/float64(set), -2), 1)
	step := flowPIKi*e + flowPIKp*(e-w.piPrev)
	held := float64(copied) * float64(set) / float64(round)
	if step > 0 && share > 0 {
		held = share * set.Seconds()
	}
	delta := held * step
	w.piPrev = e
	cap := float64(w.cap)
	if e > 0.75 {
		delta = max(delta, cap/4)
	}
	delta = min(max(delta, -flowPIMaxStep*cap), flowPIMaxStep*cap)
	if delta < 0 {
		delta *= gain
		cut = -delta
	}
	if w.piRTT > 0 {
		// Where cuts do not move the queue, the cap follows the round trip,
		// so the reader keeps its rate as the queue grows and shrinks. Up
		// only while the cap is what holds the reader: above what some other
		// limit lets it take, a cap that grew would leave a later cut
		// nothing to land on, and flowEffect nothing to judge it by.
		follow := (1 - gain) * cap * float64(st.rtt-w.piRTT) / float64(w.piRTT)
		follow = min(max(follow, -flowPIMaxStep*cap), flowPIMaxStep*cap)
		if follow < 0 || 4*float64(copied)*float64(st.rtt) >= 3*cap*float64(round) {
			delta += follow
		}
	}
	w.piRTT = st.rtt
	// The cap covers a round trip, the round the empty path's: beside a
	// queue a reader that takes all it is given still copies only the
	// round's share of the cap, and must not be taken for one that limits
	// itself.
	w.capped = 4*float64(copied) >= float64(w.cap)*float64(round)/float64(max(st.rtt, round))
	if !w.capped {
		delta = min(delta, 0)
		if w.slow++; w.slow >= flowShrinkAfter {
			delta = min(delta, -cap/4)
			w.slow = 0
		}
	} else {
		w.slow = 0
	}
	w.cap = int32(min(max(int64(cap+delta), int64(init)), int64(limit)))
	// What reached the cap: a cap at init, or a round trip followed up, takes
	// less off than the step, and bytes that never left the cap are no cut.
	return min(cut, max(cap-float64(w.cap), 0))
}

// flowLearned remembers the largest cap a stream on this connection needed
// recently, so short-lived streams (packet-up POSTs) start where the last one
// left off. It halves every flowLearnHalf, so a fast session on a pooled
// connection does not hand its window to every session after it.
type flowLearned struct {
	cap int32
	at  time.Time
}

func (l *flowLearned) value(now time.Time, init int32) int32 {
	if l.cap <= init {
		return init
	}
	halves := now.Sub(l.at) / flowLearnHalf
	if halves >= 31 {
		return init
	}
	return init + (l.cap-init)>>halves
}

func (l *flowLearned) note(now time.Time, init, cap int32) {
	if cap > l.value(now, init) {
		l.cap, l.at = cap, now
	}
}

type flowStream struct {
	down flowWindow
	// sent is the data the server has sent, forwarded the credit it was
	// handed on top of what it was shown.
	sent, forwarded int64
	// live downloads share the budget, see settle; lastAt is when the last
	// data or credit moved, freeAt since when the server has had window it
	// did not use.
	live       bool
	lastAt     time.Time
	freeAt     time.Time
	clientDone bool
	serverDone bool
}

type flowConn struct {
	net.Conn
	down flowLimit
	mode atomic.Int32
	// tlsConn is the TLS connection under the governor, if any; alpnH2
	// says its ALPN picked h2 before the client preface was seen.
	tlsConn  *gotls.Conn
	alpnH2   atomic.Bool
	alpnDone atomic.Bool

	// rpending and prefix belong to the one reader, wp to the one writer: an
	// HTTP/2 server has one of each. mu guards everything below them that is
	// not atomic.
	rpending []byte
	prefix   int
	rp, wp   frameParser

	mu      sync.Mutex
	streams map[uint32]*flowStream
	opened  []uint32
	// decided says the client's first request came, and with it whether its
	// windows are a Go client's; free that all of its credit goes on: its
	// first SETTINGS had Go's stream window, but it is no Go client or a proxy
	// for others, see requestAccepted.
	decided, free bool
	closed        bool
	broken        bool
	// brokenWhy is giveUp's reason until it is logged, see endGivenUp.
	brokenWhy string
	// fedAt is when the bytes being parsed came, see fedNow.
	fedAt time.Time
	// clientInit is the initial window the client announced, clientShown what
	// the stack was shown for it.
	clientInit, clientShown int32
	settingsSeen            bool
	learned                 flowLearned
	// goneAway says the server sent GOAWAY, and goAwayLast is the last client
	// stream it named: it takes up none past that.
	goneAway   bool
	goAwayLast uint32

	rtt        time.Duration
	rttPrev    time.Duration
	rttSince   time.Time
	rttBase    time.Duration
	pings      []flowPing
	pingSentAt time.Time
	lastPing   time.Time
	// accepted says a request passed the XHTTP handler's checks, see
	// requestAccepted: until then the governor sends nothing of its own.
	accepted atomic.Bool

	// sendWindow is the budget: what the downloads that go on may hold
	// together, 0 for no limit, see credit.
	sendWindow int64
	// liveHeld is what the live downloads may hold, data the client has not
	// returned and window left, and liveWindow the window alone.
	liveHeld, liveWindow int64
	settledAt            time.Time
	// The client's connection window: DATA sent, credit returned for it, how
	// the window stands against where it started and the most it stood at.
	connSent, connReturned int64
	connWindow, connHigh   int64
	// openSent and openReturned are the same by stream, over the downloads
	// that have not ended, and streamReturned over all, see unread.
	openSent, openReturned int64
	streamReturned         int64

	tcp   syscall.RawConn
	kstat tcpStats
	kAt   time.Time
	kOK   bool
	// base is the round trip of the empty path once the path itself has
	// moved, see kernelStats: zero while the kernel's min_rtt stands for it.
	base time.Duration
	// baseStep is what the path added to the kernel's floor when base was
	// last taken.
	baseStep time.Duration
	baseWin  flowMinWindow
	lowGain  time.Time
	// lowQueue is the most the queue stood at since lowGain began.
	lowQueue time.Duration
	// pinned says the downloads that took data lately all have caps at
	// init, see cutGain.
	pinned bool

	// noQueueCuts leaves the queue on the path to TCP: the downloads' windows
	// then follow their readers alone, held while a queue stands. Such a
	// server never takes a download below its share of a link that other
	// traffic keeps full, and holds its own queue no shorter than TCP does.
	noQueueCuts bool

	// downShare is the mean rate of the downloads their caps hold, as of
	// the last flowEffect note, see pi; 0 with fewer than two.
	downShare float64

	effect flowEffect
}

// queueing tells how far the kernel RTT of this TCP connection has climbed
// above its own floor: 1 means a queue is building and download windows
// should not grow, 2 means they should shrink, because more data in flight
// would only wait in that queue. It compares the socket only with itself, so
// a TCP proxy in front leaves it quiet; the round trip the windows grow by
// still comes from the PING, which crosses such a proxy.
func (c *flowConn) queueing(now time.Time) int {
	if !c.kernelStats(now) {
		return 0
	}
	switch q := c.kstat.rtt - c.kstat.minRTT; {
	case q > max(2*c.kstat.minRTT, flowQueueShrink):
		return 2
	case q > max(c.kstat.minRTT, flowQueueHold):
		return 1
	}
	return 0
}

// cutGain is how much of a cut against the queue takes effect, see
// flowEffect: the connection notes its round trip, the bytes its kernel has
// in flight and the caps of the downloads that took data lately, once per
// round trip of the empty path. A stream that carries no data, as an
// upload's beside the download, would have its cap stand for a cut that
// never moved. Lately, not since the last note: a download that slows
// returns credit less often than once a round, and a round it missed would
// take its cap out of the sum, a cut that never happened.
func (c *flowConn) cutGain(now time.Time) float64 {
	if !c.kOK || !c.effect.due(now, max(c.kstat.minRTT, flowModelMinRound)) {
		return c.effect.value()
	}
	var caps, n int64
	var rates float64
	var held int
	for _, s := range c.streams {
		if s.down.returned != s.down.noted {
			s.down.noted, s.down.tookAt = s.down.returned, now
		}
		if !s.serverDone && now.Sub(s.down.tookAt) < max(flowEffectRecent*c.kstat.minRTT, time.Second) {
			caps += int64(s.down.cap)
			n++
			if s.down.capped && s.down.rate > 0 {
				rates += s.down.rate
				held++
			}
		}
	}
	// One download has no share but its own.
	c.downShare = 0
	if held > 1 {
		c.downShare = rates / float64(held)
	}
	c.pinned = n > 0 && caps <= 2*n*int64(c.down.init)
	set := max(c.kstat.minRTT/4, 4*c.kstat.rttVar, flowPIMinSet)
	return c.effect.note(now, c.kstat.rtt, c.kstat.minRTT, set, c.kstat.inFlight, caps)
}

// kernelStats refreshes the kernel's view of this TCP connection and reports
// whether there is one.
func (c *flowConn) kernelStats(now time.Time) bool {
	if c.tcp == nil {
		return false
	}
	if now.Sub(c.kAt) >= flowKernelEvery {
		c.kAt = now
		c.kstat, c.kOK = readTCPStats(c.tcp)
		if c.kOK && c.kstat.minRTT > 0 {
			c.rebase(now)
		}
	}
	return c.kOK && c.kstat.minRTT > 0
}

// flowBaseWindow is how long the round trip must stand over the kernel's
// min_rtt, with cuts that do not move it, before that is the path's own.
const flowBaseWindow = 2500 * time.Millisecond

// flowBaseJitter is how far a path's smoothed round trip wanders by itself
// while the path stands still: a queue that moves by no more stands.
const flowBaseJitter = 20 * time.Millisecond

// rebase has the queue counted from the path's round trip where the path
// itself has moved. The kernel keeps its min_rtt for minutes, so a route or
// cell that adds to the round trip reads as a standing queue: cuts do not
// shorten it, the gain comes down, and with an error that never turns the
// caps never grow back. Once cuts have done nothing for flowBaseWindow, with
// the downloads' caps at init all that time, and the round trip has not come
// under the kernel's floor plus twice the setpoint since, its least value
// over that time is the path's. A queue of the server's own is its downloads'
// data: their caps are well above init, and the gain of connections that
// share it reads low now and then, which alone took a queue of the server's
// own for the path's. The base only falls after that, with the round trip,
// so a queue of the server's own on top of it never raises it; it is dropped
// once the round trip has come back by half of what the path added. Half of
// that, not the setpoint: the setpoint grows with the round trip's variance,
// and a step of a few setpoints would lose its base to a jittery round.
func (c *flowConn) rebase(now time.Time) {
	floor := c.kstat.minRTT
	least := c.baseWin.note(now, c.kstat.rtt)
	set := max(floor/4, 4*c.kstat.rttVar, flowPIMinSet)
	if c.base != 0 {
		c.base = min(c.base, least)
		if c.base-floor <= c.baseStep/2 {
			c.base = 0
		}
	}
	// A gain of none, a cut that landed in flight and moved the queue not at
	// all, turns the cuts off: the caps stay where the cuts before it left
	// them, and on a path whose window was over twice init before it moved
	// they never come down to init. A gain of none counts as well where the
	// queue stood through the window, its least no more than a tenth of its
	// most or flowBaseJitter under it: a path that moved holds it whatever
	// the connections do, while one that other traffic keeps fills and
	// drains by more, and taken for the path would have its gain learnt
	// again and cut anew.
	if c.effect.active && (c.effect.gain < 0.5 && c.pinned || c.effect.gain == 0) {
		if c.lowGain.IsZero() {
			c.lowGain, c.lowQueue = now, 0
		}
		c.lowQueue = max(c.lowQueue, c.kstat.rtt-floor)
	} else {
		c.lowGain = time.Time{}
	}
	if c.base == 0 && !c.lowGain.IsZero() && now.Sub(c.lowGain) >= flowBaseWindow && c.baseWin.full(now) &&
		least > floor+2*set {
		if c.pinned || c.lowQueue-(least-floor) <= max(c.lowQueue/10, flowBaseJitter) {
			c.base, c.baseStep = least, least-floor
			c.lowGain = time.Time{}
		} else {
			// The queue moved: the server's own, or its own on top of a path
			// that moved and has drained since. The next window looks again.
			c.lowGain, c.lowQueue = now, c.kstat.rtt-floor
		}
	}
	c.kstat.minRTT = max(floor, c.base)
}

// flowMinWindow is the least of a value over the last one to two
// flowBaseWindow halves.
type flowMinWindow struct {
	start, at time.Time
	cur, prev time.Duration
}

func (w *flowMinWindow) note(now time.Time, v time.Duration) time.Duration {
	if w.start.IsZero() {
		w.start, w.at, w.cur, w.prev = now, now, v, v
	}
	if now.Sub(w.at) >= flowBaseWindow/2 {
		w.at, w.prev, w.cur = now, w.cur, v
	}
	w.cur = min(w.cur, v)
	return min(w.cur, w.prev)
}

// full reports whether the window has covered flowBaseWindow.
func (w *flowMinWindow) full(now time.Time) bool {
	return !w.start.IsZero() && now.Sub(w.start) >= flowBaseWindow
}

// modelled reports whether windows follow the path model: the kernel vouches
// for the round trip, as checked against the first PING.
func (c *flowConn) modelled(now time.Time) bool {
	return c.rttBase != 0 && c.floorConfirmed(now)
}

// floorConfirmed reports whether the kernel vouches for the round trip of the
// empty path: it has a min_rtt for this socket that is not far below what the
// PINGs show, so no TCP proxy sits in front.
func (c *flowConn) floorConfirmed(now time.Time) bool {
	return c.kernelStats(now) && c.floorVouched()
}

// fedNow is the time the bytes being parsed came: read once per Read or
// Write, the first time a frame needs it.
func (c *flowConn) fedNow() time.Time {
	if c.fedAt.IsZero() {
		c.fedAt = time.Now()
	}
	return c.fedAt
}

// floorVouched is floorConfirmed on the kernel's stats as last read.
func (c *flowConn) floorVouched() bool {
	return c.kOK && c.kstat.minRTT > 0 && (c.rttBase == 0 || 4*c.kstat.minRTT >= c.rttBase)
}

// NetConn returns the accepted connection, so that code which looks through
// connection wrappers, for the client's physical address or a PROXY header,
// still finds it behind the governor.
func (c *flowConn) NetConn() net.Conn {
	return c.Conn
}

func newFlowConn(c net.Conn, down flowLimit) *flowConn {
	return &flowConn{
		Conn:        c,
		down:        down,
		wp:          frameParser{mute: true},
		streams:     make(map[uint32]*flowStream),
		clientInit:  h2InitWindow,
		clientShown: h2InitWindow,
		tcp:         rawTCP(c),
	}
}

// flowBufs holds the scratch buffers of Read and Write. It holds pointers: a
// slice put in a sync.Pool as it is costs an allocation each time.
var flowBufs = sync.Pool{New: func() any { return new([]byte) }}

// flowBufKeep is the largest scratch buffer kept for reuse.
const flowBufKeep = 256 << 10

// getFlowBuf returns a scratch buffer of n bytes.
func getFlowBuf(n int) *[]byte {
	p := flowBufs.Get().(*[]byte)
	if cap(*p) < n {
		*p = make([]byte, n)
	}
	*p = (*p)[:n]
	return p
}

// putFlowBuf gives p back, holding b instead where what was appended to p
// outgrew it.
func putFlowBuf(p *[]byte, b []byte) {
	if cap(b) > cap(*p) {
		*p = b
	}
	if cap(*p) <= flowBufKeep {
		flowBufs.Put(p)
	}
}

func (c *flowConn) Read(b []byte) (int, error) {
	if len(c.rpending) > 0 {
		n := copy(b, c.rpending)
		c.rpending = c.rpending[n:]
		if len(c.rpending) == 0 {
			c.rpending = nil
		}
		return n, nil
	}
	if c.isBroken() {
		return 0, c.endGivenUp()
	}
	for {
		if c.mode.Load() == flowPlain {
			return c.Conn.Read(b)
		}
		n, err := c.Conn.Read(b)
		if c.tlsConn != nil {
			c.followALPN()
			if c.mode.Load() == flowPlain {
				return n, err
			}
		}
		if ne, ok := err.(net.Error); err != nil && !(ok && ne.Timeout()) {
			c.release()
		}
		if n == 0 {
			return 0, err
		}
		buf := getFlowBuf(n)
		in := *buf
		copy(in, b[:n])
		// What does not fit in b goes to rpending, never past len(b).
		out := c.fromClient(in[:n], b[:0:len(b)])
		putFlowBuf(buf, in)
		// The frames before an error go to the stack first, as a stack reads
		// them; the next Read ends the connection.
		if c.isBroken() && len(out) == 0 {
			return 0, c.endGivenUp()
		}
		m := copy(b, out)
		if m < len(out) {
			c.rpending = append([]byte(nil), out[m:]...)
		}
		if m > 0 || err != nil {
			return m, err
		}
	}
}

// fromClient processes what the client sent on its way to the server's stack.
func (c *flowConn) fromClient(in, out []byte) []byte {
	if c.mode.Load() == flowUndecided {
		for len(in) > 0 && c.prefix < len(h2Preface) {
			if in[0] != h2Preface[c.prefix] {
				c.mode.Store(flowPlain)
				return append(out, in...)
			}
			out = append(out, in[0])
			in = in[1:]
			c.prefix++
		}
		if c.prefix < len(h2Preface) {
			return out
		}
		c.mode.Store(flowH2)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fedAt = time.Time{}
	return c.rp.feed(in, out, (*flowReader)(c))
}

// Write passes what the stack sends as it is and follows it. The governor
// adds nothing but a PING now and then, between two frames.
func (c *flowConn) Write(b []byte) (int, error) {
	if m := c.mode.Load(); m == flowPlain || m == flowUndecided && !c.alpnH2.Load() {
		return c.Conn.Write(b)
	}
	c.mu.Lock()
	if c.broken {
		c.mu.Unlock()
		return 0, c.endGivenUp()
	}
	c.fedAt = time.Time{}
	c.wp.feed(b, nil, (*flowWriter)(c))
	var ping []byte
	if c.wp.atBoundary() {
		ping = c.appendPing(nil)
	}
	c.mu.Unlock()
	n, err := c.Conn.Write(b)
	if err == nil && ping != nil {
		_, err = c.Conn.Write(ping)
	}
	return n, err
}

func (c *flowConn) Close() error {
	c.release()
	return c.Conn.Close()
}

// release drops all per-stream state once the connection is gone, so a
// connection object that lingers in some pool does not pin it.
func (c *flowConn) release() {
	c.mu.Lock()
	c.releaseLocked()
	c.mu.Unlock()
}

func (c *flowConn) releaseLocked() {
	c.streams = map[uint32]*flowStream{}
	c.opened, c.pings = nil, nil
	c.liveHeld, c.liveWindow, c.openSent, c.openReturned = 0, 0, 0, 0
	c.closed = true
}

// passOn leaves a connection whose client is not Go's alone from here on.
func (c *flowConn) passOn() {
	c.rp.stop = true
	c.releaseLocked()
	c.mode.Store(flowPlain)
}

// giveUp marks the connection for closing at the next read or write and
// drops its state at once: the peer lowered its window below the credit
// already handed on, or opened more streams than the governor tracks.
func (c *flowConn) giveUp(why string) {
	if !c.broken {
		c.broken, c.brokenWhy = true, why
	}
	c.releaseLocked()
}

// errFlowGivenUp ends a connection the governor gave up, see giveUp.
var errFlowGivenUp = errors.New("http2 flow governor: connection given up")

// endGivenUp closes a connection the governor gave up and says why once, for
// whoever looks for the cause in the debug log.
func (c *flowConn) endGivenUp() error {
	c.mu.Lock()
	why := c.brokenWhy
	c.brokenWhy = ""
	c.mu.Unlock()
	if why != "" {
		xerrors.LogDebug(context.Background(), "XHTTP h2Flow: closing the connection with ", c.RemoteAddr(), ": ", why)
	}
	c.Close()
	return errFlowGivenUp
}

// isBroken reports whether the connection has to go, see giveUp.
func (c *flowConn) isBroken() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.broken
}

func (c *flowConn) stream(id uint32) *flowStream {
	if id == 0 {
		return nil
	}
	return c.streams[id]
}

func (c *flowConn) finish(id uint32, s *flowStream) {
	if s.clientDone && s.serverDone {
		c.drop(id)
	}
}

func (c *flowConn) drop(id uint32) {
	if s := c.streams[id]; s != nil {
		c.endDown(s)
		delete(c.streams, id)
	}
}

// endDown takes s out of what the server may still send: it has finished the
// stream, or the stream is gone. What the client has not read of it stays in
// the connection's count, see unread.
func (c *flowConn) endDown(s *flowStream) {
	if s.serverDone {
		return
	}
	c.setLive(s, false)
	s.serverDone = true
	c.openSent -= s.sent
	c.openReturned -= s.down.returned
}

// held is what the client may hold of s: data it has not returned credit for
// and window the server has left. window is that window.
func (c *flowConn) held(s *flowStream) int64 {
	return int64(c.clientShown) + s.forwarded - s.down.returned
}

func (c *flowConn) window(s *flowStream) int64 {
	return int64(c.clientShown) + s.forwarded - s.sent
}

func (c *flowConn) setLive(s *flowStream, live bool) {
	if s.serverDone || s.live == live {
		return
	}
	s.live = live
	if live {
		c.liveHeld += c.held(s)
		c.liveWindow += c.window(s)
	} else {
		c.liveHeld -= c.held(s)
		c.liveWindow -= c.window(s)
	}
}

// forward counts n of credit the server is handed on s.
func (c *flowConn) forward(s *flowStream, n int64) {
	s.forwarded += n
	if s.live {
		c.liveHeld += n
		c.liveWindow += n
	}
}

// settle takes the downloads on which neither data nor credit moved for a
// while out of the budget, at most once in that while: their readers stopped,
// or they have nothing to send. What the first hold counts against the limit
// as unread data. The window of the second counts for nothing until they send
// again: many proxied connections idle, and a few of them would otherwise
// leave the others none.
func (c *flowConn) settle(now time.Time) {
	quiet := max(4*c.currentRTT(), flowQuietMin)
	if now.Sub(c.settledAt) < quiet {
		return
	}
	c.settledAt = now
	for _, s := range c.streams {
		if s.live && now.Sub(s.lastAt) >= quiet {
			c.setLive(s, false)
		}
	}
}

// touch notes that data or credit moved on s.
func (c *flowConn) touch(s *flowStream, now time.Time) {
	s.lastAt = now
	c.setLive(s, true)
}

// unread is the data the client holds. A Go client returns connection credit
// as its readers read, also for a download that has ended, which its stream no
// longer tells. One that returns none for long (x/net before 2023, at half of
// its 1 GiB) is counted by its open streams instead.
func (c *flowConn) unread() int64 {
	if c.streamReturned-c.connReturned > flowStartWindow {
		return max(c.openSent-c.openReturned, 0)
	}
	return max(c.connSent-c.connReturned, 0)
}

// start is the cap a download starts with.
func (c *flowConn) start() int64 {
	if c.sendWindow == 0 {
		return flowStartWindow
	}
	return min(flowStartWindow, max(c.sendWindow/4, h2InitWindow))
}

// credit is how much credit the server may be handed on s: no more than the
// client granted, and no more than keeps what the client may hold of s under
// its cap.
//
// The downloads that go on share a budget, sendWindow: a cap follows its own
// reader, but many streams starting at once on a fast link each look fast for
// a moment, and the client has to hold their sum. Those whose readers stopped
// keep what they hold for good, outside the budget, so that one of them does
// not leave the others nothing; all the client holds stays within two budgets.
// A stream takes no more than three quarters of what the others leave of
// that: its own reader may stop as well, and the next one is to find room
// too. Whatever the others hold, a stream may hold a frame, for which a Go
// client returns credit once it is read.
func (c *flowConn) credit(s *flowStream) int64 {
	held := c.held(s)
	rel := int64(c.clientInit) - int64(c.clientShown) + s.down.returned - s.forwarded
	if c.free {
		return min(rel, h2MaxWindow)
	}
	rel = min(rel, int64(s.down.cap)-held)
	if c.fedNow().Sub(s.freeAt) >= flowUnused {
		// It has yet to send, or has nothing to: the window it needed before
		// would let it fill the client past the limit once it does.
		rel = min(rel, c.start()-c.window(s))
	}
	if rel <= 0 || c.sendWindow == 0 {
		return rel
	}
	budget := c.sendWindow - c.liveHeld
	others := c.unread() + c.liveWindow
	if s.live {
		others -= held
	} else {
		budget -= held
	}
	room := (2*c.sendWindow-others)*3/4 - held
	return min(rel, max(min(budget, room), flowShown-held))
}

// appendCredit hands the server what credit allows on s.
func (c *flowConn) appendCredit(out []byte, id uint32, s *flowStream) []byte {
	if s.sent > 0 && c.window(s) < flowShown {
		s.freeAt = c.fedNow()
	}
	if n := c.credit(s); n > 0 {
		c.forward(s, n)
		out = append(out, 0, 0, 4, h2WindowUpdate, 0)
		out = binary.BigEndian.AppendUint32(out, id)
		out = binary.BigEndian.AppendUint32(out, uint32(n))
	}
	return out
}

// noteConnCredit follows a connection WINDOW_UPDATE from the client. One that
// takes the window above where it has been raises the window; any other
// returns what was read.
func (c *flowConn) noteConnCredit(inc int64) {
	c.connWindow += inc
	c.connReturned += inc - max(c.connWindow-c.connHigh, 0)
	c.connHigh = max(c.connHigh, c.connWindow)
}

// currentRTT is the kernel's min_rtt where it vouches for the path, otherwise
// the lowest PING over the last one to two windows: a PING queues behind data,
// so anything above the minimum is our own backlog and must not feed back into
// the caps.
func (c *flowConn) currentRTT() time.Duration {
	if c.rttBase != 0 && c.floorVouched() {
		return c.kstat.minRTT
	}
	switch {
	case c.rtt == 0:
		return flowDefaultRTT
	case c.rttPrev == 0:
		return c.rtt
	}
	return min(c.rtt, c.rttPrev)
}

func (c *flowConn) sampleRTT(now time.Time, sample time.Duration) {
	sample = max(sample, flowMinRTT)
	if c.rttBase == 0 || sample < c.rttBase {
		c.rttBase = sample
	}
	if now.Sub(c.rttSince) >= flowRTTWindow {
		c.rttPrev, c.rtt, c.rttSince = c.rtt, 0, now
	}
	if c.rtt == 0 || sample < c.rtt {
		c.rtt = sample
	}
}

// requestAccepted notes that a request passed the XHTTP handler's checks. Until
// then the governor sends no PING: a client that has not reached the handler,
// such as a probe on plain TLS, sees nothing a stock server would not send.
//
// forwarded says that an HTTP proxy passed the request on. One written in Go,
// as Caddy, Traefik and cloudflared are, announces a Go client's windows and
// carries many users on one connection: a budget is for the memory of one
// client, and here one user's stopped downloads would take that of all. Its
// credit goes on as it comes from then on.
func (c *flowConn) requestAccepted(forwarded bool) {
	if forwarded && c.mode.Load() == flowH2 {
		c.mu.Lock()
		c.free = true
		c.mu.Unlock()
	}
	c.accepted.Store(true)
}

// flowPing is a PING of ours that has not been answered yet.
type flowPing struct {
	data uint64
	at   time.Time
}

// appendPing adds a PING once a second while a download goes on, so the
// connection knows its round trip. The first goes out behind the first answer
// to an accepted request. Once the kernel vouches for that round trip, no more
// are needed. It carries random data, as Go's own HTTP/2 health checks do.
func (c *flowConn) appendPing(out []byte) []byte {
	if !c.decided || c.free || c.closed || !c.accepted.Load() || len(c.streams) == 0 && c.rttBase != 0 {
		return out
	}
	now := c.fedNow()
	if now.Sub(c.lastPing) < flowPingInterval || c.modelled(now) ||
		!c.pingSentAt.IsZero() && now.Sub(c.pingSentAt) < flowPingTimeout {
		return out
	}
	c.pingSentAt, c.lastPing = now, now
	data := rand.Uint64()
	c.pings = append(c.pings, flowPing{data, now})
	if len(c.pings) > flowPingSlots {
		c.pings = c.pings[len(c.pings)-flowPingSlots:]
	}
	out = append(out, 0, 0, 8, h2Ping, 0, 0, 0, 0, 0)
	return binary.BigEndian.AppendUint64(out, data)
}

// pingAck reports whether a PING ACK answers one of ours, taking its round
// trip.
func (c *flowConn) pingAck(f h2Frame, payload []byte) bool {
	if f.flags&h2FlagAck == 0 {
		return false
	}
	data := binary.BigEndian.Uint64(payload)
	for i, p := range c.pings {
		if p.data != data {
			continue
		}
		c.pings = append(c.pings[:i], c.pings[i+1:]...)
		now := c.fedNow()
		c.sampleRTT(now, now.Sub(p.at))
		if !c.pingSentAt.After(p.at) {
			c.pingSentAt = time.Time{}
		}
		return true
	}
	return false
}

// initialWindow is the last SETTINGS_INITIAL_WINDOW_SIZE in payload.
func initialWindow(payload []byte) (real int32, found bool) {
	for i := 0; i+6 <= len(payload); i += 6 {
		if binary.BigEndian.Uint16(payload[i:]) == h2SettingInitialWindowSize {
			real, found = int32(min(binary.BigEndian.Uint32(payload[i+2:]), h2MaxWindow)), true
		}
	}
	return real, found
}

// changeInitialWindow applies a SETTINGS_INITIAL_WINDOW_SIZE in payload. The
// server moves every open stream by the change of the value it is shown, the
// client by the change of the real one, so credit already handed on beyond the
// shown window has to come off the shown value: for each stream shown +
// forwarded <= real + returned. Where no value is low enough, ok is false and
// the connection has to go; no Go client ever changes its window. Streams the
// server has finished do not count: nothing more is sent on them.
func (c *flowConn) changeInitialWindow(payload []byte) (ok bool) {
	real, found := initialWindow(payload)
	if !found {
		return true
	}
	show := min(real, flowShown)
	for _, s := range c.streams {
		if s.serverDone {
			continue
		}
		limit := int64(real) + s.down.returned - s.forwarded
		if limit < 0 {
			return false
		}
		show = int32(min(int64(show), limit))
	}
	for i := 0; i+6 <= len(payload); i += 6 {
		if binary.BigEndian.Uint16(payload[i:]) == h2SettingInitialWindowSize {
			binary.BigEndian.PutUint32(payload[i+2:], uint32(show))
		}
	}
	var live []*flowStream
	for _, s := range c.streams {
		if s.live {
			live = append(live, s)
			c.setLive(s, false)
		}
	}
	c.clientInit, c.clientShown = real, show
	for _, s := range live {
		c.setLive(s, true)
	}
	return true
}

// flowReader handles frames from the client to the server.
type flowReader flowConn

func (r *flowReader) frame(f h2Frame) {
	c := (*flowConn)(r)
	if c.closed {
		return
	}
	switch f.typ {
	case h2Headers:
		if !c.decided {
			c.decided = true
			c.free = c.free || c.connHigh != flowGoConnWindow
		}
		s := c.stream(f.stream)
		if s == nil && f.stream%2 == 1 && !(c.goneAway && f.stream > c.goAwayLast) {
			if len(c.streams) >= flowMaxStreams {
				c.giveUp("the client opened more streams than the governor tracks")
				return
			}
			now := c.fedNow()
			s = &flowStream{lastAt: now}
			s.down.cap = max(c.learned.value(now, c.down.init), int32(c.start()))
			c.streams[f.stream] = s
			c.setLive(s, true)
			c.opened = append(c.opened, f.stream)
		}
		if s != nil && f.flags&h2FlagEndStream != 0 {
			s.clientDone = true
			c.finish(f.stream, s)
		}
	case h2Data:
		if s := c.stream(f.stream); s != nil && f.flags&h2FlagEndStream != 0 {
			s.clientDone = true
			c.finish(f.stream, s)
		}
	case h2RSTStream:
		c.drop(f.stream)
	}
}

func (r *flowReader) control(f h2Frame, header, payload, out []byte) []byte {
	c := (*flowConn)(r)
	if c.broken {
		return out
	}
	switch f.typ {
	case h2Settings:
		if f.flags&h2FlagAck != 0 {
			break
		}
		if !c.settingsSeen {
			// The first tells most other clients: they announce another
			// window for a stream. The connection's comes in the next frame.
			c.settingsSeen = true
			if real, _ := initialWindow(payload); real != flowGoStreamWindow || !validSettings(payload) {
				c.passOn()
				break
			}
		}
		if !validSettings(payload) {
			break
		}
		if !c.changeInitialWindow(payload) {
			c.giveUp("the client lowered its window below the credit handed on")
			return out
		}
		out = append(out, header...)
		out = append(out, payload...)
		for id, s := range c.streams {
			if !s.serverDone {
				out = c.appendCredit(out, id, s)
			}
		}
		return out
	case h2Ping:
		if c.pingAck(f, payload) {
			return out
		}
	case h2WindowUpdate:
		inc := int64(binary.BigEndian.Uint32(payload) & 0x7fffffff)
		if f.stream == 0 {
			c.noteConnCredit(inc)
		}
		s := c.stream(f.stream)
		if s == nil || inc == 0 || s.serverDone {
			break
		}
		now := c.fedNow()
		c.settle(now)
		c.touch(s, now)
		s.down.returned += inc
		c.liveHeld -= inc
		c.streamReturned += inc
		c.openReturned += inc
		if s.sent-s.down.returned < flowShown && c.window(s) > flowShown && now.Sub(s.freeAt) >= c.currentRTT()/2 {
			// Its reader has read all there was, and the server, which had the
			// window all along, sent nothing more: it idles.
			c.setLive(s, false)
		}
		if !c.free {
			c.govern(now, s)
			c.learned.note(now, c.down.init, s.down.cap)
		}
		return c.appendCredit(out, f.stream, s)
	}
	out = append(out, header...)
	return append(out, payload...)
}

func (r *flowReader) boundary(out []byte) []byte {
	c := (*flowConn)(r)
	if len(c.opened) == 0 {
		return out
	}
	c.settle(c.fedNow())
	for _, id := range c.opened {
		if s := c.stream(id); s != nil && !s.serverDone {
			out = c.appendCredit(out, id, s)
		}
	}
	c.opened = c.opened[:0]
	return out
}

// flowWriter follows frames from the server to the client.
type flowWriter flowConn

func (w *flowWriter) frame(f h2Frame) {
	c := (*flowConn)(w)
	s := c.stream(f.stream)
	switch f.typ {
	case h2Data:
		n := int64(f.length)
		c.connSent += n
		c.connWindow -= n
		if s != nil && !s.serverDone {
			if n > 0 {
				c.touch(s, c.fedNow())
				s.freeAt = s.lastAt
				c.liveWindow -= n
			}
			s.sent += n
			c.openSent += n
		}
		fallthrough
	case h2Headers:
		if s != nil && f.flags&h2FlagEndStream != 0 {
			c.endDown(s)
			c.finish(f.stream, s)
		}
	case h2RSTStream:
		c.drop(f.stream)
	}
}

func (w *flowWriter) control(f h2Frame, header, payload, out []byte) []byte {
	c := (*flowConn)(w)
	if f.typ == h2GoAway {
		// The server will not take up the client's streams past the last it
		// names: the stack forgets them, so does the governor.
		last := binary.BigEndian.Uint32(payload) & 0x7fffffff
		if !c.goneAway || last < c.goAwayLast {
			c.goneAway, c.goAwayLast = true, last
		}
		for id := range c.streams {
			if id > last {
				c.drop(id)
			}
		}
	}
	return out
}

func (w *flowWriter) boundary(out []byte) []byte { return out }

// govern sets a download's cap from its reader and the queue on the path, as
// the stream's credit comes back.
func (c *flowConn) govern(now time.Time, s *flowStream) {
	q := c.queueing(now)
	if !c.noQueueCuts && s.down.flat >= flowFullRounds && c.modelled(now) {
		// Only where the kernel sees the path: behind a TCP proxy it sees no
		// queue at all.
		c.effect.cutBy(s.down.pi(now, c.kstat, c.down.init, c.down.max, c.cutGain(now), c.downShare))
	} else {
		s.down.adjust(now, c.currentRTT(), c.down.init, c.down.max, q > 0)
		// A round trip pi saw before the stream left it is no step to
		// follow when it comes back, and an error it saw then is no change
		// to step by. Nor does a cap of pi's hold the stream out here, so
		// its rate is no part of the share the downloads in pi step up by:
		// the stream comes back as a new one starts.
		s.down.piRTT, s.down.piPrev = 0, 0
		s.down.rate, s.down.capped = 0, false
	}
	if q == 2 && !c.noQueueCuts && now.Sub(s.down.qAt) >= c.currentRTT() {
		s.down.qAt = now
		before := s.down.cap
		s.down.cap = max(min(c.down.init, before), before-int32(c.cutGain(now)*float64(before-before/4*3)))
		c.effect.cutBy(float64(before - s.down.cap))
	}
}
