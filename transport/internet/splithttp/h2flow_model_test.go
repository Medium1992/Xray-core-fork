package splithttp

import (
	"bytes"
	"fmt"
	mrand "math/rand/v2"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2"
)

// goInflow is x/net's inflow: credit goes back once 4 KiB of it are due.
type goInflow struct{ avail, unsent int64 }

func (f *goInflow) add(n int64) int64 {
	f.unsent += n
	if f.unsent < 4<<10 && f.unsent < f.avail {
		return 0
	}
	n, f.unsent = f.unsent, 0
	f.avail += n
	return n
}

// modelStream is a download as the server's stack and as the client see it.
type modelStream struct {
	left   int64 // the server has yet to send
	window int64 // the stack may send
	unread int64
	in     goInflow
	pace   int64 // read per round trip, -1 for all there is
	got    int64
	ended  bool
}

// flowModel runs a governed connection in round trips: the server sends what
// its stack's windows allow, then the client reads and returns credit as Go's
// client does.
type flowModel struct {
	*flowHarness
	streams map[uint32]*modelStream
	next    uint32
	conn    goInflow
	peak    int64
	rtt     time.Duration
}

func newFlowModel(t testing.TB, budget int64) *flowModel {
	m := &flowModel{flowHarness: newFlowHarnessWindow(t, budget), streams: map[uint32]*modelStream{}, next: 1, rtt: 50 * time.Millisecond}
	m.fromClientRaw(goPreface(flowGoStreamWindow, flowGoConnWindow))
	m.conn.avail = flowGoConnWindow
	m.c.requestAccepted()
	return m
}

func (m *flowModel) stack(b []byte) {
	for id, n := range credits(m.t, b) {
		if s := m.streams[id]; s != nil {
			s.window += n
		}
	}
}

func (m *flowModel) open(size, pace int64) *modelStream {
	id := m.next
	m.next += 2
	s := &modelStream{left: size, window: flowShown, pace: pace, in: goInflow{avail: flowGoStreamWindow}}
	m.streams[id] = s
	m.stack(m.openRequest(id))
	return s
}

// round is one round trip.
func (m *flowModel) round() {
	time.Sleep(m.rtt)
	var acks []byte
	got := m.fromServer(func(fr *http2.Framer) {
		for id, s := range m.streams {
			n := min(s.left, s.window)
			writeDataSplit(fr, id, int(n))
			s.left, s.window, s.unread = s.left-n, s.window-n, s.unread+n
			s.in.avail -= n
			m.conn.avail -= n
			if s.in.avail < 0 {
				m.t.Fatalf("stream %d: the server sent %d past the client's window", id, -s.in.avail)
			}
			if s.window > s.in.avail {
				m.t.Fatalf("stream %d: the stack may send %d, the client granted %d", id, s.window, s.in.avail)
			}
			if s.left == 0 && !s.ended {
				s.ended = true
				fr.WriteData(id, true, nil)
			}
		}
	})
	fr := http2.NewFramer(nil, bytes.NewReader(got))
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			break
		}
		if p, ok := f.(*http2.PingFrame); ok {
			acks = append(acks, frames(func(fr *http2.Framer) { fr.WritePing(true, p.Data) })...)
		}
	}
	var unread int64
	for _, s := range m.streams {
		unread += s.unread
	}
	m.peak = max(m.peak, unread)
	m.stack(m.fromClientRaw(append(acks, frames(func(fr *http2.Framer) {
		for id, s := range m.streams {
			quota := s.unread
			if s.pace >= 0 {
				quota = min(quota, s.pace)
			}
			for quota > 0 {
				n := min(quota, 32<<10)
				quota, s.unread, s.got = quota-n, s.unread-n, s.got+n
				if c := m.conn.add(n); c > 0 {
					fr.WriteWindowUpdate(0, uint32(c))
				}
				if s.ended && s.left == 0 {
					continue // as x/net: none for a stream that has ended
				}
				if c := s.in.add(n); c > 0 {
					fr.WriteWindowUpdate(id, uint32(c))
				}
			}
		}
	})...)))
	if m.readErr != nil {
		m.t.Fatal(m.readErr)
	}
}

func (m *flowModel) rounds(n int) {
	for range n {
		m.round()
	}
}

const testBudget = flowServerSendWindow

// Downloads of any size finish whatever their readers do, as long as they
// read, and however little of the budget the others leave.
func TestFlowEveryDownloadFinishes(t *testing.T) {
	for seed := range uint64(60) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rnd := mrand.New(mrand.NewPCG(seed, 1))
				m := newFlowModel(t, []int64{0, 65535, 1 << 20, testBudget}[seed%4])
				m.buf = 100 + rnd.IntN(60000)
				var all []*modelStream
				for range 400 {
					if len(all) < 40 && rnd.IntN(4) == 0 {
						all = append(all, m.open(1+rnd.Int64N(1<<rnd.IntN(25)), []int64{-1, 0, 5000, 200 << 10}[rnd.IntN(4)]))
					}
					if len(all) > 0 && rnd.IntN(5) == 0 {
						all[rnd.IntN(len(all))].pace = []int64{-1, 0, 100, 1 << 20}[rnd.IntN(4)]
					}
					m.round()
				}
				for _, s := range all {
					s.pace = -1
				}
				for i := 0; ; i++ {
					m.round()
					var left int64
					for _, s := range all {
						left += s.left + s.unread
					}
					if left == 0 {
						break
					}
					if i > 5000 {
						t.Fatalf("%d bytes have not come through", left)
					}
				}
			})
		})
	}
}

// However many readers stop, together or one after another, and at whatever
// point, the client holds two budgets and a frame for each at most.
func TestFlowStoppedReadersHoldTwoBudgets(t *testing.T) {
	for _, after := range []int{0, 1, 30} {
		for _, together := range []bool{true, false} {
			synctest.Test(t, func(t *testing.T) {
				m := newFlowModel(t, testBudget)
				const n = 30
				for range n {
					s := m.open(1<<30, -1)
					if !together {
						m.rounds(after)
						s.pace = 0
						m.rounds(10)
					}
				}
				if together {
					m.rounds(after)
					for _, s := range m.streams {
						s.pace = 0
					}
				}
				m.rounds(40)
				t.Logf("stopped after %d rounds, together %v: %.1f MiB held", after, together, float64(m.peak)/(1<<20))
				if limit := int64(2*testBudget + n*flowShown); m.peak > limit {
					t.Fatalf("the client held %d, more than %d", m.peak, limit)
				}
			})
		}
	}
}

// One reader that stopped does not slow the others much, and with several the
// next still finds room.
func TestFlowReaderBesideStoppedOnes(t *testing.T) {
	alone := int64(0)
	for stopped, least := range map[int]float64{0: 0.95, 1: 0.7, 2: 0.15, 3: 0.04} {
		synctest.Test(t, func(t *testing.T) {
			m := newFlowModel(t, testBudget)
			for range stopped {
				s := m.open(1<<30, -1)
				m.rounds(40)
				s.pace = 0
				m.rounds(20)
			}
			s := m.open(1<<40, -1)
			m.rounds(100)
			alone = testBudget * 100
			share := float64(s.got) / float64(alone)
			t.Logf("%d stopped: %.2f of a budget per round trip", stopped, share)
			if share < least {
				t.Fatalf("beside %d stopped readers a download gets %.2f of the budget per round trip, want %.2f", stopped, share, least)
			}
		})
	}
}

// The window of a download that has read all and has nothing to come takes
// none of the budget: a client keeps many such connections open.
func TestFlowIdleDownloadsLeaveTheBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFlowModel(t, testBudget)
		for range 20 {
			s := m.open(40<<20, -1)
			for s.left > 1000 {
				m.round()
				s.left = max(s.left, 1000) // the server keeps the stream open
				if s.got > 30<<20 {
					s.left = 0
					s.ended = true // no END_STREAM goes out
				}
			}
			m.rounds(3)
		}
		s := m.open(1<<40, -1)
		m.rounds(50)
		if s.got < 40*testBudget {
			t.Fatalf("beside 20 idle downloads one got %d MiB in 50 round trips", s.got>>20)
		}
	})
}

// An answer up to flowStartWindow needs no credit: it comes in one round trip.
func TestFlowShortAnswerTakesOneRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFlowModel(t, testBudget)
		for range 50 {
			s := m.open(flowStartWindow, -1)
			m.round()
			if s.left > 0 {
				t.Fatalf("%d of %d not sent in the first round trip", s.left, flowStartWindow)
			}
		}
	})
}

// A client that returns connection credit only once half its window is read, as
// x/net did before 2023, is not taken for one that holds all of it.
func TestFlowClientWithoutConnectionCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFlowModel(t, testBudget)
		m.conn.unsent = -1 << 40
		s := m.open(1<<40, -1)
		m.rounds(100)
		if s.got < 90*testBudget {
			t.Fatalf("got %d MiB in 100 round trips", s.got>>20)
		}
	})
}
