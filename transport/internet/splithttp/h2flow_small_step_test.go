package splithttp

import (
	"testing"

	"golang.org/x/net/http2"
)

// A client whose readers return credit as they read (x/net, every 4 KiB
// read) holds unread what it holds: once a download's reader returned
// credit so a few times in a row, the client holds three budgets at most,
// readers keep the whole budget while those that stopped hold up to two,
// and nothing more is given to those that stopped until they read.

// readInSteps has id's reader return steps credits of 4 KiB in a row.
func readInSteps(h *flowHarness, id uint32, steps int) {
	for i := 0; i < steps; i++ {
		creditOn(h, id, 4<<10)
	}
}

func TestFlowSmallStepReadersMakeTheClientSmallStep(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 1)
	h.manualGuard()
	sendAll(t, h)
	readInSteps(h, 1, flowStepRun-1)
	h.locked(func(c *flowConn) {
		if c.smallStep {
			t.Fatal("small step before a run of them")
		}
	})
	readInSteps(h, 1, 1)
	h.locked(func(c *flowConn) {
		if !c.smallStep {
			t.Fatal("not small step after a run of small credits")
		}
		if got, want := c.clientLimit(), 3*c.sendWindow; got != want {
			t.Fatalf("limit %d, want %d", got, want)
		}
	})
	// A few frames read at once, as a reader that credits as it reads returns now and then:
	// still small step.
	creditOn(h, 1, 100<<10)
	h.locked(func(c *flowConn) {
		if !c.smallStep || c.bulkStep {
			t.Fatalf("small %v bulk %v after a few frames at once", c.smallStep, c.bulkStep)
		}
	})
	// One credit of a window's half, as Chromium returns: never again.
	creditOn(h, 1, 2<<20)
	readInSteps(h, 1, 2*flowStepRun)
	h.locked(func(c *flowConn) {
		if c.smallStep || !c.bulkStep {
			t.Fatalf("small %v bulk %v after a bulk credit", c.smallStep, c.bulkStep)
		}
	})
}

// Chromium's timer returns small credit at a read flowCreditTimer apart:
// not a run.
func TestFlowTimerCreditIsNotSmallStep(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 6<<20, 1)
	h.manualGuard()
	sendAll(t, h)
	for i := 0; i < 3*flowStepRun; i++ {
		h.locked(func(c *flowConn) {
			if at := c.streams[1].down.creditedAt; !at.IsZero() {
				c.streams[1].down.creditedAt = at.Add(-flowCreditTimer)
			}
		})
		creditOn(h, 1, 16<<10)
	}
	h.locked(func(c *flowConn) {
		if c.smallStep {
			t.Fatal("timer credit read as small steps")
		}
	})
}

// Readers that read a little in small steps and stop in turn, each on a
// Go client's 4 MiB window: they hold no more than three budgets, a guard
// round gives them nothing more, and a new reader still gets the budget.
func TestFlowSmallStepStoppedReadersHoldThreeBudgets(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 0)
	h.manualGuard()
	setCap := func(id uint32) { h.locked(func(c *flowConn) { c.streams[id].down.cap = 4 << 20 }) }
	round := 1
	const waves = 7
	for wave := 0; wave < waves; wave++ {
		id := uint32(2*wave + 1)
		h.fromClient(func(fr *http2.Framer) {
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true})
		})
		setCap(id)
		sendAll(t, h)
		readInSteps(h, id, flowStepRun)
		setCap(id)
		sendAll(t, h)
		h.locked(func(c *flowConn) {
			floors := int64(wave+1) * h2InitWindow
			if c.totalHolds() > 3*c.sendWindow+floors {
				t.Fatalf("wave %d: %d held, at most %d", wave, c.totalHolds(), 3*c.sendWindow)
			}
		})
		for i := 0; i < 4; i++ {
			guardRoundAt(t, h, round)
			round++
			sendAll(t, h)
		}
	}
	var before int64
	h.locked(func(c *flowConn) {
		if !c.smallStep {
			t.Fatal("not small step")
		}
		before = c.totalHolds()
	})
	// Many rounds of silence: no trickles, no raises.
	for i := 0; i < 40; i++ {
		guardRoundAt(t, h, round)
		round++
		sendAll(t, h)
	}
	h.locked(func(c *flowConn) {
		if after := c.totalHolds(); after != before {
			t.Fatalf("stopped readers given %d over silent rounds", after-before)
		}
	})
	// A reader that goes on reading gets data still, in small steps.
	const id = 2*waves + 1
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true})
	})
	var got int64
	for i := 0; i < 64; i++ {
		n := h.toServer.streams[id]
		sendOn(t, h, id, n)
		got += n
		creditOn(h, id, max(n, 4<<10))
	}
	if got < 1<<20 {
		t.Fatalf("a new reader got only %d past stopped ones", got)
	}
	// One that stopped reads again: its credit brings it back.
	creditOn(h, 1, 4<<10)
	h.locked(func(c *flowConn) {
		if s := c.streams[1]; s.down.parked || s.down.stopped {
			t.Fatalf("parked %v stopped %v after its credit", s.down.parked, s.down.stopped)
		}
	})
}

// Readers that stopped holding half a budget each, on a small-step client,
// next to one that goes on reading: the reader gets the whole budget a
// round trip while those that stopped hold up to two budgets, less from two
// to three, and a frame at three; the client never holds much more than
// three budgets. Each round trip the reader reads all it was sent and
// returns it in small steps.
func TestFlowSmallStepReaderPaceByWhatStoppedOnesHold(t *testing.T) {
	const budget = flowServerSendWindow
	for _, stopped := range []int{2, 4, 5, 6, 8} {
		h := openStreams(t, budget, 4<<20, 0)
		h.manualGuard()
		round := 1
		open := func(id uint32) {
			h.fromClient(func(fr *http2.Framer) {
				fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true})
			})
		}
		for i := 0; i < stopped; i++ {
			id := uint32(2*i + 1)
			open(id)
			// It reads in small steps until it holds half a budget, then
			// stops.
			for j := 0; j < 64; j++ {
				h.locked(func(c *flowConn) { c.streams[id].down.cap = budget / 2 })
				sendAll(t, h)
				creditOn(h, id, 4<<10)
			}
			for j := 0; j < 3; j++ {
				guardRoundAt(t, h, round)
				round++
				sendAll(t, h)
			}
		}
		var parked int64
		h.locked(func(c *flowConn) { _, parked = c.parkedHolds() })
		id := uint32(2*stopped + 1)
		open(id)
		var last int64
		for j := 0; j < 32; j++ {
			n := h.toServer.streams[id]
			sendOn(t, h, id, n)
			last = n
			for n > 0 {
				step := min(n, 16<<10)
				creditOn(h, id, step)
				n -= step
			}
			h.locked(func(c *flowConn) { c.streams[id].down.cap = 4 << 20 })
		}
		var total int64
		h.locked(func(c *flowConn) { total = c.totalHolds() })
		t.Logf("stopped ones hold %.2f budgets: a round trip gives the reader %d KiB, %.2f budgets held",
			float64(parked)/budget, last>>10, float64(total)/budget)
		switch room := 3*budget - parked; {
		case room >= budget && last < budget-h2InitWindow:
			t.Errorf("%d KiB of the room's %d KiB a round trip", last>>10, budget>>10)
		case room < budget && last+h2InitWindow < max(room-h2InitWindow, 0):
			t.Errorf("%d KiB of the room's %d KiB a round trip", last>>10, room>>10)
		}
		if total > 3*budget+int64(stopped+1)*h2InitWindow {
			t.Errorf("%d stopped: %.2f budgets held", stopped, float64(total)/budget)
		}
	}
}
