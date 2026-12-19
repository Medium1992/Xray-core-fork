package splithttp

import (
	"testing"

	"golang.org/x/net/http2"
)

// openGoStreams is openStreams for a client that also raises its connection
// window as it opens, by conn.
func openGoStreams(t *testing.T, sendWindow int64, clientWindow, conn uint32, n int) *flowHarness {
	t.Helper()
	h := openStreams(t, sendWindow, clientWindow, 0)
	h.fromClient(func(fr *http2.Framer) { fr.WriteWindowUpdate(0, conn) })
	for i := 0; i < n; i++ {
		h.fromClient(func(fr *http2.Framer) {
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: []byte{0x82}, EndHeaders: true})
		})
	}
	return h
}

// TestFlowGoWindowsHoldTwoBudgets: a client with Go's windows holds two
// budgets, small steps or not; any other keeps its reserves.
func TestFlowGoWindowsHoldTwoBudgets(t *testing.T) {
	for _, tc := range []struct {
		name   string
		window uint32
		conn   uint32
		goWins bool
	}{
		{"go", flowGoStreamWindow, flowGoConnWindow, true},
		{"chromium", 6 << 20, 15 << 20, false},
		{"go with a larger stream window", 8 << 20, flowGoConnWindow, false},
		{"go with a smaller connection window", flowGoStreamWindow, 64 << 20, false},
	} {
		h := openGoStreams(t, flowServerSendWindow, tc.window, tc.conn, 1)
		h.manualGuard()
		sendAll(t, h)
		readInSteps(h, 1, flowStepRun)
		h.locked(func(c *flowConn) {
			if c.goWindows() != tc.goWins {
				t.Fatalf("%s: goWindows %v", tc.name, c.goWindows())
			}
			want := max(3*c.sendWindow, c.sendWindow+min(int64(c.clientInit), flowBrowserWindow))
			if tc.goWins {
				want = 2 * c.sendWindow
			}
			if got := c.clientLimit(); got != want {
				t.Fatalf("%s: limit %d, want %d", tc.name, got, want)
			}
		})
	}
}

// TestFlowGoWindowsStoppedReadersHoldTwoBudgets: on a client with Go's
// windows, readers that read a little and stop in turn hold no more than two
// budgets and a frame each.
func TestFlowGoWindowsStoppedReadersHoldTwoBudgets(t *testing.T) {
	h := openGoStreams(t, flowServerSendWindow, flowGoStreamWindow, flowGoConnWindow, 0)
	h.manualGuard()
	round := 1
	const waves = 7
	for wave := 0; wave < waves; wave++ {
		id := uint32(2*wave + 1)
		h.fromClient(func(fr *http2.Framer) {
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true})
		})
		h.locked(func(c *flowConn) { c.streams[id].down.cap = 4 << 20 })
		sendAll(t, h)
		readInSteps(h, id, flowStepRun)
		sendAll(t, h)
		for i := 0; i < 4; i++ {
			guardRoundAt(t, h, round)
			round++
			sendAll(t, h)
		}
		h.locked(func(c *flowConn) {
			floors := int64(wave+1) * flowShownLimited
			if held := c.totalHolds(); held > 2*c.sendWindow+floors {
				t.Fatalf("wave %d: %d held, at most %d", wave, held, 2*c.sendWindow+floors)
			}
		})
	}
}
