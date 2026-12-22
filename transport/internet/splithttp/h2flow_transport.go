package splithttp

import (
	"context"
	"net/http"

	"github.com/xtls/xray-core/common/errors"
)

// flowServerReceiveWindow is what a server with h2Flow on grants for uploads
// unless configured otherwise: the most Linux autotuning lets one TCP socket
// buffer (tcp_rmem). Go's own 1 MiB caps every upload at 1 MiB per round trip.
const flowServerReceiveWindow = 6 << 20

// h2FlowOn reports whether the governor runs on this inbound:
// "h2Flow.enabled" if set, XRAY_XHTTP_FLOW=on otherwise.
func (c *Config) h2FlowOn() bool {
	switch c.GetH2Flow().GetMode() {
	case 1:
		return true
	case 2:
		return false
	}
	return flowEnabled.Load()
}

// flowServerSendWindow is the budget of a governed connection unless
// configured otherwise: the window a Go client grants one stream. A client
// under a memory limit, such as a phone's network extension, holds a few
// connections of twice that and stays within tens of MiB.
const flowServerSendWindow = 4 << 20

// h2SendWindow returns what the downloads that go on may hold together on one
// connection of a governed server, 0 for no limit:
// "h2Flow.maxConnectionSendWindow", where -1 lifts the limit and unset means
// flowServerSendWindow.
func (c *Config) h2SendWindow() int64 {
	switch w := c.GetH2Flow().GetMaxConnectionSendWindow(); {
	case w < 0:
		return 0
	case w == 0:
		return flowServerSendWindow
	default:
		return int64(w)
	}
}

// serverHTTP2Config returns the HTTP/2 settings of an XHTTP server over TCP,
// or nil to keep Go's defaults. h2Params is the base; a receive window set in
// h2Flow overrides it, and with the governor on its defaults fill what is
// still unset.
func (c *Config) serverHTTP2Config() (*http.HTTP2Config, error) {
	conf, err := c.parseH2Params()
	if err != nil {
		return nil, err
	}
	f := c.GetH2Flow()
	stream, conn := int(f.GetMaxStreamReceiveWindow()), int(f.GetMaxConnectionReceiveWindow())
	governed := c.h2FlowOn()
	if conf == nil {
		if stream == 0 && conn == 0 && !governed {
			return nil, nil
		}
		conf = new(http.HTTP2Config)
	}
	if stream != 0 {
		conf.MaxReceiveBufferPerStream = stream
	}
	if conn != 0 {
		conf.MaxReceiveBufferPerConnection = conn
	}
	if governed {
		// The stack keeps a buffer as large as the largest frame it has read
		// for as long as the connection lives, and an older Go client one of
		// the size it is told, up to 512 KiB, for every upload.
		if conf.MaxReadFrameSize == 0 {
			conf.MaxReadFrameSize = h2MinMaxFrameSize
		}
		if conf.MaxReceiveBufferPerStream == 0 {
			conf.MaxReceiveBufferPerStream = flowServerReceiveWindow
		}
		if conf.MaxReceiveBufferPerConnection == 0 {
			conf.MaxReceiveBufferPerConnection = flowServerReceiveWindow
		}
		if conf.MaxConcurrentStreams > flowMaxStreams {
			return nil, errors.New("h2Params MaxConcurrentStreams ", conf.MaxConcurrentStreams, " exceeds the ", flowMaxStreams, " streams the h2Flow governor tracks")
		}
	}
	return conf, nil
}

// warnOutboundH2Flow says once per dialer that h2Flow does nothing here.
func (c *Config) warnOutboundH2Flow(ctx context.Context) {
	if c.GetH2Flow() != nil {
		errors.LogWarning(ctx, `XHTTP: "h2Flow" has no effect on an outbound: set the windows of its downloads in "h2Params"`)
	}
}
