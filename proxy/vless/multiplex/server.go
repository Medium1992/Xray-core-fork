package multiplex

import (
	"context"
	"crypto/rand"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type ServerWorker struct {
	*carrier
	dispatch func(context.Context, net.Destination, *buf.Link) error
}

func NewServerWorker(ctx context.Context, dispatch func(context.Context, net.Destination, *buf.Link) error, link *buf.Link) *ServerWorker {
	w := &ServerWorker{carrier: newCarrier(ctx, *link, 60*time.Second, false), dispatch: dispatch}
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		if conn, ok := stat.TryUnwrapStatsConn(inbound.Conn).(keepAliveConn); ok {
			if _, to := conn.MuxKeepAlive(); to > 0 {
				go w.keepAlive(conn)
			}
		}
	}
	go w.run(ctx, w.handleStatusNew)
	return w
}

// keepAliveConn is implemented by transports whose downlink is an HTTP
// response that middleboxes cut once it carries nothing for a while. It reports
// how long, in seconds, its downlink may stay silent, how much padding to hide
// in a poke, and how long it has been silent. Zero seconds leaves it alone.
type keepAliveConn interface {
	MuxKeepAlive() (int32, int32)
	MuxKeepAliveBytes() (int32, int32)
	DownlinkIdle() time.Duration
}

// maxKeepAlivePadding keeps a frame and its padding inside one buffer.
const maxKeepAlivePadding = 1024

func roll(from, to int32) int {
	if to < from {
		to = from
	}
	return int(from) + dice.Roll(int(to-from+1))
}

// keepAlive sends the KeepAlive frame every client already discards, so that a
// downlink whose sessions are all quiet is not taken for idle on the way. It
// only pokes a downlink that has actually fallen silent, and only a transport
// that asks for it gets one, so others gain no pattern.
func (w *ServerWorker) keepAlive(conn keepAliveConn) {
	from, to := conn.MuxKeepAlive()
	from = max(from, 1)
	for {
		wait := time.Duration(roll(from, to)) * time.Second
		if idle := conn.DownlinkIdle(); idle < wait {
			wait -= idle
		} else if w.writeKeepAlive(conn) != nil {
			return
		}
		select {
		case <-w.WaitClosed():
			return
		case <-time.After(wait):
		}
	}
}

func (w *ServerWorker) writeKeepAlive(conn keepAliveConn) error {
	meta := FrameMetadata{SessionStatus: SessionStatusKeepAlive}
	padding := 0
	if from, to := conn.MuxKeepAliveBytes(); to > 0 {
		padding = roll(min(max(from, 0), maxKeepAlivePadding), min(to, maxKeepAlivePadding))
	}
	if padding > 0 {
		meta.Option.Set(OptionData)
	}
	b := buf.New()
	common.Must(meta.WriteTo(b))
	if padding > 0 {
		common.Must2(serial.WriteUint16(b, uint16(padding)))
		common.Must2(rand.Read(b.Extend(int32(padding))))
	}
	// Drops the frame of a worker that has closed by now.
	w.writeMutex.Lock()
	return w.writeAndUnlock(buf.MultiBuffer{b}, nil)
}

// A non-nil dispatch return rejects admission; accepted backend failures use the link.
func (w *ServerWorker) dispatchFlow(ctx context.Context, dest net.Destination, flow *inboundFlow, output buf.Writer) {
	if err := w.dispatch(ctx, dest, &buf.Link{Reader: flow, Writer: output}); err != nil {
		if flow.GlobalID != [8]byte{} {
			XUDPManager.Lock()
			if XUDPManager.Map[flow.GlobalID] == flow {
				delete(XUDPManager.Map, flow.GlobalID)
			}
			XUDPManager.Unlock()
		}
		w.cancel(err)
		flow.Interrupt()
		flow.finish(true)
		errors.LogInfoInner(ctx, err, "failed to dispatch request to ", dest)
	}
}

func (w *ServerWorker) handleStatusNew(ctx context.Context, meta *FrameMetadata, reader *buf.BufferedReader) error {
	w.RLock()
	previous := w.sessions[meta.SessionID]
	w.RUnlock()
	if previous != nil {
		previous.abort()
	}
	ctx = session.SubContextFromMuxInbound(ctx)
	if meta.Inbound != nil && meta.Inbound.Source.IsValid() && meta.Inbound.Local.IsValid() {
		if inbound := session.InboundFromContext(ctx); inbound != nil {
			newInbound := *inbound
			newInbound.Source = meta.Inbound.Source
			newInbound.Local = meta.Inbound.Local
			ctx = session.ContextWithInbound(ctx, &newInbound)
		}
	}
	errors.LogInfo(ctx, "received request for ", meta.Target)
	msg := &log.AccessMessage{
		To:     meta.Target,
		Status: log.AccessAccepted,
	}
	if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Source.IsValid() {
		msg.From = inbound.Source
		msg.Email = inbound.User.Email
	}
	ctx = log.ContextWithAccessMessage(ctx, msg)

	if network := session.AllowedNetworkFromContext(ctx); network != net.Network_Unknown && meta.Target.Network != network {
		return errors.New("unexpected network ", meta.Target.Network)
	}

	if meta.GlobalID != [8]byte{} {
		return w.bindXUDP(ctx, meta, reader)
	}

	s := &Session{
		parent: w.carrier, phase: outputOpen,
		ID: meta.SessionID, target: net.Destination{Network: meta.Target.Network},
	}
	s.flow = newInboundFlow(ctx, [8]byte{})
	s.flow.binding = s
	w.Lock()
	admitted := w.admitLocked(s)
	w.Unlock()
	if !admitted {
		s.flow.Interrupt()
		return errors.New("failed to add new session")
	}
	var output buf.Writer = s
	if meta.Target.Network == net.Network_UDP {
		output = &flowOutput{s.flow}
	}
	go w.dispatchFlow(ctx, meta.Target, s.flow, output)
	if !meta.Option.Has(OptionData) {
		return nil
	}

	return copyFramePayload(reader, s, meta.Target)
}
