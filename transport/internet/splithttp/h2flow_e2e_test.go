package splithttp

import (
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"golang.org/x/net/http2"
)

// keepConns hands out the governors of the connections a listener accepts.
type keepConns struct {
	*flowListener
	mu    sync.Mutex
	conns []*flowConn
}

func (l *keepConns) Accept() (net.Conn, error) {
	c, err := l.flowListener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	switch fc := c.(type) {
	case *flowConn:
		l.conns = append(l.conns, fc)
	case flowTLSConn:
		l.conns = append(l.conns, fc.flowConn)
	}
	return c, nil
}

// pattern is byte i of the body for seed.
func pattern(seed, i int) byte { return byte(i*7 + i>>12 + seed) }

// serveFlow runs an HTTP server behind the governor: GET /n?seed answers n
// bytes, POST echoes how many good bytes of the pattern it got.
func serveFlow(t *testing.T, secure bool) (*keepConns, *http.Client) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	var inner net.Listener = raw
	if secure {
		ct, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
		certPEM, keyPEM := ct.ToPEM()
		pair, err := gotls.X509KeyPair(certPEM, keyPEM)
		common.Must(err)
		inner = gotls.NewListener(raw, &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h2"}})
	}
	l := &keepConns{flowListener: &flowListener{Listener: inner, down: flowDefault, sendWindow: flowServerSendWindow}}
	conf, err := (&Config{H2Flow: &H2FlowConfig{Mode: 1}}).serverHTTP2Config()
	common.Must(err)
	srv := &http.Server{HTTP2: conf, Protocols: new(http.Protocols), ConnContext: flowConnContext}
	srv.Protocols.SetHTTP2(true)
	srv.Protocols.SetUnencryptedHTTP2(true)
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Context().Value(flowConnKey{}).(*flowConn).requestAccepted(false)
		seed, _ := strconv.Atoi(r.URL.RawQuery)
		buf := make([]byte, 20000)
		if r.Method == http.MethodPost {
			good := 0
			for {
				n, err := r.Body.Read(buf)
				for i := range n {
					if buf[i] == pattern(seed, good) {
						good++
					}
				}
				if err != nil {
					break
				}
			}
			fmt.Fprint(w, good)
			return
		}
		size, _ := strconv.Atoi(r.URL.Path[1:])
		for at := 0; at < size; {
			n := min(len(buf), size-at)
			for i := range n {
				buf[i] = pattern(seed, at+i)
			}
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
			at += n
		}
	})
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, _ string, _ *gotls.Config) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, raw.Addr().String())
		if err != nil || !secure {
			return c, err
		}
		tc := gotls.Client(c, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		return tc, tc.HandshakeContext(ctx)
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return l, &http.Client{Transport: tr}
}

// The client Xray used before v26.12.22, x/net's, is recognised and gets every
// byte: downloads of all sizes at once, some read slowly, some left halfway,
// beside uploads.
func TestFlowGoClientEndToEnd(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("TLS %v", secure), func(t *testing.T) {
			l, client := serveFlow(t, secure)
			var wg sync.WaitGroup
			for i := range 60 {
				wg.Go(func() {
					rnd := mrand.New(mrand.NewPCG(uint64(i), 3))
					for range 4 {
						seed, size := rnd.IntN(1000), 1+rnd.IntN(1<<rnd.IntN(23))
						if i%4 == 0 {
							resp, err := client.Post(fmt.Sprintf("https://x/?%d", seed), "", io.LimitReader(&patternReader{seed: seed}, int64(size)))
							if err != nil {
								t.Error(err)
								return
							}
							got, _ := io.ReadAll(resp.Body)
							resp.Body.Close()
							if string(got) != strconv.Itoa(size) {
								t.Errorf("upload of %d: %s good bytes", size, got)
							}
							continue
						}
						resp, err := client.Get(fmt.Sprintf("https://x/%d?%d", size, seed))
						if err != nil {
							t.Error(err)
							return
						}
						at, buf := 0, make([]byte, 1+rnd.IntN(40000))
						for {
							n, err := resp.Body.Read(buf)
							for j := range n {
								if buf[j] != pattern(seed, at+j) {
									t.Errorf("byte %d of %d differs", at+j, size)
									break
								}
							}
							at += n
							if err != nil {
								if at != size {
									t.Errorf("got %d of %d: %v", at, size, err)
								}
								break
							}
							if i%4 == 1 && at > size/2 {
								break // left halfway
							}
							if i%4 == 2 && rnd.IntN(8) == 0 {
								time.Sleep(time.Millisecond)
							}
						}
						resp.Body.Close()
					}
				})
			}
			wg.Wait()
			l.mu.Lock()
			defer l.mu.Unlock()
			governed := false
			for _, c := range l.conns {
				c.mu.Lock()
				// A connection dialed beside another may carry no request.
				if c.decided && c.free || c.mode.Load() == flowPlain {
					t.Errorf("a connection was not governed: decided %v, free %v, mode %d, closed %v", c.decided, c.free, c.mode.Load(), c.closed)
				}
				governed = governed || c.decided
				c.mu.Unlock()
			}
			if !governed {
				t.Error("no connection was governed")
			}
			// All streams have ended: nothing may stay behind.
			deadline := time.Now().Add(5 * time.Second)
			for _, c := range l.conns {
				for {
					c.mu.Lock()
					n, held, window, open := len(c.streams), c.liveHeld, c.liveWindow, c.openSent
					unread := c.connSent - c.connReturned
					c.mu.Unlock()
					// x/net keeps up to 4 KiB of credit back.
					if n == 0 && held == 0 && window == 0 && open == 0 && unread < 8<<10 {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("left behind: %d streams, %d held, %d window, %d sent, %d unread", n, held, window, open, unread)
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
		})
	}
}

type patternReader struct{ seed, at int }

func (r *patternReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = pattern(r.seed, r.at+i)
	}
	r.at += len(b)
	return len(b), nil
}
