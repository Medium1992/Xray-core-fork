package dispatcher

import (
	"context"
	gotls "crypto/tls"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// The sniffer tests taken from Jolymmiles/Xray-core call its dispatcher by
// these names.

func snifferContext() context.Context {
	return context.Background()
}

func newCachedReader(reader buf.TimeoutReader) *cachedReader {
	return &cachedReader{reader: reader}
}

func newSniffer(context.Context) Sniffer {
	return *NewSniffer(nil)
}

func sniff(ctx context.Context, cReader *cachedReader, metadataOnly bool, network net.Network, s Sniffer) (SniffResult, error) {
	return sniffWith(ctx, cReader, metadataOnly, network, &s)
}

// defaultProtocolSniffers are the sniffers NewSniffer starts with, fake DNS
// aside.
var defaultProtocolSniffers = NewSniffer(nil).sniffer

func tlsClientHello() []byte {
	client, server := stdnet.Pipe()
	defer client.Close()
	defer server.Close()

	captured := make(chan []byte, 1)
	go func() {
		record := make([]byte, 4096)
		n, err := server.Read(record)
		if err != nil {
			captured <- nil
			return
		}
		captured <- record[:n]
	}()

	conn := gotls.Client(client, &gotls.Config{ServerName: "example.com", InsecureSkipVerify: true})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = conn.HandshakeContext(ctx)

	return <-captured
}

func newTestCachedReader(t *testing.T, link buf.TimeoutReader) *cachedReader {
	t.Helper()
	reader := newCachedReader(link)
	t.Cleanup(func() {
		reader.Lock()
		buf.ReleaseMulti(reader.cache)
		reader.cache = nil
		reader.Unlock()
	})
	return reader
}

// fixedSniffResult is a sniff result with a given protocol and domain.
type fixedSniffResult struct {
	protocol string
	domain   string
}

func (r fixedSniffResult) Protocol() string { return r.protocol }
func (r fixedSniffResult) Domain() string   { return r.domain }

// countingReader is a datagramReader that counts the reads of its link.
type countingReader struct {
	datagramReader
	reads int
}

func (r *countingReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	r.reads++
	return r.datagramReader.ReadMultiBufferTimeout(timeout)
}
