//go:build go1.25 && badlinkname

package badtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

func testCertificate(t *testing.T) (certificate tls.Certificate) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// gate stands between the server and the socket: while it is shut the records gather, open
// sends them in one piece, so that they wait together in the socket of the client.
type gate struct {
	net.Conn
	shut   bool
	queued []byte
}

func (g *gate) Write(p []byte) (int, error) {
	if g.shut {
		g.queued = append(g.queued, p...)
		return len(p), nil
	}
	return g.Conn.Write(p)
}

func (g *gate) open() error {
	g.shut = false
	g.Conn.SetWriteDeadline(time.Time{}) // CloseWrite leaves one behind
	_, err := g.Conn.Write(g.queued)
	return err
}

type drainPair struct {
	client *ReadWaitConn
	server *tls.Conn
	gate   *gate
}

type library struct {
	name    string
	version uint16
	client  func(conn net.Conn, version uint16) net.Conn

	drains bool // has ReadBufferedRecord and takes many records from the socket at once
}

var libraries = []library{
	{"crypto/tls 1.3", tls.VersionTLS13, stdClient, false},
	{"crypto/tls 1.2", tls.VersionTLS12, stdClient, false},
	{"uTLS 1.3", tls.VersionTLS13, utlsClient, true},
	{"uTLS 1.2", tls.VersionTLS12, utlsClient, true},
}

func stdClient(conn net.Conn, version uint16) net.Conn {
	return tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: version, MaxVersion: version, Renegotiation: tls.RenegotiateFreelyAsClient})
}

type utlsWrapper struct{ *utls.UConn }

func (c utlsWrapper) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{HandshakeComplete: c.UConn.ConnectionState().HandshakeComplete}
}
func (c utlsWrapper) Upstream() any           { return c.UConn }
func (c utlsWrapper) ReaderReplaceable() bool { return true }

func utlsClient(conn net.Conn, version uint16) net.Conn {
	return utlsWrapper{utls.UClient(conn, &utls.Config{InsecureSkipVerify: true, MinVersion: version, MaxVersion: version, Renegotiation: utls.RenegotiateFreelyAsClient}, utls.HelloGolang)}
}

func newDrainPair(t *testing.T, library library, bulk bool) drainPair {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	clientConn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	serverConn, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { clientConn.Close(); serverConn.Close() })
	pair := drainPair{gate: &gate{Conn: serverConn}}
	pair.server = tls.Server(pair.gate, &tls.Config{
		Certificates:                []tls.Certificate{testCertificate(t)},
		MinVersion:                  tls.VersionTLS12,
		DynamicRecordSizingDisabled: true, // full records from the first
	})
	accepted := make(chan error, 1)
	go func() { accepted <- pair.server.Handshake() }()
	client := library.client(clientConn, library.version).(interface {
		aTLS.Conn
		Handshake() error
	})
	require.NoError(t, client.Handshake())
	require.NoError(t, <-accepted)
	readWaitConn, err := NewReadWaitConn(client)
	require.NoError(t, err)
	pair.client = readWaitConn.(*ReadWaitConn)
	require.False(t, pair.client.InitializeReadWaiter(N.ReadWaitOptions{IncreaseBuffer: bulk}))
	clientConn.SetReadDeadline(time.Now().Add(20 * time.Second))
	return pair
}

type drainResult struct {
	data    []byte
	sizes   []int // of the reads
	largest int
	err     error
}

func readAll(conn *ReadWaitConn) (result drainResult) {
	for {
		buffer, err := conn.WaitReadBuffer()
		if err != nil {
			result.err = err
			return
		}
		result.sizes = append(result.sizes, buffer.Len())
		result.largest = max(result.largest, buffer.Len())
		result.data = append(result.data, buffer.Bytes()...)
		buffer.Release()
	}
}

func pattern(n int) []byte {
	data := make([]byte, n)
	rand.Read(data)
	return data
}

func forLibraries(t *testing.T, test func(t *testing.T, library library)) {
	for _, library := range libraries {
		t.Run(library.name, func(t *testing.T) { test(t, library) })
	}
}

// The reads take the complete records that are there, up to the buffer of the copy loop, and the
// bytes and the end arrive as sent. With the hold each takes one record.
func TestDrain(t *testing.T) {
	forLibraries(t, func(t *testing.T, library library) {
		data := pattern(1 << 20)
		run := func(bulk bool, hold bool) drainResult {
			pair := newDrainPair(t, library, bulk)
			pair.client.SetReadHold(hold)
			go func() {
				pair.server.Write(data)
				pair.server.Close()
			}()
			time.Sleep(50 * time.Millisecond)
			result := readAll(pair.client)
			require.ErrorIs(t, result.err, io.EOF)
			require.True(t, bytes.Equal(data, result.data), "other bytes")
			t.Logf("bulk %v, hold %v: %d reads, the largest %d", bulk, hold, len(result.sizes), result.largest)
			return result
		}
		require.Len(t, run(true, true).sizes, 64)
		start, bulk := run(false, false), run(true, false)
		require.LessOrEqual(t, start.largest, 32<<10)
		require.LessOrEqual(t, bulk.largest, 64<<10)
		if library.drains {
			require.Equal(t, 32<<10, start.largest)
			require.Equal(t, 65535, bulk.largest)
			require.Less(t, len(bulk.sizes), 32)
		} else {
			require.Len(t, bulk.sizes, 64)
		}
	})
}

// Short records come in fewer reads than records.
func TestDrainShortRecords(t *testing.T) {
	forLibraries(t, func(t *testing.T, library library) {
		for _, size := range []int{700, 20} {
			pair := newDrainPair(t, library, true)
			pair.gate.shut = true
			data := pattern(60 * size)
			for i := 0; i < len(data); i += size {
				_, err := pair.server.Write(data[i : i+size])
				require.NoError(t, err)
			}
			pair.server.CloseWrite()
			require.NoError(t, pair.gate.open())
			time.Sleep(20 * time.Millisecond)
			result := readAll(pair.client)
			require.ErrorIs(t, result.err, io.EOF)
			require.True(t, bytes.Equal(data, result.data), "other bytes")
			if library.drains {
				require.Less(t, len(result.sizes), 30)
			} else {
				require.Len(t, result.sizes, 60)
			}
		}
	})
}

// A record that is not whole yet is not waited for: the data before it comes at once.
func TestDrainPartialRecord(t *testing.T) {
	forLibraries(t, func(t *testing.T, library library) {
		first, second := pattern(3000), pattern(5000)
		for _, missing := range []int{1, 500, 5000, -1, -4, -5, -6} { // below 0: this much of the record is there
			pair := newDrainPair(t, library, true)
			pair.gate.shut = true
			pair.server.Write(first)
			firstRecord := len(pair.gate.queued)
			pair.server.Write(second)
			queued := pair.gate.queued
			if missing < 0 {
				missing += len(queued) - firstRecord
			}
			pair.gate.Conn.Write(queued[:len(queued)-missing])
			time.Sleep(10 * time.Millisecond)
			buffer, err := pair.client.WaitReadBuffer()
			require.NoError(t, err)
			require.True(t, bytes.Equal(first, buffer.Bytes()), "%d missing: %d bytes", missing, buffer.Len())
			buffer.Release()
			pair.gate.Conn.Write(queued[len(queued)-missing:])
			buffer, err = pair.client.WaitReadBuffer()
			require.NoError(t, err)
			require.True(t, bytes.Equal(second, buffer.Bytes()), "%d missing: %d bytes", missing, buffer.Len())
			buffer.Release()
		}
	})
}

// Nothing behind the data makes the read wait: not a record that brings none, which ReadRecord
// skips to go on to the socket, and not a part of one. The server sends no more until the data is
// here.
func TestDrainHeldBack(t *testing.T) {
	forLibraries(t, func(t *testing.T, library library) {
		type behind struct {
			name    string
			header  byte
			content []byte
			missing int  // so much of the record is not sent
			last    bool // the server of the test does not go on behind it
		}
		cases := []behind{
			{"empty record", recordTypeApplicationData, nil, 0, false},
			{"close, not whole", recordTypeAlert, []byte{1, 0}, 1, true},
		}
		if library.version == tls.VersionTLS13 {
			// Header type 0 makes the encryption write the content, a type and zeros as they are: a
			// record of TLS 1.3 with padding.
			padded := func(typ byte, content ...byte) []byte {
				return append(append(content, typ), make([]byte, 230)...)
			}
			ticket := append([]byte{4, 0, 0, 100}, make([]byte, 40)...)
			cases = append(cases,
				behind{"empty record with padding", 0, padded(recordTypeApplicationData), 0, false},
				behind{"user_canceled", recordTypeAlert, []byte{1, 90}, 0, false},
				behind{"user_canceled with padding", 0, padded(recordTypeAlert, 1, 90), 0, false},
				behind{"key update with padding", 0, padded(22, 24, 0, 0, 1, 0), 0, true},
				behind{"half of a ticket", 22, ticket, 0, true})
		} else {
			cases = append(cases,
				behind{"warning alert", recordTypeAlert, []byte{1, 90}, 0, false},
				behind{"request for a new handshake", 22, []byte{0, 0, 0, 0}, 0, true})
		}
		for _, behind := range cases {
			pair := newDrainPair(t, library, true)
			server, err := NewRawConn(pair.server)
			require.NoError(t, err)
			data := pattern(3000)
			pair.gate.shut = true
			pair.server.Write(data)
			header := []byte{behind.header, 3, 3, byte(len(behind.content) >> 8), byte(len(behind.content))}
			record, err := stdEncrypt(server.Out.pointer, header, behind.content, rand.Reader)
			require.NoError(t, err)
			pair.gate.Write(record[:len(record)-behind.missing])
			require.NoError(t, pair.gate.open())
			time.Sleep(10 * time.Millisecond)
			start := time.Now()
			pair.client.SetReadDeadline(start.Add(4 * time.Second))
			for got := 0; got < len(data); {
				buffer, err := pair.client.WaitReadBuffer()
				require.NoError(t, err)
				require.True(t, bytes.Equal(data[got:got+buffer.Len()], buffer.Bytes()))
				got += buffer.Len()
				buffer.Release()
			}
			require.Less(t, time.Since(start), 2*time.Second, "%s: the data waited for the socket", behind.name)
			if behind.last {
				continue
			}
			_, err = pair.server.Write(data)
			require.NoError(t, err)
			buffer, err := pair.client.WaitReadBuffer()
			require.NoError(t, err, behind.name)
			require.True(t, bytes.Equal(data, buffer.Bytes()), behind.name)
			buffer.Release()
		}
	})
}

// Key updates between records that wait together, with and without the request to answer.
func TestDrainKeyUpdate(t *testing.T) {
	forLibraries(t, func(t *testing.T, library library) {
		if library.version != tls.VersionTLS13 {
			t.Skip("TLS 1.3 only")
		}
		// The short records are one read with more key updates in it than the libraries allow
		// without data between them.
		for _, size := range []int{10_000, 100} {
			testDrainKeyUpdate(t, library, size)
		}
	})
}

func testDrainKeyUpdate(t *testing.T, library library, size int) {
	pair := newDrainPair(t, library, true)
	data := pattern(40 * size)
	pair.gate.shut = true
	for i := range 40 {
		if i > 0 && (i%3 == 0 || size == 100) {
			sendKeyUpdate(t, pair.server, i%6 == 0)
		}
		_, err := pair.server.Write(data[i*size : (i+1)*size])
		require.NoError(t, err)
	}
	pair.server.CloseWrite()
	answered := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(pair.server) // the key updates of the client, then its end
		answered <- err
	}()
	go pair.gate.open()
	result := readAll(pair.client)
	require.ErrorIs(t, result.err, io.EOF)
	require.True(t, bytes.Equal(data, result.data), "other bytes")
	if library.drains {
		require.Less(t, len(result.sizes), 32)
	}
	_, err := pair.client.Write([]byte("the client writes with its new key"))
	require.NoError(t, err)
	pair.client.Close()
	require.NoError(t, <-answered)
}

// A damaged record behind good ones: the good data comes first, then the error, and it stays. The
// server gets the alert.
func TestDrainDamagedRecord(t *testing.T) {
	forLibraries(t, func(t *testing.T, library library) {
		pair := newDrainPair(t, library, true)
		pair.gate.shut = true
		good := pattern(20_000)
		pair.server.Write(good)
		at := len(pair.gate.queued)
		pair.server.Write(pattern(5000))
		pair.gate.queued[at+1000] ^= 1
		require.NoError(t, pair.gate.open())
		time.Sleep(10 * time.Millisecond)
		result := readAll(pair.client)
		require.True(t, bytes.Equal(good, result.data), "%d bytes", len(result.data))
		require.False(t, errors.Is(result.err, io.EOF))
		_, again := pair.client.WaitReadBuffer()
		require.Error(t, again)
		pair.gate.Conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, atServer := pair.server.Read(make([]byte, 1))
		require.ErrorContains(t, atServer, "bad record MAC")
	})
}

// The end of the connection right behind the data does not cost any of it, and a mixture of
// calls (the copy loop, Read) gives the bytes in order.
func TestDrainCopyLoop(t *testing.T) {
	forLibraries(t, func(t *testing.T, library library) {
		pair := newDrainPair(t, library, false)
		data := pattern(3 << 20)
		go func() {
			pair.server.Write(data)
			pair.server.Close()
		}()
		head := make([]byte, 100_001)
		_, err := io.ReadFull(pair.client, head)
		require.NoError(t, err)
		got := bytes.NewBuffer(head)
		_, err = bufio.Copy(got, pair.client)
		require.NoError(t, err)
		require.True(t, bytes.Equal(data, got.Bytes()), "other bytes, %d of %d", got.Len(), len(data))
	})
}

//go:linkname stdEncrypt crypto/tls.(*halfConn).encrypt
func stdEncrypt(hc unsafe.Pointer, record []byte, payload []byte, rand io.Reader) ([]byte, error)

//go:linkname stdCipherSuiteTLS13ByID crypto/tls.cipherSuiteTLS13ByID
func stdCipherSuiteTLS13ByID(id uint16) unsafe.Pointer

//go:linkname stdNextTrafficSecret crypto/tls.(*cipherSuiteTLS13).nextTrafficSecret
func stdNextTrafficSecret(suite unsafe.Pointer, trafficSecret []byte) []byte

// sendKeyUpdate changes the key of what conn sends; crypto/tls only answers such a message.
func sendKeyUpdate(t *testing.T, conn *tls.Conn, requestAnswer bool) {
	rawConn, err := NewRawConn(conn)
	require.NoError(t, err)
	message := []byte{24, 0, 0, 1, 0}
	if requestAnswer {
		message[4] = 1
	}
	rawConn.Out.Lock()
	defer rawConn.Out.Unlock()
	_, err = rawConn.WriteRecordLocked(22, message)
	require.NoError(t, err)
	suite := stdCipherSuiteTLS13ByID(*rawConn.CipherSuite)
	rawConn.Out.SetTrafficSecret(suite, 0, stdNextTrafficSecret(suite, *rawConn.Out.TrafficSecret))
}
