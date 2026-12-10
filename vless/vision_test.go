package vless

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/gofrs/uuid/v5"
)

const testUserUUID = "2b5f8c9a-3d4e-4f1a-9c2b-7e8d9f0a1b2c"

func generateSelfSignedTLSConfig(t *testing.T, maxVersion uint16) (*tls.Config, *tls.Config) {
	t.Helper()
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  privKey,
	}
	pool := x509.NewCertPool()
	parsedCert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool.AddCert(parsedCert)
	serverCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   maxVersion,
	}
	clientCfg := &tls.Config{
		RootCAs:    pool,
		ServerName: "example.com",
		MinVersion: tls.VersionTLS12,
		MaxVersion: maxVersion,
	}
	return serverCfg, clientCfg
}

type testServiceHandler struct {
	onConn func(conn net.Conn)
}

func (h *testServiceHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.onConn(conn)
}

func (h *testServiceHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	_ = conn.Close()
}

func TestVisionTLS13DirectUnwrapAndTransfer(t *testing.T) {
	t.Parallel()
	outerServerTLS, outerClientTLS := generateSelfSignedTLSConfig(t, tls.VersionTLS13)
	innerServerTLS, innerClientTLS := generateSelfSignedTLSConfig(t, tls.VersionTLS13)

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetListener.Close()

	const payloadSize = 512 * 1024
	uploadPayload := make([]byte, payloadSize)
	downloadPayload := make([]byte, payloadSize)
	if _, err = io.ReadFull(rand.Reader, uploadPayload); err != nil {
		t.Fatalf("rand upload: %v", err)
	}
	if _, err = io.ReadFull(rand.Reader, downloadPayload); err != nil {
		t.Fatalf("rand download: %v", err)
	}

	targetErrCh := make(chan error, 1)
	go func() {
		rawTarget, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			targetErrCh <- acceptErr
			return
		}
		defer rawTarget.Close()
		tlsTarget := tls.Server(rawTarget, innerServerTLS)
		if hsErr := tlsTarget.Handshake(); hsErr != nil {
			targetErrCh <- hsErr
			return
		}
		var wg sync.WaitGroup
		var readErr, writeErr error
		received := make([]byte, payloadSize)
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, readErr = io.ReadFull(tlsTarget, received)
		}()
		go func() {
			defer wg.Done()
			_, writeErr = tlsTarget.Write(downloadPayload)
		}()
		wg.Wait()
		if readErr != nil {
			targetErrCh <- readErr
			return
		}
		if writeErr != nil {
			targetErrCh <- writeErr
			return
		}
		if !bytes.Equal(received, uploadPayload) {
			targetErrCh <- io.ErrUnexpectedEOF
			return
		}
		targetErrCh <- nil
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	defer proxyListener.Close()

	serverVisionCh := make(chan *VisionConn, 1)
	serverRawCh := make(chan net.Conn, 1)
	service := NewService[int](logger.NOP(), &testServiceHandler{
		onConn: func(inboundConn net.Conn) {
			vc, ok := inboundConn.(*VisionConn)
			if ok {
				serverVisionCh <- vc
			}
			outboundConn, dialErr := net.Dial("tcp", targetListener.Addr().String())
			if dialErr != nil {
				_ = inboundConn.Close()
				return
			}
			_ = bufio.CopyConn(context.Background(), inboundConn, outboundConn)
		},
	})
	service.UpdateUsers([]int{0}, []string{testUserUUID}, []string{FlowVision})

	go func() {
		rawIn, acceptErr := proxyListener.Accept()
		if acceptErr != nil {
			return
		}
		serverRawCh <- rawIn
		tlsIn := tls.Server(rawIn, outerServerTLS)
		if hsErr := tlsIn.Handshake(); hsErr != nil {
			_ = rawIn.Close()
			return
		}
		_ = service.NewConnection(context.Background(), tlsIn, M.Socksaddr{}, nil)
	}()

	rawClientTCP, err := net.Dial("tcp", proxyListener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer rawClientTCP.Close()

	outerTLSClient := tls.Client(rawClientTCP, outerClientTLS)
	if err = outerTLSClient.Handshake(); err != nil {
		t.Fatalf("outer tls handshake: %v", err)
	}

	vlessClient, err := NewClient(testUserUUID, FlowVision, logger.NOP())
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	proxyConn, err := vlessClient.DialEarlyConn(outerTLSClient, M.ParseSocksaddr(targetListener.Addr().String()))
	if err != nil {
		t.Fatalf("dial early conn: %v", err)
	}
	defer proxyConn.Close()

	clientVC, ok := proxyConn.(*VisionConn)
	if !ok {
		t.Fatalf("expected *VisionConn, got %T", proxyConn)
	}
	if !clientVC.NeedHandshakeForRead() || !clientVC.NeedHandshakeForWrite() {
		t.Fatal("expected NeedHandshakeForRead/Write true before inner TLS 1.3 handshake")
	}
	if clientVC.ReaderReplaceable() || clientVC.WriterReplaceable() {
		t.Fatal("expected ReaderReplaceable/WriterReplaceable false before inner TLS 1.3 handshake")
	}
	if N.SyscallAvailableForRead(clientVC) || N.SyscallAvailableForWrite(clientVC) {
		t.Fatal("expected SyscallAvailable false before inner TLS 1.3 handshake")
	}

	innerTLSClient := tls.Client(proxyConn, innerClientTLS)
	if err = innerTLSClient.Handshake(); err != nil {
		t.Fatalf("inner tls 1.3 handshake: %v", err)
	}

	var clientWG sync.WaitGroup
	var clientWriteErr, clientReadErr error
	gotDownload := make([]byte, payloadSize)
	clientWG.Add(2)
	go func() {
		defer clientWG.Done()
		_, clientWriteErr = innerTLSClient.Write(uploadPayload)
	}()
	go func() {
		defer clientWG.Done()
		_, clientReadErr = io.ReadFull(innerTLSClient, gotDownload)
	}()
	clientWG.Wait()

	if clientWriteErr != nil {
		t.Fatalf("client write: %v", clientWriteErr)
	}
	if clientReadErr != nil {
		t.Fatalf("client read: %v", clientReadErr)
	}
	if !bytes.Equal(gotDownload, downloadPayload) {
		t.Fatal("downloaded payload mismatch")
	}
	if targetErr := <-targetErrCh; targetErr != nil {
		t.Fatalf("target server error: %v", targetErr)
	}

	if clientVC.NeedHandshakeForRead() || clientVC.NeedHandshakeForWrite() {
		t.Fatal("expected client NeedHandshakeForRead/Write false after direct transition")
	}
	if !clientVC.ReaderReplaceable() || !clientVC.WriterReplaceable() {
		t.Fatal("expected client ReaderReplaceable/WriterReplaceable true after TLS 1.3 direct transition")
	}
	if N.UnwrapReader(clientVC) != rawClientTCP || N.UnwrapWriter(clientVC) != rawClientTCP {
		t.Fatal("expected client UnwrapReader/UnwrapWriter to return underlying TCP connection")
	}
	if !N.SyscallAvailableForRead(clientVC) || !N.SyscallAvailableForWrite(clientVC) {
		t.Fatal("expected client SyscallAvailableForRead/Write true on raw TCP connection")
	}

	serverVC := <-serverVisionCh
	serverRaw := <-serverRawCh
	if serverVC.NeedHandshakeForRead() || serverVC.NeedHandshakeForWrite() {
		t.Fatal("expected server NeedHandshakeForRead/Write false after direct transition")
	}
	if !serverVC.ReaderReplaceable() || !serverVC.WriterReplaceable() {
		t.Fatal("expected server ReaderReplaceable/WriterReplaceable true after TLS 1.3 direct transition")
	}
	if N.UnwrapReader(serverVC) != serverRaw || N.UnwrapWriter(serverVC) != serverRaw {
		t.Fatal("expected server UnwrapReader/UnwrapWriter to return underlying TCP connection")
	}
	if !N.SyscallAvailableForRead(serverVC) || !N.SyscallAvailableForWrite(serverVC) {
		t.Fatal("expected server SyscallAvailableForRead/Write true on raw TCP connection")
	}
}

func TestVisionTLS12StaysWrapped(t *testing.T) {
	t.Parallel()
	outerServerTLS, outerClientTLS := generateSelfSignedTLSConfig(t, tls.VersionTLS13)
	innerServerTLS, innerClientTLS := generateSelfSignedTLSConfig(t, tls.VersionTLS12)

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetListener.Close()

	payload := bytes.Repeat([]byte("tls12-vision-payload-"), 2048)
	targetDone := make(chan error, 1)
	go func() {
		rawTarget, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			targetDone <- acceptErr
			return
		}
		defer rawTarget.Close()
		tlsTarget := tls.Server(rawTarget, innerServerTLS)
		buf := make([]byte, len(payload))
		if _, rErr := io.ReadFull(tlsTarget, buf); rErr != nil {
			targetDone <- rErr
			return
		}
		_, wErr := tlsTarget.Write(buf)
		targetDone <- wErr
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	defer proxyListener.Close()

	service := NewService[int](logger.NOP(), &testServiceHandler{
		onConn: func(inboundConn net.Conn) {
			outboundConn, dialErr := net.Dial("tcp", targetListener.Addr().String())
			if dialErr != nil {
				_ = inboundConn.Close()
				return
			}
			_ = bufio.CopyConn(context.Background(), inboundConn, outboundConn)
		},
	})
	service.UpdateUsers([]int{0}, []string{testUserUUID}, []string{FlowVision})

	go func() {
		rawIn, acceptErr := proxyListener.Accept()
		if acceptErr != nil {
			return
		}
		tlsIn := tls.Server(rawIn, outerServerTLS)
		if hsErr := tlsIn.Handshake(); hsErr != nil {
			_ = rawIn.Close()
			return
		}
		_ = service.NewConnection(context.Background(), tlsIn, M.Socksaddr{}, nil)
	}()

	rawClientTCP, err := net.Dial("tcp", proxyListener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer rawClientTCP.Close()

	outerTLSClient := tls.Client(rawClientTCP, outerClientTLS)
	if err = outerTLSClient.Handshake(); err != nil {
		t.Fatalf("outer handshake: %v", err)
	}

	vlessClient, err := NewClient(testUserUUID, FlowVision, logger.NOP())
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	proxyConn, err := vlessClient.DialEarlyConn(outerTLSClient, M.ParseSocksaddr(targetListener.Addr().String()))
	if err != nil {
		t.Fatalf("dial early: %v", err)
	}
	defer proxyConn.Close()

	clientVC := proxyConn.(*VisionConn)
	innerTLSClient := tls.Client(proxyConn, innerClientTLS)
	if _, err = innerTLSClient.Write(payload); err != nil {
		t.Fatalf("inner tls12 write: %v", err)
	}
	echoed := make([]byte, len(payload))
	if _, err = io.ReadFull(innerTLSClient, echoed); err != nil {
		t.Fatalf("inner tls12 read: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatal("tls12 echoed payload mismatch")
	}
	if targetErr := <-targetDone; targetErr != nil {
		t.Fatalf("target err: %v", targetErr)
	}
	if clientVC.NeedHandshakeForRead() || clientVC.NeedHandshakeForWrite() {
		t.Fatal("expected NeedHandshakeForRead/Write false once TLS 1.2 padding ended")
	}
	if clientVC.ReaderReplaceable() || clientVC.WriterReplaceable() {
		t.Fatal("expected ReaderReplaceable/WriterReplaceable false for inner TLS 1.2")
	}
	if N.SyscallAvailableForRead(clientVC) || N.SyscallAvailableForWrite(clientVC) {
		t.Fatal("expected SyscallAvailable false for inner TLS 1.2")
	}
}

type delayedFlushConn struct {
	net.Conn
	hold bool
	buf  bytes.Buffer
}

func (c *delayedFlushConn) Write(p []byte) (int, error) {
	if c.hold {
		return c.buf.Write(p)
	}
	return c.Conn.Write(p)
}

func (c *delayedFlushConn) flushWith(extra []byte) error {
	c.hold = false
	c.buf.Write(extra)
	_, err := c.Conn.Write(c.buf.Bytes())
	c.buf.Reset()
	return err
}

func TestVisionRemainingBuffersDrainedBeforeReplaceable(t *testing.T) {
	t.Parallel()
	outerServerTLS, outerClientTLS := generateSelfSignedTLSConfig(t, tls.VersionTLS13)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	parsedUUID := uuid.Must(uuid.FromString(testUserUUID))
	var userKey [16]byte
	copy(userKey[:], parsedUUID.Bytes())

	directContent := []byte("buffered-direct-transition-payload-0123456789")
	coalescedRaw := []byte("-coalesced-in-tls-rawinput-buffer")
	postUnwrapRaw := []byte("-post-unwrap-direct-socket-bytes")
	drainedCh := make(chan struct{})

	go func() {
		srvRaw, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer srvRaw.Close()
		delayed := &delayedFlushConn{Conn: srvRaw}
		srvTLS := tls.Server(delayed, outerServerTLS)
		if hsErr := srvTLS.Handshake(); hsErr != nil {
			return
		}
		var frame bytes.Buffer
		frame.Write(userKey[:])
		var hdr [5]byte
		hdr[0] = commandPaddingDirect
		binary.BigEndian.PutUint16(hdr[1:3], uint16(len(directContent)))
		binary.BigEndian.PutUint16(hdr[3:5], 12)
		frame.Write(hdr[:])
		frame.Write(directContent)
		frame.Write(make([]byte, 12))
		// Hold the encrypted TLS record and flush it together with coalescedRaw in one write syscall.
		delayed.hold = true
		_, _ = srvTLS.Write(frame.Bytes())
		_ = delayed.flushWith(coalescedRaw)
		<-drainedCh
		_, _ = srvRaw.Write(postUnwrapRaw)
	}()

	cliRaw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cliRaw.Close()
	cliTLS := tls.Client(cliRaw, outerClientTLS)
	if err = cliTLS.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	vc, err := NewVisionConn(cliTLS, cliTLS, userKey, logger.NOP())
	if err != nil {
		t.Fatalf("NewVisionConn: %v", err)
	}

	initialTotal := len(directContent) + len(coalescedRaw)
	var out bytes.Buffer
	small := make([]byte, 11)
	for out.Len() < initialTotal {
		if vc.ReaderReplaceable() {
			t.Fatalf("ReaderReplaceable became true prematurely at %d/%d bytes while buffers remained", out.Len(), initialTotal)
		}
		if !vc.NeedHandshakeForRead() {
			t.Fatalf("NeedHandshakeForRead became false prematurely at %d/%d bytes", out.Len(), initialTotal)
		}
		n, rErr := vc.Read(small)
		if rErr != nil {
			t.Fatalf("read buffered: %v", rErr)
		}
		out.Write(small[:n])
	}

	if !vc.ReaderReplaceable() {
		t.Fatal("expected ReaderReplaceable true immediately after remainingBuffers and rawInput drained")
	}
	if vc.NeedHandshakeForRead() {
		t.Fatal("expected NeedHandshakeForRead false immediately after remainingBuffers and rawInput drained")
	}
	close(drainedCh)

	unwrapped := N.UnwrapReader(vc)
	if unwrapped != cliRaw {
		t.Fatalf("expected UnwrapReader == cliRaw, got %T", unwrapped)
	}
	tailBuf := make([]byte, len(postUnwrapRaw))
	if _, err = io.ReadFull(unwrapped, tailBuf); err != nil {
		t.Fatalf("read raw trailing: %v", err)
	}
	out.Write(tailBuf)

	var want bytes.Buffer
	want.Write(directContent)
	want.Write(coalescedRaw)
	want.Write(postUnwrapRaw)
	if !bytes.Equal(out.Bytes(), want.Bytes()) {
		t.Fatalf("stream mismatch: got %q, want %q", out.Bytes(), want.Bytes())
	}
}

func TestVisionEmptyWriteKickBehavior(t *testing.T) {
	t.Parallel()
	outerServerTLS, outerClientTLS := generateSelfSignedTLSConfig(t, tls.VersionTLS13)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	parsedUUID := uuid.Must(uuid.FromString(testUserUUID))
	var userKey [16]byte
	copy(userKey[:], parsedUUID.Bytes())

	srvReady := make(chan *VisionConn, 1)
	go func() {
		srvRaw, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		srvTLS := tls.Server(srvRaw, outerServerTLS)
		if hsErr := srvTLS.Handshake(); hsErr != nil {
			_ = srvRaw.Close()
			return
		}
		respConn := &serverConn{ExtendedConn: bufio.NewExtendedConn(srvTLS)}
		vc, vErr := NewVisionConn(respConn, srvTLS, userKey, logger.NOP())
		if vErr != nil {
			_ = srvRaw.Close()
			return
		}
		srvReady <- vc
	}()

	cliRaw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cliRaw.Close()
	cliTLS := tls.Client(cliRaw, outerClientTLS)
	if err = cliTLS.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	srvVC := <-srvReady
	defer srvVC.Close()

	// Server-side VisionConn.Write(nil) (from kickWriteHandshake) must be a no-op.
	n, err := srvVC.Write(nil)
	if err != nil || n != 0 {
		t.Fatalf("server Write(nil) = (%d, %v), want (0, nil)", n, err)
	}
	if !srvVC.NeedHandshakeForWrite() {
		t.Fatal("server NeedHandshakeForWrite must remain true after no-op Write(nil)")
	}
	if resp := srvVC.Conn.(*serverConn); resp.responseWritten {
		t.Fatal("server Write(nil) must not prematurely emit VLESS response header")
	}

	// Client-side VisionConn.Write(nil) (wrapping DialEarlyConn) must flush the VLESS request header.
	client, err := NewClient(testUserUUID, FlowVision, logger.NOP())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	earlyConn, err := client.DialEarlyConn(cliTLS, M.ParseSocksaddr("example.com:22"))
	if err != nil {
		t.Fatalf("DialEarlyConn: %v", err)
	}
	cliVC := earlyConn.(*VisionConn)
	n, err = cliVC.Write(nil)
	if err != nil || n != 0 {
		t.Fatalf("client Write(nil) = (%d, %v), want (0, nil)", n, err)
	}
	if vConn := cliVC.Conn.(*Conn); !vConn.requestWritten {
		t.Fatal("client Write(nil) must flush VLESS request header for server-first protocols")
	}
}
