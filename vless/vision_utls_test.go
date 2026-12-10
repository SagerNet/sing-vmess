//go:build with_utls

package vless

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"testing"

	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	utls "github.com/metacubex/utls"
)

func TestVisionUTLSDirectUnwrap(t *testing.T) {
	t.Parallel()
	outerServerTLS, outerClientTLS := generateSelfSignedTLSConfig(t, tls.VersionTLS13)
	innerServerTLS, innerClientTLS := generateSelfSignedTLSConfig(t, tls.VersionTLS13)

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetLn.Close()

	payload := make([]byte, 128*1024)
	if _, err = io.ReadFull(rand.Reader, payload); err != nil {
		t.Fatalf("rand: %v", err)
	}

	targetDone := make(chan error, 1)
	go func() {
		raw, acceptErr := targetLn.Accept()
		if acceptErr != nil {
			targetDone <- acceptErr
			return
		}
		defer raw.Close()
		tc := tls.Server(raw, innerServerTLS)
		buf := make([]byte, len(payload))
		if _, rErr := io.ReadFull(tc, buf); rErr != nil {
			targetDone <- rErr
			return
		}
		_, wErr := tc.Write(buf)
		targetDone <- wErr
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	defer proxyLn.Close()

	service := NewService[int](logger.NOP(), &testServiceHandler{
		onConn: func(inboundConn net.Conn) {
			outboundConn, dialErr := net.Dial("tcp", targetLn.Addr().String())
			if dialErr != nil {
				_ = inboundConn.Close()
				return
			}
			_ = bufio.CopyConn(context.Background(), inboundConn, outboundConn)
		},
	})
	service.UpdateUsers([]int{0}, []string{testUserUUID}, []string{FlowVision})

	go func() {
		rawIn, acceptErr := proxyLn.Accept()
		if acceptErr != nil {
			return
		}
		uServerCfg := &utls.Config{
			Certificates: []utls.Certificate{{
				Certificate: outerServerTLS.Certificates[0].Certificate,
				PrivateKey:  outerServerTLS.Certificates[0].PrivateKey,
			}},
			MinVersion: utls.VersionTLS13,
			MaxVersion: utls.VersionTLS13,
		}
		tlsIn := utls.Server(rawIn, uServerCfg)
		if hsErr := tlsIn.Handshake(); hsErr != nil {
			_ = rawIn.Close()
			return
		}
		_ = service.NewConnection(context.Background(), tlsIn, M.Socksaddr{}, nil)
	}()

	rawCli, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer rawCli.Close()

	uClientCfg := &utls.Config{
		RootCAs:    outerClientTLS.RootCAs,
		ServerName: outerClientTLS.ServerName,
		MinVersion: utls.VersionTLS13,
		MaxVersion: utls.VersionTLS13,
	}
	uCli := utls.UClient(rawCli, uClientCfg, utls.HelloChrome_Auto)
	if err = uCli.Handshake(); err != nil {
		t.Fatalf("utls handshake: %v", err)
	}

	vlessClient, err := NewClient(testUserUUID, FlowVision, logger.NOP())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	proxyConn, err := vlessClient.DialEarlyConn(uCli, M.ParseSocksaddr(targetLn.Addr().String()))
	if err != nil {
		t.Fatalf("DialEarlyConn: %v", err)
	}
	defer proxyConn.Close()

	innerCli := tls.Client(proxyConn, innerClientTLS)
	if _, err = innerCli.Write(payload); err != nil {
		t.Fatalf("inner write: %v", err)
	}
	echo := make([]byte, len(payload))
	if _, err = io.ReadFull(innerCli, echo); err != nil {
		t.Fatalf("inner read: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatal("echo mismatch")
	}
	if tErr := <-targetDone; tErr != nil {
		t.Fatalf("target err: %v", tErr)
	}

	vc := proxyConn.(*VisionConn)
	if !vc.ReaderReplaceable() || !vc.WriterReplaceable() {
		t.Fatal("expected uTLS VisionConn ReaderReplaceable and WriterReplaceable true")
	}
	if !N.SyscallAvailableForRead(vc) || !N.SyscallAvailableForWrite(vc) {
		t.Fatal("expected SyscallAvailableForRead and SyscallAvailableForWrite true on uTLS VisionConn")
	}
}
