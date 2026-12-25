package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"reflect"
	"sync"
	"unsafe"

	"github.com/xtls/reality"
)

const (
	visionCmdContinue byte = 0x00
	visionCmdEnd      byte = 0x01
	visionCmdDirect   byte = 0x02

	visionMaxBlockContent = 8192
)

var (
	tlsClientHelloPrefix = []byte{0x16, 0x03, 0x01}
	tlsServerHelloPrefix = []byte{0x16, 0x03, 0x03}
	tlsAppDataPrefix     = []byte{0x17, 0x03, 0x03}
	tls13SupportedVerExt = []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
)

type visionState struct {
	mu                   sync.Mutex
	userUUID             [16]byte
	packetsToFilter      int
	isTLS                bool
	isTLS12OrAbove       bool
	enableXTLS           bool
	remainingServerHello int
}

// filterTLS inspects inner TLS records on the first few packets to detect
// inner TLS 1.3 handshake completion and safely trigger direct copy.
func (s *visionState) filterTLS(data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.packetsToFilter <= 0 || len(data) == 0 {
		return
	}
	s.packetsToFilter--

	if len(data) >= 6 {
		switch {
		case bytes.Equal(data[:3], tlsClientHelloPrefix):
			s.isTLS = true
		case bytes.Equal(data[:3], tlsServerHelloPrefix):
			s.isTLS = true
			s.isTLS12OrAbove = true
			recordLen := int(binary.BigEndian.Uint16(data[3:5]))
			s.remainingServerHello = recordLen + 5
		}
	}

	if s.remainingServerHello > 0 {
		scanLen := len(data)
		if scanLen > s.remainingServerHello {
			scanLen = s.remainingServerHello
		}
		if bytes.Contains(data[:scanLen], tls13SupportedVerExt) {
			s.enableXTLS = true
		}
		s.remainingServerHello -= scanLen
	}
}

func (s *visionState) snapshot() (packetsLeft int, isTLS, isTLS12OrAbove, enableXTLS bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.packetsToFilter, s.isTLS, s.isTLS12OrAbove, s.enableXTLS
}

// relayVision runs bidirectional xtls-rprx-vision relay between the client
// (outer realityConn + underlying rawConn) and the dialed targetConn.
func relayVision(realityConn *reality.Conn, rawConn net.Conn, targetConn net.Conn, uuid [16]byte) error {
	state := &visionState{
		userUUID:        uuid,
		packetsToFilter: 8,
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Uplink: client -> target
	go func() {
		defer wg.Done()
		visionUplink(realityConn, rawConn, targetConn, state)
		if cw, ok := targetConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	// Downlink: target -> client
	go func() {
		defer wg.Done()
		visionDownlink(realityConn, rawConn, targetConn, state)
		if cw, ok := rawConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	wg.Wait()
	return nil
}

// visionUplink reads Vision-padded blocks from realityConn, forwards inner payload
// to targetConn, and switches to direct zero-copy (splice) on CommandPaddingDirect.
func visionUplink(realityConn *reality.Conn, rawConn net.Conn, targetConn net.Conn, state *visionState) {
	firstBlock := true
	buf := make([]byte, 32*1024)

	for {
		if firstBlock {
			var u [16]byte
			if _, err := io.ReadFull(realityConn, u[:]); err != nil {
				return
			}
			// Verify leading UUID matches the authenticated VLESS user.
			if u != state.userUUID {
				// Fallback: client did not send Vision framing; forward bytes directly.
				if _, err := targetConn.Write(u[:]); err != nil {
					return
				}
				_, _ = io.Copy(targetConn, realityConn)
				return
			}
			firstBlock = false
		}

		var hdr [5]byte
		if _, err := io.ReadFull(realityConn, hdr[:]); err != nil {
			return
		}
		cmd := hdr[0]
		contentLen := int(binary.BigEndian.Uint16(hdr[1:3]))
		paddingLen := int(binary.BigEndian.Uint16(hdr[3:5]))

		if contentLen > 0 {
			if contentLen > len(buf) {
				buf = make([]byte, contentLen)
			}
			if _, err := io.ReadFull(realityConn, buf[:contentLen]); err != nil {
				return
			}
			state.filterTLS(buf[:contentLen])
			if _, err := targetConn.Write(buf[:contentLen]); err != nil {
				return
			}
		}

		if paddingLen > 0 {
			if _, err := io.CopyN(io.Discard, realityConn, int64(paddingLen)); err != nil {
				return
			}
		}

		switch cmd {
		case visionCmdContinue:
			continue
		case visionCmdEnd:
			// Padding ended, stay on outer REALITY TLS stream.
			_, _ = io.Copy(targetConn, realityConn)
			return
		case visionCmdDirect:
			// Switch to direct raw copy: drain any buffered bytes inside realityConn first,
			// then copy directly from rawConn -> targetConn (triggers Linux splice).
			decryptedLeft, rawLeft := drainRealityReadBuffers(realityConn)
			if len(decryptedLeft) > 0 {
				if _, err := targetConn.Write(decryptedLeft); err != nil {
					return
				}
			}
			if len(rawLeft) > 0 {
				if _, err := targetConn.Write(rawLeft); err != nil {
					return
				}
			}
			_, _ = io.Copy(targetConn, rawConn)
			return
		default:
			return
		}
	}
}

// visionDownlink reads from targetConn, wraps initial packets in Vision padding
// (prepending the 2-byte VLESS response header to the very first write), and
// switches to direct zero-copy on inner TLS 1.3 Application Data.
func visionDownlink(realityConn *reality.Conn, rawConn net.Conn, targetConn net.Conn, state *visionState) {
	buf := make([]byte, 32*1024)
	firstWrite := true
	paddingActive := true

	for {
		n, err := targetConn.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if !paddingActive {
				if _, werr := realityConn.Write(chunk); werr != nil {
					return
				}
			} else {
				state.filterTLS(chunk)
				packetsLeft, isTLS, isTLS12OrAbove, enableXTLS := state.snapshot()

				isInnerAppData := len(chunk) >= 5 && bytes.Equal(chunk[:3], tlsAppDataPrefix)

				cmd := visionCmdContinue
				switchToDirect := false
				if isInnerAppData && enableXTLS {
					cmd = visionCmdDirect
					switchToDirect = true
					paddingActive = false
				} else if (isInnerAppData && isTLS12OrAbove && !enableXTLS) || (packetsLeft <= 0 && !isTLS) {
					cmd = visionCmdEnd
					paddingActive = false
				}

				if werr := writeVisionPadded(realityConn, chunk, cmd, firstWrite, state.userUUID, isTLS); werr != nil {
					return
				}
				firstWrite = false

				if switchToDirect {
					// Direct raw TCP copy (bypasses outer REALITY TLS; triggers Linux splice).
					_, _ = io.Copy(rawConn, targetConn)
					return
				}
			}
		}

		if err != nil {
			// If target closed before sending any data, still send VLESS response header
			// cleanly if needed, then exit.
			return
		}
	}
}

func writeVisionPadded(w io.Writer, payload []byte, finalCmd byte, includeHeader bool, uuid [16]byte, longPadding bool) error {
	var out bytes.Buffer
	if includeHeader {
		// VLESS v0 response header (version=0, addonsLen=0) prepended to first downlink write.
		out.Write([]byte{vlessVersion0, 0x00})
	}

	firstBlock := includeHeader
	for len(payload) > 0 {
		blockLen := len(payload)
		cmd := finalCmd
		if blockLen > visionMaxBlockContent {
			blockLen = visionMaxBlockContent
			cmd = visionCmdContinue
		}
		block := payload[:blockLen]
		payload = payload[blockLen:]

		padLen := calcPaddingLen(blockLen, longPadding)

		if firstBlock {
			out.Write(uuid[:])
			firstBlock = false
		}
		var hdr [5]byte
		hdr[0] = cmd
		binary.BigEndian.PutUint16(hdr[1:3], uint16(blockLen))
		binary.BigEndian.PutUint16(hdr[3:5], uint16(padLen))
		out.Write(hdr[:])
		out.Write(block)
		if padLen > 0 {
			pad := make([]byte, padLen)
			_, _ = rand.Read(pad)
			out.Write(pad)
		}
	}

	_, err := w.Write(out.Bytes())
	return err
}

func calcPaddingLen(contentLen int, longPadding bool) int {
	if longPadding && contentLen < 900 {
		return randIntn(500) + 900 - contentLen
	}
	return randIntn(256)
}

func randIntn(max int) int {
	if max <= 1 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}

// drainRealityReadBuffers safely extracts any unread decrypted bytes (input)
// and raw ciphertext bytes (rawInput) buffered inside reality.Conn before
// switching the uplink to direct raw TCP copy.
// Compatible with both value fields (Go 1.24-1.26) and pointer fields (Go 1.27+).
func drainRealityReadBuffers(rc *reality.Conn) (decrypted []byte, raw []byte) {
	v := reflect.ValueOf(rc)
	if v.Kind() != reflect.Ptr || v.IsNil() {
		return nil, nil
	}
	elem := v.Elem()

	if f := elem.FieldByName("input"); f.IsValid() {
		if r := extractBytesReader(f); r != nil && r.Len() > 0 {
			decrypted, _ = io.ReadAll(r)
		}
	}

	if f := elem.FieldByName("rawInput"); f.IsValid() {
		if b := extractBytesBuffer(f); b != nil && b.Len() > 0 {
			raw = append([]byte(nil), b.Bytes()...)
			b.Reset()
		}
	}

	return decrypted, raw
}

func extractBytesReader(f reflect.Value) *bytes.Reader {
	if !f.CanAddr() {
		return nil
	}
	ptr := unsafe.Pointer(f.UnsafeAddr())
	switch f.Kind() {
	case reflect.Struct:
		return (*bytes.Reader)(ptr)
	case reflect.Ptr:
		return *(**bytes.Reader)(ptr)
	default:
		return nil
	}
}

func extractBytesBuffer(f reflect.Value) *bytes.Buffer {
	if !f.CanAddr() {
		return nil
	}
	ptr := unsafe.Pointer(f.UnsafeAddr())
	switch f.Kind() {
	case reflect.Struct:
		return (*bytes.Buffer)(ptr)
	case reflect.Ptr:
		return *(**bytes.Buffer)(ptr)
	default:
		return nil
	}
}
