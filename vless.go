package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/xtls/reality"
)

const (
	vlessVersion0 = 0x00

	vlessCmdTCP = 0x01
	vlessCmdUDP = 0x02
	vlessCmdMux = 0x03

	vlessAtypIPv4   = 0x01
	vlessAtypDomain = 0x02
	vlessAtypIPv6   = 0x03

	flowVision = "xtls-rprx-vision"
)

type vlessRequest struct {
	User RuntimeUser
	Flow string
	Cmd  byte
	Host string
	Port uint16
}

func handleVLESS(ctx context.Context, realityConn *reality.Conn, rawConn net.Conn, cfg *RuntimeConfig) error {
	_ = realityConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	req, err := readVLESSRequest(realityConn, cfg.AllowedUsers)
	if err != nil {
		return fmt.Errorf("read vless header: %w", err)
	}
	_ = realityConn.SetReadDeadline(time.Time{})

	// If the user is bound to a dedicated ShortID, enforce it.
	if req.User.HasShortID && realityConn.ClientShortId != req.User.BoundShortID {
		return fmt.Errorf("user %s presented mismatched shortId", req.User.Name)
	}

	if cfg.Debug {
		log.Printf("[vless] user=%s cmd=%d target=%s:%d flow=%s", req.User.Name, req.Cmd, req.Host, req.Port, req.Flow)
	}

	switch req.Cmd {
	case vlessCmdTCP:
		return handleVLESSTCP(ctx, realityConn, rawConn, req, cfg)
	case vlessCmdUDP:
		return handleVLESSUDP(ctx, realityConn, req, cfg)
	case vlessCmdMux:
		return errors.New("mux command is disabled in minimal server")
	default:
		return fmt.Errorf("unsupported vless command: 0x%02x", req.Cmd)
	}
}

func readVLESSRequest(r io.Reader, allowed map[[16]byte]RuntimeUser) (*vlessRequest, error) {
	// Version (1) + UUID (16) + AddonsLen (1) = 18 bytes
	var hdr [18]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != vlessVersion0 {
		return nil, fmt.Errorf("unsupported vless version: %d", hdr[0])
	}

	var uuid [16]byte
	copy(uuid[:], hdr[1:17])
	user, ok := allowed[uuid]
	if !ok {
		return nil, errors.New("unauthorized uuid")
	}

	addonsLen := int(hdr[17])
	var flow string
	if addonsLen > 0 {
		addons := make([]byte, addonsLen)
		if _, err := io.ReadFull(r, addons); err != nil {
			return nil, err
		}
		flow = parseAddonsFlow(addons)
	}

	// Command (1) + Port (2) + AddrType (1) = 4 bytes
	var dstHdr [4]byte
	if _, err := io.ReadFull(r, dstHdr[:]); err != nil {
		return nil, err
	}
	cmd := dstHdr[0]
	port := binary.BigEndian.Uint16(dstHdr[1:3])
	atyp := dstHdr[3]

	var host string
	switch atyp {
	case vlessAtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return nil, err
		}
		host = net.IP(ip[:]).String()
	case vlessAtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return nil, err
		}
		host = net.IP(ip[:]).String()
	case vlessAtypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, err
		}
		dom := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return nil, err
		}
		host = string(dom)
	default:
		return nil, fmt.Errorf("unsupported address type: 0x%02x", atyp)
	}

	return &vlessRequest{
		User: user,
		Flow: flow,
		Cmd:  cmd,
		Host: host,
		Port: port,
	}, nil
}

// parseAddonsFlow extracts protobuf field 1 (string Flow) from VLESS Addons
// without pulling in a full protobuf dependency.
func parseAddonsFlow(b []byte) string {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return ""
		}
		b = b[n:]
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch wireType {
		case 2: // length-delimited
			l, m := binary.Uvarint(b)
			if m <= 0 || int(l) > len(b)-m {
				return ""
			}
			val := b[m : m+int(l)]
			b = b[m+int(l):]
			if fieldNum == 1 {
				return string(val)
			}
		case 0: // varint
			_, m := binary.Uvarint(b)
			if m <= 0 {
				return ""
			}
			b = b[m:]
		case 1: // 64-bit
			if len(b) < 8 {
				return ""
			}
			b = b[8:]
		case 5: // 32-bit
			if len(b) < 4 {
				return ""
			}
			b = b[4:]
		default:
			return ""
		}
	}
	return ""
}

func resolveAndCheckHosts(ctx context.Context, host string, blockPrivate bool, strategy string) ([]string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if blockPrivate && isPrivateAddr(ip) {
			return nil, fmt.Errorf("blocked private destination ip: %s", ip)
		}
		return []string{ip.String()}, nil
	}

	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lookupNet := "ip"
	if strategy == "ipv4_only" {
		lookupNet = "ip4"
	}
	ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, lookupNet, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s failed: %w", host, err)
	}

	seen := make(map[netip.Addr]struct{}, len(ips))
	var v4, v6, ordered []string
	for _, ip := range ips {
		ip = ip.Unmap()
		if blockPrivate && isPrivateAddr(ip) {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		s := ip.String()
		ordered = append(ordered, s)
		if ip.Is4() {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}

	var result []string
	switch strategy {
	case "ipv4_only":
		result = v4
	case "prefer_ipv6":
		result = append(v6, v4...)
	case "as_is":
		result = ordered
	default: // prefer_ipv4
		result = append(v4, v6...)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("all resolved IPs for %s are private/blocked or filtered by %s", host, strategy)
	}
	return result, nil
}

func dialTargetWithFallback(ctx context.Context, network string, ips []string, port uint16, timeout time.Duration) (net.Conn, string, error) {
	const maxAttempts = 4
	limit := len(ips)
	if limit > maxAttempts {
		limit = maxAttempts
	}
	portStr := strconv.Itoa(int(port))
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	var lastErr error
	for i := 0; i < limit; i++ {
		addr := net.JoinHostPort(ips[i], portStr)
		c, err := dialer.DialContext(ctx, network, addr)
		if err == nil {
			return c, addr, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, "", lastErr
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isPrivateAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip)
}

func handleVLESSTCP(ctx context.Context, realityConn *reality.Conn, rawConn net.Conn, req *vlessRequest, cfg *RuntimeConfig) error {
	ips, err := resolveAndCheckHosts(ctx, req.Host, cfg.BlockPrivateIP, cfg.DomainStrategy)
	if err != nil {
		return err
	}

	targetConn, _, err := dialTargetWithFallback(ctx, "tcp", ips, req.Port, 8*time.Second)
	if err != nil {
		return fmt.Errorf("dial tcp %s: %w", req.Host, err)
	}
	defer targetConn.Close()

	if tc, ok := targetConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	switch req.Flow {
	case flowVision:
		return relayVision(realityConn, rawConn, targetConn, req.User.UUID)
	case "":
		if _, err := realityConn.Write([]byte{vlessVersion0, 0x00}); err != nil {
			return err
		}
		return relayPlainBidirectional(realityConn, targetConn)
	default:
		return fmt.Errorf("unsupported flow: %q", req.Flow)
	}
}

func relayPlainBidirectional(a, b net.Conn) error {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	wg.Wait()
	return nil
}

func handleVLESSUDP(ctx context.Context, realityConn *reality.Conn, req *vlessRequest, cfg *RuntimeConfig) error {
	ips, err := resolveAndCheckHosts(ctx, req.Host, cfg.BlockPrivateIP, cfg.DomainStrategy)
	if err != nil {
		return err
	}

	udpConn, _, err := dialTargetWithFallback(ctx, "udp", ips, req.Port, 5*time.Second)
	if err != nil {
		return fmt.Errorf("dial udp %s: %w", req.Host, err)
	}
	defer udpConn.Close()

	if _, err := realityConn.Write([]byte{vlessVersion0, 0x00}); err != nil {
		return err
	}

	const udpIdleTimeout = 60 * time.Second
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		defer udpConn.Close()
		var lenBuf [2]byte
		buf := make([]byte, 65535)
		for {
			_ = realityConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			if _, err := io.ReadFull(realityConn, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n == 0 {
				continue
			}
			if _, err := io.ReadFull(realityConn, buf[:n]); err != nil {
				return
			}
			if _, err := udpConn.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		frame := make([]byte, 2+65535)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			n, err := udpConn.Read(frame[2:])
			if err != nil {
				return
			}
			binary.BigEndian.PutUint16(frame[:2], uint16(n))
			if _, err := realityConn.Write(frame[:2+n]); err != nil {
				return
			}
		}
	}()

	wg.Wait()
	return nil
}
