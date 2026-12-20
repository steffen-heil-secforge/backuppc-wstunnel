package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

var (
	backuppcConfDir string
	certDir         string
	listenAddr      string
	localListenAddr string
	defaultPort     int
	upgrader        = websocket.Upgrader{
		ReadBufferSize:  32 * 1024,
		WriteBufferSize: 32 * 1024,
	}
	activeMu sync.Mutex
	active   = make(map[string]context)

	// Regex to parse Perl config: $Conf{RsyncdClientPort} = 64701;
	portRegex = regexp.MustCompile(`\$Conf\{RsyncdClientPort\}\s*=\s*['"]?(\d+)['"]?\s*;`)
	// Full fingerprint on its own Perl comment line (not shown in the web UI):
	//   # TunnelCert:sha256:<64 hex>
	fingerprintLine = regexp.MustCompile(`^\s*#\s*TunnelCert:(sha256:[a-fA-F0-9]{64})\s*$`)
	// $Conf{ClientComment} holds either a short checksum (TunnelCert:<8 hex>,
	// CRC32 of the full fingerprint) or, in the legacy format, the full fingerprint.
	commentRegex      = regexp.MustCompile(`\$Conf\{ClientComment\}\s*=\s*['"](.*?)['"]\s*;`)
	fingerprintInText = regexp.MustCompile(`TunnelCert:(sha256:[a-fA-F0-9]+)`)
	checksumInText    = regexp.MustCompile(`TunnelCert:([a-fA-F0-9]{8})\b`)
)

type context struct {
	cancel chan struct{}
	done   chan struct{} // signaled by DumpPostUserCmd via /done endpoint
}

func main() {
	flag.StringVar(&backuppcConfDir, "backuppc-conf", "/etc/backuppc", "BackupPC configuration directory")
	flag.StringVar(&certDir, "certs", "/etc/backuppc-tunnel", "Certificate directory")
	flag.StringVar(&listenAddr, "listen", ":8443", "Listen address for tunnel (mTLS)")
	flag.StringVar(&localListenAddr, "local-listen", "127.0.0.1:8444", "Listen address for local API (done signal)")
	flag.IntVar(&defaultPort, "default-port", 64700, "Default port if not configured in BackupPC")
	flag.Parse()

	// Load CA for client verification
	caCert, err := os.ReadFile(certDir + "/ca.crt")
	if err != nil {
		log.Fatalf("Failed to read CA cert: %v", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCert) {
		log.Fatal("Failed to parse CA cert")
	}

	// TLS config with mandatory client certs for /tunnel
	tlsConfig := &tls.Config{
		ClientCAs:  caPool,
		ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13,
	}

	// Main server for tunnel connections (mTLS)
	tunnelServer := &http.Server{
		Addr:         listenAddr,
		TLSConfig:    tlsConfig,
		Handler:      http.HandlerFunc(handleTunnel),
		ReadTimeout:  0, // No timeout for long-running tunnels
		WriteTimeout: 0,
	}

	// Local server for done signal (localhost only, no TLS)
	localMux := http.NewServeMux()
	localMux.HandleFunc("/done/", handleDone) // /done/<hostname>
	localServer := &http.Server{
		Addr:    localListenAddr,
		Handler: localMux,
	}

	log.Printf("backuppc-tunnel server starting on %s (tunnel) and %s (local API)", listenAddr, localListenAddr)
	log.Printf("Reading BackupPC config from %s", backuppcConfDir)

	// Start local server in background
	go func() {
		if err := localServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Local server failed: %v", err)
		}
	}()

	// Start main TLS server
	err = tunnelServer.ListenAndServeTLS(
		certDir+"/server.crt",
		certDir+"/server.key",
	)
	if err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

// handleDone is called by BackupPC's DumpPostUserCmd to signal backup completion
func handleDone(w http.ResponseWriter, r *http.Request) {
	// Extract hostname from path: /done/<hostname>
	hostname := strings.TrimPrefix(r.URL.Path, "/done/")
	if hostname == "" {
		http.Error(w, "Missing hostname", http.StatusBadRequest)
		return
	}

	activeMu.Lock()
	ctx, exists := active[hostname]
	activeMu.Unlock()

	if !exists {
		log.Printf("Done signal for '%s' but no active tunnel", hostname)
		http.Error(w, "No active tunnel for host", http.StatusNotFound)
		return
	}

	// Signal the tunnel that backup is complete
	select {
	case <-ctx.done:
		// Already signaled
	default:
		close(ctx.done)
	}

	log.Printf("Received done signal for '%s'", hostname)
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "OK\n")
}

// getClientPort reads the RsyncdClientPort from BackupPC config for a host
func getClientPort(hostname string) (int, error) {
	// First try host-specific config
	hostConf := fmt.Sprintf("%s/%s.pl", backuppcConfDir, hostname)
	if port, err := parsePortFromFile(hostConf); err == nil {
		return port, nil
	}

	// Fall back to main config
	mainConf := fmt.Sprintf("%s/config.pl", backuppcConfDir)
	if port, err := parsePortFromFile(mainConf); err == nil {
		return port, nil
	}

	// Use default
	return defaultPort, nil
}

func parsePortFromFile(filename string) (int, error) {
	file, err := os.Open(filename)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		matches := portRegex.FindStringSubmatch(line)
		if len(matches) == 2 {
			port, err := strconv.Atoi(matches[1])
			if err == nil && port > 0 && port < 65536 {
				return port, nil
			}
		}
	}
	return 0, fmt.Errorf("port not found in %s", filename)
}

// getCertFingerprint reads the expected fingerprint from the BackupPC host config
func getCertFingerprint(hostname string) (string, error) {
	hostConf := fmt.Sprintf("%s/%s.pl", backuppcConfDir, hostname)
	return parseFingerprintFromFile(hostConf)
}

// fingerprintChecksum returns the short checksum shown in ClientComment:
// CRC32 (IEEE) of the full fingerprint text "sha256:<hex>", as 8 lowercase hex digits.
func fingerprintChecksum(fingerprint string) string {
	return fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte(strings.ToLower(fingerprint))))
}

func parseFingerprintFromFile(filename string) (string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return "", err
	}
	return parseFingerprint(string(data), filename)
}

// parseFingerprint finds the expected certificate fingerprint in a host config.
//
// Preferred format: the full fingerprint on a comment line
// "# TunnelCert:sha256:<64 hex>" plus a short checksum "TunnelCert:<8 hex>"
// in $Conf{ClientComment}. The checksum must match the fingerprint.
// Legacy format: the full fingerprint inside $Conf{ClientComment}.
func parseFingerprint(content, filename string) (string, error) {
	var lineFP, legacyFP, checksum string
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()
		if m := fingerprintLine.FindStringSubmatch(line); m != nil {
			fp := strings.ToLower(m[1])
			if lineFP != "" && lineFP != fp {
				return "", fmt.Errorf("%s: more than one '# TunnelCert:' line with different fingerprints", filename)
			}
			lineFP = fp
			continue
		}
		if m := commentRegex.FindStringSubmatch(line); m != nil {
			if fp := fingerprintInText.FindStringSubmatch(m[1]); fp != nil {
				legacyFP = strings.ToLower(fp[1])
			} else if cs := checksumInText.FindStringSubmatch(m[1]); cs != nil {
				checksum = strings.ToLower(cs[1])
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("%s: %v", filename, err)
	}

	if lineFP != "" {
		if legacyFP != "" && legacyFP != lineFP {
			return "", fmt.Errorf("%s: fingerprint in ClientComment differs from the '# TunnelCert:' line", filename)
		}
		want := fingerprintChecksum(lineFP)
		if checksum != "" && checksum != want {
			return "", fmt.Errorf("%s: checksum TunnelCert:%s in ClientComment does not match the '# TunnelCert:' line (expected TunnelCert:%s)", filename, checksum, want)
		}
		if checksum == "" && legacyFP == "" {
			log.Printf("Warning: %s: no TunnelCert:%s in ClientComment", filename, want)
		}
		return lineFP, nil
	}
	if legacyFP != "" {
		return legacyFP, nil
	}
	if checksum != "" {
		return "", fmt.Errorf("%s: ClientComment has TunnelCert:%s but the '# TunnelCert:sha256:...' line is missing", filename, checksum)
	}
	return "", fmt.Errorf("fingerprint not found in %s (add '# TunnelCert:sha256:...' line, see register-client.sh)", filename)
}

// calculateCertFingerprint returns the SHA256 fingerprint of a certificate
func calculateCertFingerprint(cert *x509.Certificate) string {
	hash := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(hash[:])
}

// checkHostExists verifies the host is configured in BackupPC
func checkHostExists(hostname string) bool {
	hostsFile := fmt.Sprintf("%s/hosts", backuppcConfDir)
	file, err := os.Open(hostsFile)
	if err != nil {
		log.Printf("Warning: cannot read hosts file: %v", err)
		return false
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		// hosts file format: hostname\tdhcp\tuser\tmoreUsers
		var host string
		fmt.Sscanf(line, "%s", &host)
		if host == hostname {
			return true
		}
	}
	return false
}

func handleTunnel(w http.ResponseWriter, r *http.Request) {
	// Extract CN from verified client cert
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		log.Printf("Connection without client certificate from %s", r.RemoteAddr)
		http.Error(w, "No client certificate", http.StatusForbidden)
		return
	}
	cn := r.TLS.PeerCertificates[0].Subject.CommonName

	// Check if host exists in BackupPC
	if !checkHostExists(cn) {
		log.Printf("Host '%s' not found in BackupPC hosts file (from %s)", cn, r.RemoteAddr)
		http.Error(w, "Unknown host", http.StatusForbidden)
		return
	}

	// Validate certificate fingerprint
	certFingerprint := calculateCertFingerprint(r.TLS.PeerCertificates[0])
	expectedFingerprint, err := getCertFingerprint(cn)
	if err != nil {
		log.Printf("No valid fingerprint configured for '%s', rejecting (from %s): %v", cn, r.RemoteAddr, err)
		http.Error(w, "Certificate not registered", http.StatusForbidden)
		return
	}
	if certFingerprint != expectedFingerprint {
		log.Printf("Certificate fingerprint mismatch for '%s': got %s, expected %s (from %s)",
			cn, certFingerprint, expectedFingerprint, r.RemoteAddr)
		http.Error(w, "Certificate fingerprint mismatch", http.StatusForbidden)
		return
	}

	// Get port from BackupPC config
	port, err := getClientPort(cn)
	if err != nil {
		log.Printf("Failed to get port for '%s': %v", cn, err)
		http.Error(w, "Configuration error", http.StatusInternalServerError)
		return
	}

	// Check if already connected
	activeMu.Lock()
	if ctx, exists := active[cn]; exists {
		activeMu.Unlock()
		log.Printf("Client '%s' already connected, rejecting new connection", cn)
		_ = ctx
		http.Error(w, "Already connected", http.StatusConflict)
		return
	}
	ctx := context{
		cancel: make(chan struct{}),
		done:   make(chan struct{}),
	}
	active[cn] = ctx
	activeMu.Unlock()

	defer func() {
		activeMu.Lock()
		delete(active, cn)
		activeMu.Unlock()
		log.Printf("Client '%s' disconnected", cn)
	}()

	// Create local listener for BackupPC
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		log.Printf("Failed to bind port %d for '%s': %v", port, cn, err)
		http.Error(w, "Port unavailable", http.StatusInternalServerError)
		return
	}
	defer listener.Close()

	// Upgrade to WebSocket
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade failed for '%s': %v", cn, err)
		return
	}
	defer ws.Close()

	log.Printf("Client '%s' connected from %s (tunnel port %d)", cn, r.RemoteAddr, port)

	// Trigger backup in background
	go triggerBackup(cn)

	// Channels for coordination
	wsData := make(chan connData, 10)
	wsError := make(chan error, 1)
	tunnelDone := make(chan struct{})

	// Setup pong handler to detect dead clients
	// Read deadline is set; if no pong received within deadline, read fails
	const pongTimeout = 30 * time.Second
	ws.SetReadDeadline(time.Now().Add(pongTimeout))
	ws.SetPongHandler(func(string) error {
		ws.SetReadDeadline(time.Now().Add(pongTimeout))
		return nil
	})

	// Single WebSocket reader goroutine - runs for entire tunnel lifetime
	go func() {
		defer close(wsData)
		for {
			select {
			case <-tunnelDone:
				return
			default:
			}
			msgType, data, err := ws.ReadMessage()
			if err != nil {
				select {
				case wsError <- err:
				default:
				}
				return
			}
			// Reset read deadline on any message
			ws.SetReadDeadline(time.Now().Add(pongTimeout))
			if msgType == websocket.CloseMessage {
				select {
				case wsError <- nil:
				default:
				}
				return
			}
			if msgType == websocket.BinaryMessage {
				// Parse connection ID prefix byte
				if len(data) < 1 {
					log.Printf("Received empty binary message from '%s'", cn)
					continue
				}
				var cd connData
				if data[0] == connIDCloseMarker {
					// Close message: [255][connID]
					if len(data) < 2 {
						log.Printf("Malformed close message from '%s'", cn)
						continue
					}
					cd = connData{
						connID:  data[1],
						isClose: true,
					}
				} else {
					// Data message: [connID][data...]
					cd = connData{
						connID: data[0],
						data:   data[1:],
					}
				}
				select {
				case wsData <- cd:
				case <-tunnelDone:
					return
				}
			}
		}
	}()

	defer close(tunnelDone)

	// Accept BackupPC connections until done signal or idle timeout
	idleTimeout := 30 * time.Second
	lastActivity := time.Now()
	connectionCount := 0
	doneReceived := false

	for {
		select {
		case <-ctx.cancel:
			log.Printf("Tunnel cancelled for '%s'", cn)
			return
		case <-ctx.done:
			doneReceived = true
			log.Printf("Done signal received for '%s' after %d connections", cn, connectionCount)
			goto finished
		case err := <-wsError:
			if err != nil && !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				log.Printf("WebSocket error for '%s': %v", cn, err)
			}
			log.Printf("WebSocket closed for '%s'", cn)
			return
		default:
		}

		// Check idle timeout (only after at least one connection was handled)
		if connectionCount > 0 && time.Since(lastActivity) > idleTimeout {
			log.Printf("WARNING: Idle timeout for '%s' after %d connections (no done signal received!)", cn, connectionCount)
			break
		}

		// Accept BackupPC TCP connection
		deadline := time.Second
		if connectionCount == 0 && time.Since(lastActivity) < 2*time.Minute {
			// Still waiting for first connection
		} else if connectionCount == 0 {
			log.Printf("Timeout waiting for BackupPC to connect for '%s'", cn)
			ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "timeout"))
			return
		}

		listener.(*net.TCPListener).SetDeadline(time.Now().Add(deadline))
		conn, err := listener.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if err := ws.WriteMessage(websocket.PingMessage, nil); err != nil {
					log.Printf("Client '%s' disconnected while waiting: %v", cn, err)
					return
				}
				continue
			}
			log.Printf("Accept error for '%s': %v", cn, err)
			return
		}

		// Handle this BackupPC connection
		connID := byte(connectionCount % 255) // Connection ID 0-254 (255 is reserved for close marker)
		connectionCount++
		log.Printf("BackupPC connection #%d (ID %d) for '%s'", connectionCount, connID, cn)
		ok := handleBackupPCConnectionWithChannel(ws, conn, cn, connID, wsData, wsError)
		lastActivity = time.Now()
		log.Printf("BackupPC connection #%d completed for '%s'", connectionCount, cn)
		if !ok {
			log.Printf("Error during connection #%d for '%s', stopping tunnel", connectionCount, cn)
			return
		}
	}

finished:
	if doneReceived {
		log.Printf("Backup completed for '%s' (%d shares), closing tunnel", cn, connectionCount)
		ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "backup complete"))
	} else {
		log.Printf("ERROR: Backup for '%s' ended by idle timeout without done signal - DumpPostUserCmd may not be configured!", cn)
		ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseAbnormalClosure, "idle timeout without done signal"))
	}
}

// connData represents data received from WebSocket with connection ID
// Data messages: [connID 0-254][data...]
// Close messages: [255][connID] (2 bytes total)
type connData struct {
	connID  byte
	isClose bool
	data    []byte
}

const connIDCloseMarker = 255 // First byte 255 indicates close signal

// handleBackupPCConnectionWithChannel handles a single BackupPC TCP connection
// using data from the shared WebSocket reader channel.
// Returns true if connection completed normally (TCP closed),
// false if WebSocket error occurred (should stop accepting new connections)
func handleBackupPCConnectionWithChannel(ws *websocket.Conn, tcp net.Conn, cn string, connID byte, wsData <-chan connData, wsError <-chan error) (ok bool) {
	defer tcp.Close()

	tcpDone := make(chan struct{})
	var wsMu sync.Mutex // Protect WebSocket writes

	// TCP -> WebSocket (BackupPC sending data to client)
	// Prefix each message with connection ID byte
	go func() {
		defer close(tcpDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := tcp.Read(buf)
			if err != nil {
				if err != io.EOF {
					log.Printf("TCP read error for '%s': %v", cn, err)
				}
				// Send close signal to client: [255][connID]
				closeMsg := []byte{connIDCloseMarker, connID}
				wsMu.Lock()
				ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
				ws.WriteMessage(websocket.BinaryMessage, closeMsg)
				wsMu.Unlock()
				return
			}
			// Prepend connection ID byte
			msg := make([]byte, n+1)
			msg[0] = connID
			copy(msg[1:], buf[:n])
			wsMu.Lock()
			ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if err := ws.WriteMessage(websocket.BinaryMessage, msg); err != nil {
				wsMu.Unlock()
				log.Printf("WebSocket write error for '%s': %v", cn, err)
				return
			}
			wsMu.Unlock()
		}
	}()

	// WebSocket -> TCP: receive from channel and forward to TCP
	for {
		select {
		case <-tcpDone:
			// TCP closed - BackupPC finished this share
			if tcpConn, ok := tcp.(*net.TCPConn); ok {
				tcpConn.CloseWrite()
			}
			log.Printf("BackupPC connection closed for '%s'", cn)
			return true

		case cd, ok := <-wsData:
			if !ok {
				// Channel closed - WebSocket reader exited
				log.Printf("WebSocket channel closed for '%s'", cn)
				return false
			}
			// Only process data for our connection ID
			if cd.connID != connID {
				// Data for different connection - shouldn't happen in sequential mode
				log.Printf("Received data for connection %d but handling %d for '%s'", cd.connID, connID, cn)
				continue
			}
			// Handle close signal from client
			if cd.isClose {
				log.Printf("Received close signal for connection %d from '%s'", connID, cn)
				return true
			}
			tcp.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := tcp.Write(cd.data); err != nil {
				log.Printf("TCP write error for '%s': %v", cn, err)
				return true // TCP error, but WebSocket is fine - can continue with next connection
			}

		case err := <-wsError:
			// WebSocket error from reader goroutine
			if err != nil && !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				log.Printf("WebSocket error for '%s': %v", cn, err)
			}
			return false
		}
	}
}

func triggerBackup(hostname string) {
	// Small delay to ensure tunnel is fully established
	time.Sleep(500 * time.Millisecond)

	log.Printf("Triggering backup for '%s'", hostname)
	cmd := exec.Command(
		"sudo", "-u", "backuppc",
		"/usr/share/backuppc/bin/BackupPC_serverMesg",
		"backup", hostname, hostname, "backuppc", "1",
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		log.Printf("Failed to trigger backup for '%s': %v\nOutput: %s", hostname, err, output)
	} else {
		log.Printf("Backup triggered for '%s': %s", hostname, output)
	}
}
