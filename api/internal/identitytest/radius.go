package identitytest

// The RADIUS rig (geekdojo/geekdojo-brain#1041): the pinned FreeRADIUS
// server, FreeRADIUSImage, in its stock state on a docker network of its
// own, with radclient (from the same image) and eapol_test (built from the
// pinned wpa_supplicant by scripts/install-radius.sh) to probe it. Network
// sign-in's CI cases, CI-R1 to CI-R12 (radius.md §14), run against it.
//
// The stock server knows one client, 127.0.0.1 with the secret testing123
// (raddb/clients.conf), so every probe from anywhere else is ignored: the
// server logs "Ignoring request to … from unknown client <addr> port …" and
// sends nothing. ProveDelivery is the control that shows a probe from each
// source the cases use really reaches the server and is ignored there, so a
// case's "no reply" is the server's own refusal, not a broken test path.
//
// Each answer is a named line a tool printed, never a duration the harness
// chose: radclient's "No reply from server" after its own -t, and
// eapol_test's "EAPOL test timed out" after its own -t. radiusCallBound only
// marks a call that ran far outside those bounds (ARCH-FACTS).
//
// Tests import it; nothing in a shipped binary does.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
)

// FreeRADIUSImage is the RADIUS server image: the freeradius entry of the
// embedded mesh-images.json, the same pin the product's converger runs and
// the OS build bakes (geekdojo/geekdojo-brain#1042), digest-addressed so
// docker verifies what it pulls. radclient ships in it, at /opt/bin/radclient,
// so the digest pins that tool too. "" when the build carries no entry;
// Package.Radius then fails naming it.
var FreeRADIUSImage, _ = mesh.BakedImageRef("freeradius")

const (
	// radiusLabelKey labels the rig's network and every container it runs,
	// with the run's random suffix as the value, so teardown finds and
	// proves the removal of everything one run made.
	radiusLabelKey = "rasputin-identitytest-radius"
	// radiusReadyLine is the line radiusd logs once it listens
	// (radiusd -f -l stdout; the stock radiusd.conf logs to a file, so
	// without -l stdout docker logs would stay empty).
	radiusReadyLine = "Ready to process requests"
	// radclientPath is radclient in the image. The entrypoint puts /opt/bin
	// on PATH only for what it runs; docker exec does not go through it.
	radclientPath = "/opt/bin/radclient"
	// StockLoopbackSecret is the stock clients.conf's secret for its one
	// client, 127.0.0.1. It is synthetic test data.
	StockLoopbackSecret = "testing123"
	// radsecSecret is RadSec's fixed shared secret (RFC 6614), eapol_test's
	// default for -X TLS.
	radsecSecret = "radsec"

	// radiusToolTimeout is radclient's -t and eapol_test's -t, in seconds:
	// each tool prints its own no-answer verdict after it. 5 s is above
	// FreeRADIUS's own 4 s rlm_rest timeout (radius.md §4), so CI-R3's later
	// no-reply verdict means the server gave up, not the tool.
	radiusToolTimeout = 5
	// radiusCallBound bounds one tool call: above radiusToolTimeout, so the
	// tool always prints its own verdict first, and reached only by a call
	// performing well outside normal bounds (ARCH-FACTS).
	radiusCallBound = 15 * time.Second
)

// radclientFlags: -x prints the "No reply from server" verdict (an RDEBUG,
// radclient.c:1049), -t is the wait for an answer and -r 1 sends once.
var radclientFlags = []string{"-x", "-t", strconv.Itoa(radiusToolTimeout), "-r", "1"}

// The verdicts a probe can end in other than an answer. Each is returned
// only on the one named line that says it, with the tool's output wrapped
// in; any other output is an unclassified error that matches none.
var (
	// ErrNoReply is radclient's "No reply from server for ID …" with a
	// non-zero exit.
	ErrNoReply = errors.New("no reply from the RADIUS server")
	// ErrEapolTimedOut is eapol_test's "EAPOL test timed out"
	// (eapol_test.c:731).
	ErrEapolTimedOut = errors.New("eapol_test timed out with no answer")
	// ErrRadSecFailed is the RadSec (RADIUS over TLS) connection to the
	// published 2083 closed or refused before the server sent any TLS
	// record: a server with no RadSec listener. See radsecClosedLines.
	ErrRadSecFailed = errors.New("the RadSec connection was closed or refused before any server TLS record")
)

// RadiusReply is the answer radclient received.
type RadiusReply int

const (
	// AccessAccept is "Received Access-Accept".
	AccessAccept RadiusReply = iota + 1
	// AccessReject is "Received Access-Reject".
	AccessReject
	// AccountingResponse is "Received Accounting-Response".
	AccountingResponse
)

// EapolVerdict is eapol_test's final line when it got an answer.
type EapolVerdict int

const (
	// EapolSuccess is "SUCCESS" with a zero exit.
	EapolSuccess EapolVerdict = iota + 1
	// EapolFailure is "FAILURE" with neither a timeout nor a RadSec line.
	EapolFailure
)

// RadiusRequest is one radclient request.
type RadiusRequest struct {
	// Code is radclient's command: auth, acct, status, coa or disconnect.
	Code string
	// Port is the server port; 0 is 1812.
	Port int
	// Secret is the shared secret. Every secret here is synthetic.
	Secret string
	// Attrs are the request's attributes, one "Name = value" each.
	Attrs []string
}

// EapolRun is one eapol_test run.
type EapolRun struct {
	// Conf is the configuration file's text: a network={…} block.
	Conf string
	// Secret is the shared secret for RADIUS over UDP; "" is eapol_test's
	// default. RadSec always uses radsecSecret.
	Secret string
	// RadSec runs RADIUS over TLS (-X TLS) to the published 2083, with a
	// client certificate the rig mints from tlsca.
	RadSec bool
}

// RadiusRig is one running FreeRADIUS server and the tools that probe it.
// Package.Radius starts it once per test package, and Package.Run closes it
// with proof. Its methods are safe for concurrent use.
type RadiusRig struct {
	cfg    Config
	docker docker
	log    *slog.Logger
	name   string // the network's and the server container's name
	label  string // radiusLabelKey=<suffix>
	root   string // the eapol_test configuration files and the RadSec client files

	// Recorded as each is made, before any later error, so teardown removes
	// what a failed start left.
	networkID   string
	containerID string

	serverIP net.IP
	subnet   *net.IPNet
	gateway  net.IP
	udpPort  int // the host's 127.0.0.1 port for 1812/udp
	tlsPort  int // the host's 127.0.0.1 port for 2083/tcp

	// bridge is how the rendered server reaches the api; nil renders it
	// with a key registered nowhere (radius_rendered.go).
	bridge *renderedBridge

	confs atomic.Int64

	radsecOnce  sync.Once
	radsec      radsecFiles
	radsecErr   error
	deliverOnce sync.Once
	deliverErr  error
	// rendered is the product's own converged server (radius_rendered.go).
	rendered  renderedState
	closeOnce sync.Once
	closeErr  error
}

// radsecFiles are eapol_test's -j, -J and -k for RadSec.
type radsecFiles struct{ ca, cert, key string }

// newRadiusRig names a rig and makes its root; it starts nothing.
func newRadiusRig(cfg Config) (*RadiusRig, error) {
	suffix, err := randomHex(cfg.Rand, 6)
	if err != nil {
		return nil, fmt.Errorf("identitytest: RADIUS rig name: %w", err)
	}
	root, err := os.MkdirTemp(cfg.TempParent, "radius-")
	if err != nil {
		return nil, fmt.Errorf("identitytest: RADIUS rig root: %w", err)
	}
	return &RadiusRig{
		cfg: cfg, docker: docker{bin: cfg.DockerBin, run: cfg.Run}, log: cfg.Logger,
		name: "rasputin-identitytest-radius-" + suffix, label: radiusLabelKey + "=" + suffix,
		root: root,
	}, nil
}

// startRadiusRig makes a rig and starts it. The rig is returned with the
// error too, whenever it exists, so the caller can tear down what it made.
func startRadiusRig(ctx context.Context, cfg Config) (*RadiusRig, error) {
	r, err := newRadiusRig(cfg)
	if err != nil {
		return nil, err
	}
	return r, r.start(ctx)
}

// start creates the labelled network, runs the server on it with 1812/udp
// and 2083/tcp published on 127.0.0.1, and returns once the server logs
// radiusReadyLine. A container that stops running ends the wait at once;
// otherwise only ctx can end it.
func (r *RadiusRig) start(ctx context.Context) error {
	out, err := r.cfg.Run(ctx, r.cfg.DockerBin, "network", "create", "--label", r.label, r.name)
	if err != nil {
		return fmt.Errorf("identitytest: create the RADIUS network: %w", err)
	}
	r.networkID = lastLine(out)
	id, err := r.docker.runDetached(ctx, "--name", r.name, "--label", r.label, "--network", r.name,
		"-p", "127.0.0.1::1812/udp", "-p", "127.0.0.1::2083/tcp",
		FreeRADIUSImage, "radiusd", "-f", "-l", "stdout")
	if err != nil {
		return fmt.Errorf("identitytest: start the RADIUS server: %w", err)
	}
	r.containerID = id
	if err := r.awaitReady(ctx); err != nil {
		return err
	}
	if r.udpPort, err = r.docker.loopbackPort(ctx, id, "1812/udp"); err != nil {
		return fmt.Errorf("identitytest: RADIUS server port: %w", err)
	}
	if r.tlsPort, err = r.docker.loopbackPort(ctx, id, "2083/tcp"); err != nil {
		return fmt.Errorf("identitytest: RADIUS server RadSec port: %w", err)
	}
	if err := r.inspectNetwork(ctx); err != nil {
		return err
	}
	r.log.Info("RADIUS server started", "container", id, "image", FreeRADIUSImage,
		"addr", "127.0.0.1:"+strconv.Itoa(r.udpPort), "server", r.serverIP.String(),
		"subnet", r.subnet.String(), "gateway", r.gateway.String())
	return nil
}

// awaitReady waits for radiusReadyLine in docker logs.
func (r *RadiusRig) awaitReady(ctx context.Context) error {
	id := r.containerID
	err := proctest.Await(ctx, nil, func(ctx context.Context) (bool, string, error) {
		logs, err := r.Logs(ctx)
		if err == nil && bytes.Contains(logs, []byte(radiusReadyLine)) {
			return true, radiusReadyLine, nil
		}
		status := "last line: " + lastLine(logs)
		out, ierr := r.cfg.Run(ctx, r.cfg.DockerBin, "inspect", "--format", "{{.State.Running}}", id)
		if ierr == nil && strings.TrimSpace(string(out)) != "true" {
			return false, status, &proctest.Final{Err: fmt.Errorf("container %s is not running (%s)", id, status)}
		}
		return false, status, err
	}, func(last string) {
		r.log.Debug("RADIUS server not ready yet", "container", id, "logs", last)
	})
	var notReady *proctest.NotReadyError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &notReady):
		return fmt.Errorf("identitytest: RADIUS server not ready when ctx ended (%s): %w", notReady.Last, notReady.Err)
	default:
		return fmt.Errorf("identitytest: RADIUS server: %w", err)
	}
}

// inspectNetwork reads the network's IPv4 subnet and gateway, and the
// server's address on it, from docker.
func (r *RadiusRig) inspectNetwork(ctx context.Context) error {
	out, err := r.cfg.Run(ctx, r.cfg.DockerBin, "network", "inspect", "--format", "{{json .IPAM.Config}}", r.name)
	if err != nil {
		return fmt.Errorf("identitytest: inspect the RADIUS network: %w", err)
	}
	var ipam []struct{ Subnet, Gateway string }
	if err := json.Unmarshal(bytes.TrimSpace(out), &ipam); err != nil {
		return fmt.Errorf("identitytest: the RADIUS network's IPAM config %q: %w", strings.TrimSpace(string(out)), err)
	}
	for _, c := range ipam {
		_, subnet, err := net.ParseCIDR(c.Subnet)
		gw := net.ParseIP(c.Gateway)
		if err == nil && subnet.IP.To4() != nil && gw != nil && subnet.Contains(gw) {
			r.subnet, r.gateway = subnet, gw
			break
		}
	}
	if r.subnet == nil {
		return fmt.Errorf("identitytest: the RADIUS network has no IPv4 subnet with a gateway: %q", strings.TrimSpace(string(out)))
	}
	out, err = r.cfg.Run(ctx, r.cfg.DockerBin, "inspect", "--format", "{{json .NetworkSettings.Networks}}", r.containerID)
	if err != nil {
		return fmt.Errorf("identitytest: inspect the RADIUS server: %w", err)
	}
	var nets map[string]struct{ IPAddress string }
	if err := json.Unmarshal(bytes.TrimSpace(out), &nets); err != nil {
		return fmt.Errorf("identitytest: the RADIUS server's networks %q: %w", strings.TrimSpace(string(out)), err)
	}
	ip := net.ParseIP(nets[r.name].IPAddress)
	if ip == nil || !r.subnet.Contains(ip) {
		return fmt.Errorf("identitytest: the RADIUS server has no address in %s: %q", r.subnet, strings.TrimSpace(string(out)))
	}
	r.serverIP = ip
	return nil
}

// Logs is the server's output so far: docker logs.
func (r *RadiusRig) Logs(ctx context.Context) ([]byte, error) {
	return r.cfg.Run(ctx, r.cfg.DockerBin, "logs", r.containerID)
}

// radclientScript is the one shell script every radclient call runs, with any
// extra flags after radclientFlags. It feeds the attributes, its arguments
// after the server, the command and the secret, to radclient on stdin, so
// nothing is quoted by hand. The pipeline's status is radclient's.
//
// It holds the attributes, and so the request, until the clock has just
// ticked to a new second, because of a bug in radclient 3.2.11 (the image's;
// 3.2.10 had the same code). radclient.c:1007 stamps the send in whole
// seconds, :1861 sets the deadline to timestamp + timeout * (retries -
// tries), which with -r 1 is the timestamp itself, and :1923 stops waiting
// once that is before now. So a send just before a tick is given up at the
// tick: no reply is read, no verdict is printed and the exit is 0. No flag
// avoids it with one send. The clock is the container's own date, the one
// radclient reads; the sleep only paces the check for the tick.
func radclientScript(extra ...string) string {
	flags := append(append([]string{}, radclientFlags...), extra...)
	return `server="$1" code="$2" secret="$3"; shift 3; ` +
		`{ s=$(date +%s); while [ "$(date +%s)" = "$s" ]; do sleep 0.01; done; printf '%s\n' "$@"; } | ` +
		radclientPath + " " + strings.Join(flags, " ") + ` "$server" "$code" "$secret"`
}

func radclientArgs(host string, req RadiusRequest) []string {
	port := req.Port
	if port == 0 {
		port = 1812
	}
	return append([]string{"sh", "-c", radclientScript(), "sh", net.JoinHostPort(host, strconv.Itoa(port)), req.Code, req.Secret}, req.Attrs...)
}

// Radclient sends req to the server from a sibling container on the rig's
// network, a source the stock server does not know.
func (r *RadiusRig) Radclient(ctx context.Context, req RadiusRequest) (RadiusReply, error) {
	ctx, cancel := context.WithTimeout(ctx, radiusCallBound)
	defer cancel()
	args := append([]string{"run", "--rm", "--label", r.label, "--network", r.name, FreeRADIUSImage},
		radclientArgs(r.serverIP.String(), req)...)
	out, err := r.cfg.Run(ctx, r.cfg.DockerBin, args...)
	return classifyRadclient(out, err)
}

// RadclientLoopback sends req from inside the server's own container, from
// 127.0.0.1: the one client the stock server knows.
func (r *RadiusRig) RadclientLoopback(ctx context.Context, req RadiusRequest) (RadiusReply, error) {
	ctx, cancel := context.WithTimeout(ctx, radiusCallBound)
	defer cancel()
	out, err := r.docker.exec(ctx, r.containerID, radclientArgs("127.0.0.1", req)...)
	return classifyRadclient(out, err)
}

const (
	radclientAccept  = "Received Access-Accept"
	radclientReject  = "Received Access-Reject"
	radclientAcctRsp = "Received Accounting-Response"
	radclientNoReply = "No reply from server for ID"
)

// classifyRadclient reads radclient's output: an Access-Accept,
// Access-Reject or Accounting-Response line is the answer; the no-reply line with a non-zero exit
// is ErrNoReply; anything else is an unclassified error carrying the output.
func classifyRadclient(out []byte, runErr error) (RadiusReply, error) {
	text := strings.TrimSpace(string(out))
	switch {
	case strings.Contains(text, radclientAccept):
		return AccessAccept, nil
	case strings.Contains(text, radclientReject):
		return AccessReject, nil
	case strings.Contains(text, radclientAcctRsp):
		return AccountingResponse, nil
	case strings.Contains(text, radclientNoReply) && runErr != nil:
		return 0, fmt.Errorf("%w: %s", ErrNoReply, text)
	default:
		return 0, fmt.Errorf("identitytest: radclient gave no answer it names (exit: %v): %s", runErr, text)
	}
}

// EapolTest runs eapol_test on the host against the server's published
// port: 1812/udp, or 2083/tcp for RadSec. A UDP request reaches the server
// through docker's port proxy, from the network's gateway.
func (r *RadiusRig) EapolTest(ctx context.Context, run EapolRun) (EapolVerdict, error) {
	conf := filepath.Join(r.root, "eapol-"+strconv.FormatInt(r.confs.Add(1), 10)+".conf")
	if err := os.WriteFile(conf, []byte(run.Conf), 0o600); err != nil {
		return 0, fmt.Errorf("identitytest: eapol_test configuration: %w", err)
	}
	args := []string{"-c", conf, "-a", "127.0.0.1", "-t", strconv.Itoa(radiusToolTimeout)}
	if run.RadSec {
		files, err := r.radsecClientFiles()
		if err != nil {
			return 0, err
		}
		args = append(args, "-X", "TLS", "-p", strconv.Itoa(r.tlsPort), "-s", radsecSecret,
			"-j", files.ca, "-J", files.cert, "-k", files.key)
	} else {
		args = append(args, "-p", strconv.Itoa(r.udpPort))
		if run.Secret != "" {
			args = append(args, "-s", run.Secret)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, radiusCallBound)
	defer cancel()
	out, err := r.cfg.Run(ctx, r.cfg.EapolTestPath, args...)
	return classifyEapol(out, err)
}

// EapolVersion is eapol_test -v's output.
func (r *RadiusRig) EapolVersion(ctx context.Context) (string, error) {
	out, err := r.cfg.Run(ctx, r.cfg.EapolTestPath, "-v")
	if err != nil {
		return "", fmt.Errorf("identitytest: eapol_test -v: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// radsecClientFiles mints, once, a test CA and a client leaf for RadSec.
func (r *RadiusRig) radsecClientFiles() (radsecFiles, error) {
	r.radsecOnce.Do(func() {
		dir := filepath.Join(r.root, "radsec-ca")
		ca, err := tlsca.Ensure(caConfig(), dir, "identitytest",
			tlsca.Deps{Now: r.cfg.Now, Rand: r.cfg.Rand, Log: r.cfg.Logger})
		if err != nil {
			r.radsecErr = fmt.Errorf("identitytest: RadSec test CA: %w", err)
			return
		}
		leaf, err := ca.MintLeafToDisk(filepath.Join(r.root, "radsec-client"), tlsca.LeafSpec{
			Usage: tlsca.UsageClient, CommonName: "identitytest-radsec",
		})
		if err != nil {
			r.radsecErr = fmt.Errorf("identitytest: RadSec client leaf: %w", err)
			return
		}
		r.radsec = radsecFiles{ca: filepath.Join(dir, caCertFile), cert: leaf.CertPath, key: leaf.KeyPath}
	})
	return r.radsec, r.radsecErr
}

// The eapol_test lines the classifier names, from wpa_supplicant 2.12.2.
const (
	eapolTimedOut = "EAPOL test timed out" // eapol_test.c:731
	eapolSuccess  = "SUCCESS"
	eapolFailure  = "FAILURE"
	// eapolTLSRecord is logged for each TLS record the server sends
	// (radius_client.c:1003): a RadSec line after one is not "before any
	// server TLS record".
	eapolTLSRecord = "bytes of received TLS handshake message"
)

// eapolUnclassified are lines that never end in a sentinel, whatever
// follows them: a local TLS failure, a build without RADIUS over TLS, a
// bad configuration and the usage text.
var eapolUnclassified = []string{
	// radius_client.c:1025 and :1405. With no RadSec listener the server
	// sends no TLS record, so :1025 cannot occur, and :1405 is a failed
	// first ClientHello: a broken client setup, not the server's refusal
	// (F-1041-10).
	"RADIUS: TLS handshake failed",
	"RADIUS: TLS not supported", // radius_client.c:1564, built without CONFIG_RADIUS_TLS
	"Failed to parse configuration file",
	"usage:",
}

// radsecClosedLines are the lines radius_client.c prints when the peer
// closes the TCP connection to the RadSec port before sending any TLS
// record, which is what a server with no RadSec listener does behind
// docker's port proxy: the proxy accepts the connection, cannot reach the
// container's 2083, and closes it (F-1041-10).
//
// Observed in CI (geekdojo/rasputin-control-plane#670, backend job
// 156377001635, 2026-12-20): eapol_test sent its 1501-byte ClientHello,
// then printed "RADIUS: No TCP data available" and "RADIUS: Closing TCP
// connection", once for each of its two connection attempts, and then
// "EAPOL test timed out" and "FAILURE". A close that finds the ClientHello
// still unread is a reset instead, so the reset line counts too.
var radsecClosedLines = []string{
	"RADIUS: No TCP data available",             // :1161, recvmsg returned 0: the peer closed (observed)
	"recvmsg[RADIUS]: Connection reset by peer", // :1157, the same close arriving as a reset
}

// classifyEapol reads eapol_test's output, in this order: an unclassified
// line wins; then a RadSec closed-or-refused line, with no server TLS
// record before it, is ErrRadSecFailed; then the timeout line is
// ErrEapolTimedOut; then a lone "SUCCESS" with a zero exit, or a lone
// "FAILURE", is the verdict. Both sentinel outputs also end in "FAILURE",
// which is why they come first. Anything else is an unclassified error
// carrying the output.
func classifyEapol(out []byte, runErr error) (EapolVerdict, error) {
	text := strings.TrimSpace(string(out))
	lines := strings.Split(text, "\n")
	unclassified := func() error {
		return fmt.Errorf("identitytest: eapol_test gave no answer it names (exit: %v): %s", runErr, text)
	}
	for _, line := range lines {
		for _, u := range eapolUnclassified {
			if strings.Contains(line, u) {
				return 0, unclassified()
			}
		}
	}
	for _, line := range lines {
		if strings.Contains(line, eapolTLSRecord) {
			break
		}
		for _, c := range radsecClosedLines {
			if strings.Contains(line, c) {
				return 0, fmt.Errorf("%w (%q): %s", ErrRadSecFailed, strings.TrimSpace(line), text)
			}
		}
	}
	verdict := EapolVerdict(0)
	for _, line := range lines {
		switch strings.TrimSpace(line) {
		case eapolTimedOut:
			return 0, fmt.Errorf("%w: %s", ErrEapolTimedOut, text)
		case eapolSuccess:
			if runErr == nil {
				verdict = EapolSuccess
			}
		case eapolFailure:
			verdict = EapolFailure
		}
	}
	if verdict == 0 {
		return 0, unclassified()
	}
	return verdict, nil
}

// The delivery control's probes. The secret is synthetic.
var (
	deliveryRadclientProbe = RadiusRequest{Code: "auth", Secret: "identitytest-probe-secret", Attrs: []string{
		`User-Name = "identitytest-delivery-probe"`, `User-Password = "identitytest-probe-password"`,
	}}
	deliveryEapolProbe = EapolRun{Secret: "identitytest-probe-secret", Conf: `network={
	key_mgmt=WPA-EAP
	eap=TTLS
	identity="identitytest-delivery-probe"
	password="identitytest-probe-password"
	phase2="auth=PAP"
}
`}
)

// unknownClientLine is FreeRADIUS's line for a request from a source it
// does not know (src/main/listen.c:168 at release_3_2_10).
var unknownClientLine = regexp.MustCompile(`Ignoring request to .* from unknown client (\S+) port \d+`)

// ProveDelivery is the control behind every "no reply" verdict. It sends
// one radclient probe from a sibling container, which must give
// ErrNoReply, and only after that returns, one eapol_test probe from the
// host through the published 1812, which must give ErrEapolTimedOut. The
// server's log must then hold its unknown-client line for each source: an
// address in the rig network's subnet other than the server's and the
// gateway's (the sibling), and the gateway (docker's port proxy, the host
// probe's source).
//
// The line is rate-limited to one a second (listen.c:157-164). The second
// probe starts only after the first's -t verdict, and nothing else reaches
// the server from an unknown source before this control, so neither line
// is dropped.
//
// It runs once; every later call returns the first result.
func (r *RadiusRig) ProveDelivery(ctx context.Context) error {
	r.deliverOnce.Do(func() { r.deliverErr = r.proveDelivery(ctx) })
	return r.deliverErr
}

func (r *RadiusRig) proveDelivery(ctx context.Context) error {
	if _, err := r.Radclient(ctx, deliveryRadclientProbe); !errors.Is(err, ErrNoReply) {
		return fmt.Errorf("identitytest: delivery control: the sibling container's radclient probe gave %v, not no reply", err)
	}
	if _, err := r.EapolTest(ctx, deliveryEapolProbe); !errors.Is(err, ErrEapolTimedOut) {
		return fmt.Errorf("identitytest: delivery control: the host's eapol_test probe gave %v, not a timeout", err)
	}
	logs, err := r.Logs(ctx)
	if err != nil {
		return fmt.Errorf("identitytest: delivery control: the server's log: %w", err)
	}
	var sibling, host string
	for _, m := range unknownClientLine.FindAllSubmatch(logs, -1) {
		ip := net.ParseIP(string(m[1]))
		switch {
		case ip == nil:
		case ip.Equal(r.gateway):
			host = string(m[0])
		case r.subnet.Contains(ip) && !ip.Equal(r.serverIP):
			sibling = string(m[0])
		}
	}
	var errs []error
	if sibling == "" {
		errs = append(errs, fmt.Errorf("identitytest: delivery control: the server logged no unknown-client line from the sibling container (an address in %s other than the server's %s and the gateway's %s)", r.subnet, r.serverIP, r.gateway))
	}
	if host == "" {
		errs = append(errs, fmt.Errorf("identitytest: delivery control: the server logged no unknown-client line from the host (the network gateway %s)", r.gateway))
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w; the server's log: %s", errors.Join(errs...), strings.TrimSpace(string(logs)))
	}
	r.log.Info("RADIUS delivery control passed", "sibling", sibling, "host", host)
	return nil
}

// Close removes every container and network carrying the run's label, and
// the rig's root, then proves it: an error names whatever is still there.
// Close is idempotent.
func (r *RadiusRig) Close(ctx context.Context) error {
	r.closeOnce.Do(func() { r.closeErr = r.teardown(ctx) })
	return r.closeErr
}

func (r *RadiusRig) teardown(ctx context.Context) error {
	// The rendered server first: its files are under r.root.
	errs := r.closeRendered(ctx)
	containers, err := r.labelled(ctx, "ps", "-aq", "--no-trunc")
	if err != nil {
		errs = append(errs, fmt.Errorf("identitytest: list the RADIUS rig's containers: %w", err))
	}
	if r.containerID != "" && !containsString(containers, r.containerID) {
		containers = append(containers, r.containerID)
	}
	for _, id := range containers {
		if err := r.docker.rm(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("identitytest: remove RADIUS container %s: %w", id, err))
		}
	}
	networks, err := r.labelled(ctx, "network", "ls", "-q", "--no-trunc")
	if err != nil {
		errs = append(errs, fmt.Errorf("identitytest: list the RADIUS rig's networks: %w", err))
	}
	if r.networkID != "" && !containsString(networks, r.networkID) {
		networks = append(networks, r.networkID)
	}
	for _, id := range networks {
		if _, err := r.cfg.Run(ctx, r.cfg.DockerBin, "network", "rm", id); err != nil {
			errs = append(errs, fmt.Errorf("identitytest: remove RADIUS network %s: %w", id, err))
		}
	}
	if err := os.RemoveAll(r.root); err != nil {
		errs = append(errs, fmt.Errorf("identitytest: remove %s: %w", r.root, err))
	}
	return errors.Join(append(errs, r.prove(ctx)...)...)
}

// prove checks that nothing labelled for this run, and not the root, is
// left.
func (r *RadiusRig) prove(ctx context.Context) []error {
	var errs []error
	if left, err := r.labelled(ctx, "ps", "-aq", "--no-trunc"); err != nil {
		errs = append(errs, fmt.Errorf("identitytest: cannot show teardown removed the RADIUS rig's containers: %w", err))
	} else {
		for _, id := range left {
			errs = append(errs, fmt.Errorf("identitytest: teardown left RADIUS container %s behind", id))
		}
	}
	if left, err := r.labelled(ctx, "network", "ls", "-q", "--no-trunc"); err != nil {
		errs = append(errs, fmt.Errorf("identitytest: cannot show teardown removed the RADIUS rig's network: %w", err))
	} else {
		for _, id := range left {
			errs = append(errs, fmt.Errorf("identitytest: teardown left RADIUS network %s behind", id))
		}
	}
	if _, err := os.Stat(r.root); err == nil {
		errs = append(errs, fmt.Errorf("identitytest: teardown left %s behind", r.root))
	} else if !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("identitytest: cannot show teardown removed %s: %w", r.root, err))
	}
	return errs
}

// labelled runs `docker <list...> --filter label=<run label>` and returns
// the ids it prints. Callers pass --no-trunc, so a listed id compares equal
// to the full id docker run and network create printed, and nothing is
// removed twice.
func (r *RadiusRig) labelled(ctx context.Context, list ...string) ([]string, error) {
	out, err := r.cfg.Run(ctx, r.cfg.DockerBin, append(list, "--filter", "label="+r.label)...)
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(out)), nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// lastLine is out's last non-empty line, trimmed.
func lastLine(out []byte) string {
	text := strings.TrimSpace(string(out))
	if i := strings.LastIndexByte(text, '\n'); i >= 0 {
		text = strings.TrimSpace(text[i+1:])
	}
	return text
}
