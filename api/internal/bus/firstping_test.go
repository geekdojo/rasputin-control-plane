package bus

import (
	"reflect"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/bustls/bustlstest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

// TC-1189-40: options() turns the short first ping off in every configuration
// it builds, and every other field it sets is what it was before.
func TestOptions_DisableShortFirstPing(t *testing.T) {
	kit := bustlstest.Bus(t)
	dir := t.TempDir()
	authUsers := []*server.User{{Username: "api", Password: "pw"}}
	authCallout := &server.AuthCallout{Issuer: "AISSUER", AuthUsers: []string{"api"}}

	for _, tc := range []struct {
		name string
		cfg  Config
		want server.Options
	}{
		{
			name: "TLS",
			cfg:  Config{Host: "127.0.0.1", Port: 4222, StoreDir: dir, TLS: kit.Server},
			want: server.Options{
				ServerName: "rasputin-api", Host: "127.0.0.1", Port: 4222, JetStream: true, StoreDir: dir,
				NoSigs: true, TLSConfig: kit.Server, TLSTimeout: proto.BusTLSTimeout.Seconds(),
			},
		},
		{
			name: "NoListen",
			cfg:  Config{Host: "127.0.0.1", Port: 4222, StoreDir: dir, NoListen: true},
			want: server.Options{
				ServerName: "rasputin-api", Host: "127.0.0.1", Port: 4222, JetStream: true, StoreDir: dir,
				NoSigs: true, DontListen: true,
			},
		},
		{
			name: "AuthEnforce with TLS",
			cfg: Config{
				Host: "127.0.0.1", Port: 4222, StoreDir: dir, TLS: kit.Server,
				AuthEnforce: true, IssuerPublicKey: "AISSUER", APIUser: "api", APIPass: "pw",
			},
			want: server.Options{
				ServerName: "rasputin-api", Host: "127.0.0.1", Port: 4222, JetStream: true, StoreDir: dir,
				NoSigs: true, TLSConfig: kit.Server, TLSTimeout: proto.BusTLSTimeout.Seconds(),
				Users: authUsers, AuthCallout: authCallout,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := (&Server{cfg: tc.cfg}).options()
			if !got.DisableShortFirstPing {
				t.Errorf("DisableShortFirstPing = false, want true")
			}
			if got.AuthTimeout != 0 {
				t.Errorf("AuthTimeout = %v, want 0 (left for nats-server to derive)", got.AuthTimeout)
			}
			// Every other field is unchanged: compare with the flag cleared.
			rest := *got
			rest.DisableShortFirstPing = false
			if !reflect.DeepEqual(rest, tc.want) {
				t.Errorf("options() =\n%+v\nwant (besides DisableShortFirstPing)\n%+v", rest, tc.want)
			}
		})
	}
}

// TC-1189-45: nats-server derives the auth timeout proto states. NewServer
// fills the defaults into the caller's own Options.
func TestOptions_AuthTimeoutMatchesProto(t *testing.T) {
	kit := bustlstest.Bus(t)
	opts := (&Server{cfg: Config{Host: "127.0.0.1", Port: -1, StoreDir: t.TempDir(), TLS: kit.Server}}).options()
	ns, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer ns.Shutdown()
	if opts.TLSTimeout != proto.BusTLSTimeout.Seconds() {
		t.Errorf("TLSTimeout = %v, want proto.BusTLSTimeout = %v", opts.TLSTimeout, proto.BusTLSTimeout.Seconds())
	}
	if opts.AuthTimeout != proto.BusAuthTimeout.Seconds() {
		t.Errorf("derived AuthTimeout = %v, want proto.BusAuthTimeout = %v", opts.AuthTimeout, proto.BusAuthTimeout.Seconds())
	}
}

// slowLogin admits every login after a fixed delay: a login that finishes
// after the server's old early ping would have been sent.
type slowLogin struct{ delay time.Duration }

func (a slowLogin) Check(server.ClientAuthentication) bool {
	time.Sleep(a.delay)
	return true
}

// TC-1189-41: a login slower than the old early ping (2.0 to 2.4 s after
// CONNECT) still connects. 4.0 s is well past that and under the bus's 6 s
// login limit (proto.BusAuthTimeout). On origin/main the connect fails with
// "nats: expected 'PONG', got 'PING'".
func TestStart_SlowLoginStillConnects(t *testing.T) {
	const login = 4 * time.Second
	kit := bustlstest.Bus(t)
	opts := (&Server{cfg: Config{Host: "127.0.0.1", Port: -1, StoreDir: t.TempDir(), TLS: kit.Server}}).options()
	opts.CustomClientAuthentication = slowLogin{delay: login}
	ns, err := startServer(opts)
	if err != nil {
		t.Fatalf("startServer: %v", err)
	}
	t.Cleanup(func() {
		ns.Shutdown()
		ns.WaitForShutdown()
	})

	start := time.Now()
	nc, err := nats.Connect("nats://"+ns.Addr().String(), kit.Option,
		nats.MaxReconnects(0), nats.Timeout(proto.BusConnectTimeout))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("connect with a %v login: %v after %v", login, err, elapsed)
	}
	defer nc.Close()
	if elapsed < login {
		t.Fatalf("connect returned after %v, before the %v login finished", elapsed, login)
	}
	if err := nc.Publish("test.slow-login", []byte("x")); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if err := nc.FlushTimeout(5 * time.Second); err != nil {
		t.Fatalf("flush: %v", err)
	}
	t.Logf("connected after %v", elapsed)
}
