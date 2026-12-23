package applogout

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

const (
	testNode = "n1"
	testApp  = "01JAPPXD0000000000000000AB"
)

// testToken is a fake, JWT-shaped logout token. It is joined from its encoded
// parts at run time so no token-shaped literal sits in the source.
var testToken = strings.Join([]string{
	base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)),
	base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"t"}`)),
	base64.RawURLEncoding.EncodeToString([]byte("signature")),
}, ".")

func startNATS(t *testing.T) *nats.Conn {
	t.Helper()
	ns, err := natsserver.NewServer(&natsserver.Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatalf("nats new server: %v", err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(2 * time.Second) {
		t.Fatal("nats not ready")
	}
	t.Cleanup(func() { ns.Shutdown(); ns.WaitForShutdown() })
	nc, err := nats.Connect("", nats.InProcessServer(ns))
	if err != nil {
		t.Fatalf("nats connect: %v", err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// TC-1029-19: on an in-process bus, a valid command is posted and acked
// delivered, one whose app answers 400 is acked refused 400, and malformed
// JSON, an unknown field, port 0, a bad path and no token each get an error
// ack and no post. The log carries app_id and status and never the token.
func TestHandler_TC1029_19(t *testing.T) {
	var hits atomic.Int32
	var bodies atomic.Value
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = r.ParseForm()
		bodies.Store(r.PostForm.Get("logout_token"))
		if r.URL.Path == "/refuse" {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(app.Close)
	u, _ := url.Parse(app.URL)
	port, _ := strconv.Atoi(u.Port())

	nc := startNATS(t)
	log, rec := logkittest.New()
	if _, err := RegisterHandlers(nc, testNode, proto.NewLogoutClient(2*time.Second), log); err != nil {
		t.Fatal(err)
	}
	send := func(payload []byte) proto.AppLogoutAck {
		t.Helper()
		msg, err := nc.Request(proto.AppLogoutSubject(testNode), payload, 3*time.Second)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		var ack proto.AppLogoutAck
		if err := json.Unmarshal(msg.Data, &ack); err != nil {
			t.Fatal(err)
		}
		return ack
	}
	cmd := func(path string, port int, token proto.LogoutToken) []byte {
		b, _ := json.Marshal(proto.AppLogoutCmd{AppID: testApp, Port: port, Path: path, Token: token})
		return b
	}

	if a := send(cmd("/backchannel", port, proto.LogoutToken(testToken))); a.Outcome != proto.LogoutDelivered || a.Error != "" {
		t.Errorf("valid: %+v, want delivered", a)
	}
	if got, _ := bodies.Load().(string); got != testToken {
		t.Errorf("the app received %q, want the token unchanged", got)
	}
	if a := send(cmd("/refuse", port, proto.LogoutToken(testToken))); a.Outcome != proto.LogoutRefused || a.Status != http.StatusBadRequest {
		t.Errorf("refusing app: %+v, want refused 400", a)
	}
	if hits.Load() != 2 {
		t.Fatalf("%d posts, want 2", hits.Load())
	}
	unknown := strings.Replace(string(cmd("/backchannel", port, proto.LogoutToken(testToken))), `{`, `{"extra":1,`, 1)
	for name, payload := range map[string][]byte{
		"malformed JSON": []byte("{not json"),
		"unknown field":  []byte(unknown),
		"port 0":         cmd("/backchannel", 0, proto.LogoutToken(testToken)),
		"bad path":       cmd("/a/../b", port, proto.LogoutToken(testToken)),
		"no token":       cmd("/backchannel", port, ""),
	} {
		if a := send(payload); a.Error == "" || a.Outcome != "" {
			t.Errorf("%s: %+v, want an error ack", name, a)
		}
	}
	if hits.Load() != 2 {
		t.Errorf("%d posts after the invalid commands, want still 2", hits.Load())
	}
	posted := rec.Matching(0, "a sign-out was posted")
	if len(posted) != 1 {
		t.Fatalf("%d INFO post records, want 1: %s", len(posted), rec.Text())
	}
	if id, _ := logkittest.Attr(posted[0], "app_id"); id != testApp {
		t.Errorf("app_id = %q", id)
	}
	if _, ok := logkittest.Attr(posted[0], "status"); !ok {
		t.Error("the record has no status")
	}
	if strings.Contains(rec.Text(), testToken) {
		t.Error("the agent log holds the token")
	}
}
