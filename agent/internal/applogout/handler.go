// Package applogout is the agent's half of the back-channel logout relay
// (geekdojo/geekdojo-brain#1029, Identity 7.5): the api verifies a logout
// token the identity service posted for an app's client and sends it on the
// app.backchannel_logout verb; this handler posts it unchanged to the app's
// own back-channel path on this node's loopback and answers what the app
// made of it. It never logs the token.
package applogout

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/bus"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// RegisterHandlers subscribes nodeID's app.backchannel_logout verb on nc,
// posting through client (proto.NewLogoutClient) and logging to log. main
// calls it on every bus connection, beside the app relay.
func RegisterHandlers(nc *nats.Conn, nodeID string, client *http.Client, log *slog.Logger) (*nats.Subscription, error) {
	subj := proto.AppLogoutSubject(nodeID)
	sub, err := nc.Subscribe(subj, func(m *nats.Msg) {
		bus.Respond(m, handle(context.Background(), client, log, m.Data))
	})
	if err != nil {
		return nil, fmt.Errorf("subscribe %s: %w", subj, err)
	}
	return sub, nil
}

// handle answers one command: it decodes strictly, refusing an unknown
// field, validates, posts and reports. A command that does not decode or
// validate gets an error ack and no post.
func handle(ctx context.Context, client *http.Client, log *slog.Logger, data []byte) proto.AppLogoutAck {
	var cmd proto.AppLogoutCmd
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cmd); err != nil {
		log.Warn("rasputin-agent: applogout: the command does not decode", "event", "applogout.refused")
		return proto.AppLogoutAck{Error: "The command is not an app.backchannel_logout command."}
	}
	if err := cmd.Validate(); err != nil {
		log.Warn("rasputin-agent: applogout: the command was refused", "event", "applogout.refused", "app_id", cmd.AppID, "err", err.Error())
		return proto.AppLogoutAck{Error: err.Error()}
	}
	ack := proto.DeliverLogout(ctx, client, cmd)
	level := slog.LevelInfo
	if ack.Outcome != proto.LogoutDelivered {
		level = slog.LevelWarn
	}
	log.Log(ctx, level, "rasputin-agent: applogout: a sign-out was posted to an app",
		"event", "applogout.posted", "app_id", cmd.AppID, "outcome", ack.Outcome, "status", ack.Status)
	return ack
}
