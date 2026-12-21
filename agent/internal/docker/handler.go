package docker

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/bus"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// RegisterHandlers wires the agent's docker.deploy / docker.pull /
// docker.volumes.check / docker.stop / docker.status subscriptions to the supplied Backend. Returns the subscriptions
// so the caller can unsubscribe at shutdown.
//
// Only register on compute (or controlplane) role agents. Firewall and
// storage nodes don't host user apps.
//
// relays answers which apps have a relay socket open on this node
// (geekdojo/geekdojo-brain#1081); a deploy that carries Relay mounts it.
func RegisterHandlers(nc *nats.Conn, nodeID string, b Backend, relays RelayMounts) ([]*nats.Subscription, error) {
	subs := make([]*nats.Subscription, 0, 8)

	deploySubj := proto.AppDeploySubject(nodeID)
	sub, err := nc.Subscribe(deploySubj, func(m *nats.Msg) {
		handleDeploy(b, relays, m, false)
	})
	if err != nil {
		return nil, err
	}
	subs = append(subs, sub)
	log.Printf("rasputin-agent: subscribed to %s (backend=%s)", deploySubj, b.Name())

	// A secret-bearing deploy arrives on its own verb, so an agent that
	// predates it has no subscription and can never receive a compose whose
	// references it would leave blank (geekdojo/geekdojo-brain#776). Same
	// handler: the command carries its values in SecretEnv.
	deploySecretsSubj := proto.AppDeploySecretsSubject(nodeID)
	sub, err = nc.Subscribe(deploySecretsSubj, func(m *nats.Msg) {
		handleDeploy(b, relays, m, false)
	})
	if err != nil {
		return subs, err
	}
	subs = append(subs, sub)
	log.Printf("rasputin-agent: subscribed to %s", deploySecretsSubj)

	// A deploy carrying platform values arrives on its own verb too
	// (geekdojo/geekdojo-brain#1026), so an older agent never receives a
	// compose whose platform references it would leave blank. Same handler,
	// told the verb requires the values.
	deployPlatformSubj := proto.AppDeployPlatformSubject(nodeID)
	sub, err = nc.Subscribe(deployPlatformSubj, func(m *nats.Msg) {
		handleDeploy(b, relays, m, true)
	})
	if err != nil {
		return subs, err
	}
	subs = append(subs, sub)
	log.Printf("rasputin-agent: subscribed to %s", deployPlatformSubj)

	pullSubj := proto.AppPullSubject(nodeID)
	sub, err = nc.Subscribe(pullSubj, func(m *nats.Msg) {
		handlePull(b, m)
	})
	if err != nil {
		return subs, err
	}
	subs = append(subs, sub)
	log.Printf("rasputin-agent: subscribed to %s", pullSubj)

	checkSubj := proto.AppVolumesCheckSubject(nodeID)
	sub, err = nc.Subscribe(checkSubj, func(m *nats.Msg) {
		handleVolumesCheck(b, m)
	})
	if err != nil {
		return subs, err
	}
	subs = append(subs, sub)
	log.Printf("rasputin-agent: subscribed to %s", checkSubj)

	stopSubj := proto.AppStopSubject(nodeID)
	sub, err = nc.Subscribe(stopSubj, func(m *nats.Msg) {
		handleStop(b, m)
	})
	if err != nil {
		return subs, err
	}
	subs = append(subs, sub)
	log.Printf("rasputin-agent: subscribed to %s", stopSubj)

	statusSubj := proto.AppStatusSubject(nodeID)
	sub, err = nc.Subscribe(statusSubj, func(m *nats.Msg) {
		handleStatus(b, m)
	})
	if err != nil {
		return subs, err
	}
	subs = append(subs, sub)
	log.Printf("rasputin-agent: subscribed to %s", statusSubj)

	// The orphan-volume verbs exist only where the backend can answer them
	// honestly. The mock has no volumes and does not implement the interface.
	if reaper, ok := b.(VolumeReaper); ok {
		listSubj := proto.AppVolumesListSubject(nodeID)
		sub, err = nc.Subscribe(listSubj, func(m *nats.Msg) {
			handleVolumesList(reaper, m)
		})
		if err != nil {
			return subs, err
		}
		subs = append(subs, sub)
		log.Printf("rasputin-agent: subscribed to %s", listSubj)

		dropSubj := proto.AppVolumesDropSubject(nodeID)
		sub, err = nc.Subscribe(dropSubj, func(m *nats.Msg) {
			handleVolumesDrop(reaper, m)
		})
		if err != nil {
			return subs, err
		}
		subs = append(subs, sub)
		log.Printf("rasputin-agent: subscribed to %s", dropSubj)

		removeSubj := proto.AppVolumesRemoveSubject(nodeID)
		sub, err = nc.Subscribe(removeSubj, func(m *nats.Msg) {
			handleVolumesRemove(reaper, m)
		})
		if err != nil {
			return subs, err
		}
		subs = append(subs, sub)
		log.Printf("rasputin-agent: subscribed to %s", removeSubj)
	}

	return subs, nil
}

func handleVolumesList(r VolumeReaper, m *nats.Msg) {
	// Sizing walks every managed volume's files; a node with a large bulk
	// volume needs longer than the other verbs get.
	// An empty or unreadable body is the default listing: the cmd was empty
	// until SkipSizes, and an api that predates it still sends {}.
	var cmd proto.AppVolumesListCmd
	_ = json.Unmarshal(m.Data, &cmd)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	vols, err := r.ListProjectVolumes(ctx, cmd)
	if err != nil {
		bus.Respond(m, proto.AppVolumesListAck{OK: false, Detail: err.Error(), Volumes: []proto.AppVolumeInfo{}})
		log.Printf("rasputin-agent: docker.volumes.list: %v", err)
		return
	}
	if vols == nil {
		vols = []proto.AppVolumeInfo{}
	}
	bus.Respond(m, proto.AppVolumesListAck{OK: true, Volumes: vols})
}

func handleVolumesRemove(r VolumeReaper, m *nats.Msg) {
	var cmd proto.AppVolumesRemoveCmd
	if err := json.Unmarshal(m.Data, &cmd); err != nil {
		bus.Respond(m, proto.AppVolumesRemoveAck{OK: false, Detail: "bad cmd",
			Removed: []string{}, Refused: []proto.AppVolumeRefusal{}})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ack := r.RemoveProjectVolumes(ctx, cmd)
	for _, ref := range ack.Refused {
		log.Printf("rasputin-agent: docker.volumes.remove: refused %s: %s", ref.Name, ref.Reason)
	}
	for _, name := range ack.Removed {
		log.Printf("rasputin-agent: docker.volumes.remove: removed %s", name)
	}
	bus.Respond(m, ack)
}

// handleVolumesCheck answers docker.volumes.check (#412). Registered for every
// backend, the mock included: every compose change asks before it pulls, and
// a verb nobody answers is a refusal, so a backend that has no volumes must
// still be able to say so.
func handleVolumesCheck(b Backend, m *nats.Msg) {
	var cmd proto.AppVolumesCheckCmd
	if err := json.Unmarshal(m.Data, &cmd); err != nil {
		bus.Respond(m, proto.AppVolumesCheckAck{OK: false, Detail: "bad cmd", Declared: []string{}, Dropped: []proto.AppDroppedVolume{}})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), proto.AppVolumesCheckWork)
	defer cancel()
	declared, dropped, err := b.CheckVolumes(ctx, cmd.AppID, cmd.ComposeYAML)
	if err != nil {
		bus.Respond(m, proto.AppVolumesCheckAck{OK: false, Detail: err.Error(), Declared: []string{}, Dropped: []proto.AppDroppedVolume{}})
		log.Printf("rasputin-agent: docker.volumes.check %s: %v", cmd.AppID, err)
		return
	}
	if declared == nil {
		declared = []string{}
	}
	if dropped == nil {
		dropped = []proto.AppDroppedVolume{}
	}
	bus.Respond(m, proto.AppVolumesCheckAck{OK: true, Declared: declared, Dropped: dropped})
}

// handleVolumesDrop answers docker.volumes.drop (#412). Only a backend with
// volumes registers it.
func handleVolumesDrop(r VolumeReaper, m *nats.Msg) {
	var cmd proto.AppVolumesDropCmd
	if err := json.Unmarshal(m.Data, &cmd); err != nil {
		bus.Respond(m, proto.AppVolumesRemoveAck{OK: false, Detail: "bad cmd",
			Removed: []string{}, Refused: []proto.AppVolumeRefusal{}})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ack := r.DropAppVolumes(ctx, cmd)
	for _, ref := range ack.Refused {
		log.Printf("rasputin-agent: docker.volumes.drop %s: refused %s: %s", cmd.AppID, ref.Name, ref.Reason)
	}
	for _, name := range ack.Removed {
		log.Printf("rasputin-agent: docker.volumes.drop %s: removed %s", cmd.AppID, name)
	}
	bus.Respond(m, ack)
}

// RelayMounts answers whether an app's relay socket is open on this node and
// where its mount directory is. *apprelay.Manager satisfies it.
type RelayMounts interface {
	MountDir(appID string) (string, bool)
}

// errNoRelaySocket is the deploy's refusal when the command says the app was
// issued a relay socket and this node has none open for it.
const errNoRelaySocket = "This app's relay socket is not open on this node."

// handleDeploy answers one deploy command. platform says it arrived on
// docker.deploy_platform, which requires platform values.
func handleDeploy(b Backend, relays RelayMounts, m *nats.Msg, platform bool) {
	var cmd proto.AppDeployCmd
	if err := json.Unmarshal(m.Data, &cmd); err != nil {
		bus.Respond(m, proto.AppDeployAck{OK: false, Status: proto.AppStatusFailed, Detail: "bad cmd"})
		log.Printf("rasputin-agent: docker.deploy: bad cmd: %v", err)
		return
	}
	// Deploy is slow because of the image pull. The window is proto's, shared
	// with the api's RPC deadline so the two cannot drift apart — see
	// proto.AppDeployWorkFor, which also clamps whatever the api sent. The api
	// takes the budget from the app's catalog tile; an api older than the field
	// sends nothing, which is zero, which is the default.
	//
	// A key outside RASPUTIN_SECRET_<NAME> could change how the docker CLI
	// runs (PATH, DOCKER_HOST, LD_PRELOAD), so the command is refused before
	// anything runs. The detail names the keys and never a value.
	if err := cmd.SecretEnv.Validate(); err != nil {
		bus.Respond(m, proto.AppDeployAck{OK: false, Status: proto.AppStatusFailed, Detail: err.Error()})
		return
	}
	// Platform values are checked against their closed set and each key's
	// rule before anything runs (geekdojo/geekdojo-brain#1026); the platform
	// verb with none is refused by the same check. The detail is the
	// validator's sentence, which names the key and never a value.
	env := cmd.SecretEnv
	if platform || cmd.PlatformEnv != nil {
		if err := cmd.PlatformEnv.Validate(); err != nil {
			bus.Respond(m, proto.AppDeployAck{OK: false, Status: proto.AppStatusFailed, Detail: err.Error()})
			return
		}
		// The two key sets are disjoint by prefix, and both were checked,
		// so the union holds only RASPUTIN_SECRET_ and platform keys.
		env = make(proto.AppSecretEnv, len(cmd.SecretEnv)+len(cmd.PlatformEnv))
		for k, v := range cmd.SecretEnv {
			env[k] = v
		}
		for k, v := range cmd.PlatformEnv {
			env[k] = v
		}
	}
	//
	// A deploy that carries Relay mounts the app's relay directory, and is
	// refused before anything is written when the socket is not open here:
	// the app would come up without the identity it was issued.
	relayDir := ""
	if cmd.Relay {
		dir, ok := "", false
		if relays != nil {
			dir, ok = relays.MountDir(cmd.AppID)
		}
		if !ok {
			bus.Respond(m, proto.AppDeployAck{OK: false, Status: proto.AppStatusFailed, Detail: errNoRelaySocket})
			log.Printf("rasputin-agent: docker.deploy %s: refused: the relay socket is not open", cmd.AppID)
			return
		}
		relayDir = dir
	}
	budget := proto.AppDeployWorkFor(cmd.WorkBudgetSeconds)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	status, detail, err := b.Deploy(ctx, cmd.AppID, cmd.Name, cmd.ComposeYAML, env, relayDir)
	if err != nil {
		bus.Respond(m, proto.AppDeployAck{OK: false, Status: status, Detail: detail})
		log.Printf("rasputin-agent: docker.deploy %s: %v", cmd.AppID, err)
		return
	}
	bus.Respond(m, proto.AppDeployAck{OK: status == proto.AppStatusRunning, Status: status, Detail: detail})
}

func handlePull(b Backend, m *nats.Msg) {
	var cmd proto.AppPullCmd
	if err := json.Unmarshal(m.Data, &cmd); err != nil {
		bus.Respond(m, proto.AppPullAck{OK: false, Detail: "bad cmd"})
		log.Printf("rasputin-agent: docker.pull: bad cmd: %v", err)
		return
	}
	// The same budget the deploy of this compose gets, and for the same
	// reason: the pull IS nearly all of a deploy's time. The api waits
	// AppDeployRPCFor, the slack longer, so this agent answers with the
	// registry's error rather than the api timing out on top of it.
	ctx, cancel := context.WithTimeout(context.Background(), proto.AppDeployWorkFor(cmd.WorkBudgetSeconds))
	defer cancel()
	detail, err := b.Pull(ctx, cmd.AppID, cmd.ComposeYAML)
	if err != nil {
		if detail == "" {
			detail = err.Error()
		}
		bus.Respond(m, proto.AppPullAck{OK: false, Detail: detail})
		log.Printf("rasputin-agent: docker.pull %s: %v", cmd.AppID, err)
		return
	}
	bus.Respond(m, proto.AppPullAck{OK: true})
}

func handleStop(b Backend, m *nats.Msg) {
	var cmd proto.AppStopCmd
	if err := json.Unmarshal(m.Data, &cmd); err != nil {
		bus.Respond(m, proto.AppStopAck{OK: false, Status: proto.AppStatusFailed, Detail: "bad cmd"})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	status, detail, err := b.Stop(ctx, cmd.AppID, cmd.DeleteVolumes)
	if err != nil {
		bus.Respond(m, proto.AppStopAck{OK: false, Status: status, Detail: detail})
		log.Printf("rasputin-agent: docker.stop %s: %v", cmd.AppID, err)
		return
	}
	if cmd.RemoveCompose && status == proto.AppStatusStopped {
		// The app is being deleted with its volumes kept, or it is the
		// collector being torn down: its compose file goes too (#783). The
		// containers are stopped either way, so a failed removal keeps the
		// true status and fails the ack; the caller fails on !OK.
		if err := b.RemoveCompose(ctx, cmd.AppID); err != nil {
			bus.Respond(m, proto.AppStopAck{OK: false, Status: proto.AppStatusStopped,
				Detail: "Stopped, but the app's compose file could not be removed: " + err.Error() + "."})
			return
		}
		detail = joinDetail(detail, "the app's compose file was removed")
	}
	bus.Respond(m, proto.AppStopAck{OK: status == proto.AppStatusStopped, Status: status, Detail: detail})
}

// joinDetail appends more to an ack's detail.
func joinDetail(detail, more string) string {
	if detail == "" {
		return more
	}
	return detail + "; " + more
}

func handleStatus(b Backend, m *nats.Msg) {
	var cmd proto.AppStatusCmd
	if err := json.Unmarshal(m.Data, &cmd); err != nil {
		bus.Respond(m, proto.AppStatusAck{Status: proto.AppStatusUnknown})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, services, err := b.Status(ctx, cmd.AppID)
	if err != nil {
		log.Printf("rasputin-agent: docker.status %s: %v", cmd.AppID, err)
	}
	bus.Respond(m, proto.AppStatusAck{AppID: cmd.AppID, Status: status, Services: services})
}
