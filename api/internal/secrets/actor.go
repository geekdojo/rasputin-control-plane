package secrets

// actorKind is who an Actor is.
type actorKind int

const (
	actorNone actorKind = iota
	actorOperator
	actorDeploy
	actorCheck
	actorRuntime
	// actorDevice is a device registry's own reads and writes of its
	// devices' secrets (geekdojo/geekdojo-brain#1045).
	actorDevice
)

// actorGitHubSigner is the GitHub App signer (geekdojo/geekdojo-brain#1223):
// the api's own pool credential service, which alone reads a GitHub App
// credential, to sign with it. Assigned, never positional (ARCH-ID).
const actorGitHubSigner actorKind = 6

// Actor is the identity the endpoint or job passes to the Service, which
// authorizes it (SEC-AUTHZ). The zero Actor is refused on every operation.
type Actor struct {
	kind actorKind
	// user is the operator's user ID.
	user string
	// app and node are the deploy job's app and the node it delivers to, or
	// the runtime caller's app and the node whose relay carried the call.
	app, node string
	// device is a device actor's kind: the devices/<kind>/ tree it serves.
	device string
}

// OperatorActor is a user the endpoint's session authenticated. An empty
// userID gives the zero Actor, which every operation refuses.
func OperatorActor(userID string) Actor {
	if userID == "" {
		return Actor{}
	}
	return Actor{kind: actorOperator, user: userID}
}

// DeployActor is a deploy job resolving app appID's secrets for node, the
// node it delivers to.
func DeployActor(appID, node string) Actor {
	return Actor{kind: actorDeploy, app: appID, node: node}
}

// CheckActor is the store reference check (geekdojo/geekdojo-brain#800),
// which only asks whether an app secret exists and never reads one.
func CheckActor() Actor {
	return Actor{kind: actorCheck}
}

// RuntimeActor is app appID calling at runtime through its relay socket on
// node, the node whose agent carried the call (geekdojo/geekdojo-brain#1081).
// The broker authenticated node; the agent stamped appID.
func RuntimeActor(appID, node string) Actor {
	return Actor{kind: actorRuntime, app: appID, node: node}
}

// DeviceActor is the device registry of kind (geekdojo/geekdojo-brain#1045):
// RADIUS's registry is DeviceActor("radius"), which alone reads, creates,
// replaces and deletes its devices' shared secrets under devices/radius/.
// An empty kind gives the zero Actor, which every operation refuses.
func DeviceActor(kind string) Actor {
	if kind == "" {
		return Actor{}
	}
	return Actor{kind: actorDevice, device: kind}
}

// GitHubSignerActor is the GitHub App signer
// (geekdojo/geekdojo-brain#1223): it may only read a GitHub App credential,
// and reaches nothing else.
func GitHubSignerActor() Actor {
	return Actor{kind: actorGitHubSigner}
}

// kindName is the actor kind as its log records name it.
func (a Actor) kindName() string {
	switch a.kind {
	case actorOperator:
		return "operator"
	case actorDeploy:
		return "deploy"
	case actorCheck:
		return "check"
	case actorRuntime:
		return "runtime"
	case actorDevice:
		return "device"
	case actorGitHubSigner:
		return "github_signer"
	}
	return "none"
}
