// Package runnernet restricts a runner pool worker's network before the worker
// is registered (geekdojo/geekdojo-brain#1218).
//
// It turns a pool's network policy into an egress unit that has been checked,
// keeps the unit in line with the cluster roster, and removes it. A unit is
// one Squid proxy in its own Compose project, two bridges there and a third
// (the switch network) when a switch is on, and host
// rules the agent installs: raw PREROUTING host denial, mangle FORWARD jumps
// into the unit's own chains, and an ip6tables mangle PREROUTING drop on every
// bridge. The rule shapes, the Squid text and the presets are ported from the
// measured fixture of spike geekdojo/geekdojo-brain#1213.
//
// # The contract
//
// The caller (geekdojo/geekdojo-brain#1219) follows these steps, in order, for each worker:
//
//  1. Prepare, with the worker's scope labels, which go on the proxy so the
//     agent's exclusivity check counts it as the worker's own. It refuses
//     before creating anything when the labels are not scope labels or the
//     policy, the roster or the LAN prefix is missing, and tears down
//     whatever it made when a later step fails. No Attachment, no worker.
//     With a switch on, Prepare itself creates the switch network
//     (rrps<id>); the Compose project holds only the proxy and its two
//     networks.
//  2. Create the worker as a plain container, not a Compose service, on
//     Attachment.Networks in order (the first is its network mode) with its
//     Env and Sysctls. Attachment(id) answers the same values again, read
//     only, for a later step.
//  3. Verify, immediately before the JIT configuration is written. Any error
//     means no JIT.
//  4. Write the JIT.
//  5. Remove the worker, then Teardown. Teardown removes the Compose project
//     and the switch network, keeps every rule while anything of the unit
//     remains, and reports it as residue.
//
// The Service is built in the composition root with New, and Run follows the
// roster (WatchFile) and the node's addresses. A roster change re-renders each
// live unit's chains from the policy frozen at Prepare: a unit never widens.
//
// # What it does not cover
//
// A network BMC the roster does not mark is not denied: Home network at its
// default range reaches it. A marked one is denied on every port
// (geekdojo/geekdojo-brain#1300). DNS with a switch on, covert channels through allowed hosts and Squid's handling of rebinding
// names are outside it, as the spike records.
package runnernet
