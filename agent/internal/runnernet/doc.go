// Package runnernet restricts a runner pool worker's network before the worker
// is registered (geekdojo/geekdojo-brain#1218).
//
// It turns a pool's network policy into an egress unit that has been checked,
// keeps the unit in line with the cluster roster, and removes it. A unit is
// one Squid proxy in its own Compose project, two or three bridges, and host
// rules the agent installs: raw PREROUTING host denial, mangle FORWARD jumps
// into the unit's own chains, and an ip6tables mangle PREROUTING drop on every
// bridge. The rule shapes, the Squid text and the presets are ported from the
// measured fixture of spike geekdojo/geekdojo-brain#1213.
//
// # The contract
//
// The caller (#1219) follows these steps, in order, for each worker:
//
//  1. Prepare. It refuses before creating anything when the policy, the
//     roster or the LAN prefix is missing, and tears down whatever it made
//     when a later step fails. No Attachment, no worker.
//  2. Start the worker with the returned Attachment: its Networks, Env and
//     Sysctls. Compose creates only the networks a service uses, so the
//     switch network (rrps<id>) exists once the worker joins the unit's
//     project, Attachment.Project, as a service of an override file given
//     after Attachment.ComposePath that lists Attachment.Networks by name.
//  3. Verify, immediately before the JIT configuration is written. Any error
//     means no JIT.
//  4. Write the JIT.
//  5. Remove the worker, then Teardown. Teardown keeps every rule while
//     anything of the unit remains, and reports it as residue.
//
// The Service is built in the composition root with New, and Run follows the
// roster (WatchFile) and the node's addresses. A roster change re-renders each
// live unit's chains from the policy frozen at Prepare: a unit never widens.
//
// # What it does not cover
//
// Network BMC addresses are not in the roster, so Home network at its default
// range does not deny them (geekdojo/geekdojo-brain#1300). DNS with a switch
// on, covert channels through allowed hosts and Squid's handling of rebinding
// names are outside it, as the spike records.
package runnernet
