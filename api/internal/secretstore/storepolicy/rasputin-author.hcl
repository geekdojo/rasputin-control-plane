# rasputin-author: the identity a later release adds store engines, policies
# and roles through (geekdojo/geekdojo-brain#1084; ADR-0010 S9, ruled
# 2026-11-15: a release may add engines and new policies with their own pinned
# identities, and never edits a policy created at first boot). rasputin-os's
# self-init loads it, bound to a role that admits the provisioner's leaf, and
# the store provisioner logs in with it for the items provision.tsv authors.
#
# The typed form (geekdojo/geekdojo-brain#1189). From OpenBao 2.7.4 a request
# is canonicalized to its schema types before the ACL check: a list field
# reaches it as a list, "true" as true and "1h" as 3600. A glob matches only a
# string against a string, so no glob can constrain a role's common names or
# policies. Each role the author may write is therefore its own exact stanza,
# and each pinned value is in the type the store compares:
#   - a mount's type is pinned to transit, and no other mount or tune
#     parameter passes, because there is no "*" key;
#   - policy text may be written only under the namespace rasputin-app-*;
#   - exactly two roles, rasputin-app-keys and rasputin-app-cert-tune. Each
#     requires its five parameters and pins them: the CommonName is the
#     role's own name, token_policies binds only the policy of that name, the
#     default policy is dropped and the ttl fixed at an hour. A single-element
#     list leaves no room for a second CommonName or policy;
#   - there is no delete anywhere, so nothing can unmount an engine and
#     destroy every key in it.
# A role a later release adds needs its own stanza here, which is first-boot
# text: a store holding older text records the author as stale, and the api
# rolls it forward (geekdojo/geekdojo-brain#1189). No path or value reaches a
# fixed name (rasputin-api, -seal-rotate, -provisioner, -bindable, -author,
# root, default), and nothing grants root generation, rotation, audit, auth
# methods, tokens or data. storepolicy_test.go holds this text to exactly
# this shape.

path "sys/mounts/rasputin-app-*" {
  capabilities = ["read", "update"]
  allowed_parameters = {
    "type" = ["transit"]
  }
}

path "sys/policies/acl/rasputin-app-*" {
  capabilities = ["read", "create", "update"]
}

path "auth/cert/certs/rasputin-app-keys" {
  capabilities = ["update"]
  required_parameters = ["certificate", "allowed_common_names", "token_policies", "token_no_default_policy", "token_ttl"]
  allowed_parameters = {
    "certificate"             = []
    "allowed_common_names"    = [["rasputin-app-keys"]]
    "token_policies"          = [["rasputin-app-keys"]]
    "token_no_default_policy" = [true]
    "token_ttl"               = [3600]
  }
}

path "auth/cert/certs/rasputin-app-cert-tune" {
  capabilities = ["update"]
  required_parameters = ["certificate", "allowed_common_names", "token_policies", "token_no_default_policy", "token_ttl"]
  allowed_parameters = {
    "certificate"             = []
    "allowed_common_names"    = [["rasputin-app-cert-tune"]]
    "token_policies"          = [["rasputin-app-cert-tune"]]
    "token_no_default_policy" = [true]
    "token_ttl"               = [3600]
  }
}
