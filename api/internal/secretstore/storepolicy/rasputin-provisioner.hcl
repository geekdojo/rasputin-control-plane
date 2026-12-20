# rasputin-provisioner: the store provisioner's fixed policy in the node
# secrets store (geekdojo/geekdojo-brain#805; ADR-0010 S9). rasputin-os's
# rasputin-store-provision oneshot logs in with it on every store start and
# adds the kv-v2 mounts and cert roles a later release's provision.tsv lists.
#
# Binding-only. It adds mounts and roles inside one namespace, rasputin-rel-*,
# and binds a role only to the one pre-shipped policy rasputin-bindable. It
# authors no policy and touches no fixed mount, role or policy:
#   - no "*" key, so every role parameter not listed below is refused;
#   - the role values are in the typed form OpenBao 2.7.4 compares once it has
#     canonicalized a request (geekdojo/geekdojo-brain#1189): a list field
#     reaches the check as a list, so each is pinned to one exact list.
#     token_policies is [["rasputin-bindable"]]; allowed_common_names is
#     [["rasputin-rel-*"]], the literal string rasputin-rel-*, which the store
#     matches as an exact value and cert auth then reads as a glob, so a role
#     admits any rasputin-rel-* leaf and nothing else. The policies alias is
#     not listed: the store folds it into token_policies before the check,
#     so it meets the same pin, and drops it beside token_policies;
#   - required_parameters makes every role write carry the token policy,
#     token_no_default_policy=true and the ttl, both typed;
#   - the mount type is pinned, so no tune parameter passes, and there is no
#     delete.
# It grants nothing on policies, rotation, root generation, raft storage,
# audit, auth methods, identity, tokens or any secret data, and neither glob
# covers a fixed mount, role or policy name. storepolicy_test.go holds this
# text to exactly this shape.

path "sys/mounts/rasputin-rel-*" {
  capabilities = ["read", "update"]
  allowed_parameters = {
    "type" = ["kv-v2"]
  }
}

path "auth/cert/certs/" {
  capabilities = ["list"]
}

path "auth/cert/certs/rasputin-rel-*" {
  capabilities = ["update"]
  required_parameters = ["certificate", "allowed_common_names", "token_policies", "token_no_default_policy", "token_ttl"]
  allowed_parameters = {
    "certificate"             = []
    "allowed_common_names"    = [["rasputin-rel-*"]]
    "token_policies"          = [["rasputin-bindable"]]
    "token_no_default_policy" = [true]
    "token_ttl"               = [3600]
  }
}
