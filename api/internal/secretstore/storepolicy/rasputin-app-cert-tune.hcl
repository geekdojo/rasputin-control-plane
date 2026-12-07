# rasputin-app-cert-tune: the api's cert-mount tune identity in the node
# secrets store (geekdojo/geekdojo-brain#1173; ADR-0010 S9). The store
# provisioner writes it from this file, logged in as rasputin-author, and binds
# it to the role of the same name, which admits only the api's tune leaf
# (CommonName rasputin-app-cert-tune).
#
# The api uses it for one thing: setting case_sensitive_alias=true on the
# auth/cert mount, the hardening OpenBao advises with GHSA-fgmw-h9wp-wc7g. It
# reads the setting first, so a tuned store gets no write.
#
# Least privilege: one path, read and update, and the one parameter it may
# send is case_sensitive_alias with the JSON boolean true. A false, a string,
# any other tune parameter or any other mount is refused. No sudo, so
# sys/auth/cert/tune is out of reach; nothing under auth/, identity/ or kv.

path "sys/mounts/auth/cert/tune" {
  capabilities = ["read", "update"]
  allowed_parameters = {
    "case_sensitive_alias" = [true]
  }
}
