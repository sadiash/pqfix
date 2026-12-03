// Package caddy finds curves lines in Caddyfiles that leave out the post-quantum group.
package caddy

// PQGroup is the Caddy name of the hybrid post-quantum group. Caddy uses
// lower case, unlike OpenSSL.
const PQGroup = "x25519mlkem768"
