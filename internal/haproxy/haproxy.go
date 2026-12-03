// Package haproxy finds curve lists in HAProxy configs that leave out the post-quantum
// group.
package haproxy

// PQGroup is the OpenSSL name of the hybrid post-quantum group.
const PQGroup = "X25519MLKEM768"
