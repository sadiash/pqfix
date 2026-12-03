// Package nginx finds ssl_ecdh_curve lines in nginx configs that leave out the
// post-quantum group.
package nginx

// PQGroup is the OpenSSL name of the hybrid post-quantum group.
const PQGroup = "X25519MLKEM768"
