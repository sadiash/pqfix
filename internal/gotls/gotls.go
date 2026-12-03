// Package gotls finds tls.Config values in Go source whose CurvePreferences leave
// out the post-quantum group.
package gotls

// PQCurve is the Go expression for the hybrid post-quantum group.
const PQCurve = "tls.X25519MLKEM768"
