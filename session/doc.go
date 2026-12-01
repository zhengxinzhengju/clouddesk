// Package session implements the session plane: a WSS signaling server
// (registration, heartbeat, join, SDP/ICE relay, TURN credential issuance)
// with a minimal RFC 6455 implementation, an online device registry and a
// session coordinator that gates joins on injected instance state.
//
// The signaling plane carries JSON envelopes (see signaling.go); the binary
// media/capability messages live in package proto. See docs/ARCHITECTURE.md
// for the sequence diagram and the management-plane wiring points.
package session
