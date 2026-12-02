// Package domain holds Thureon's entities and value objects (Finding, Verdict,
// Asset, Detection, Severity, Action, ...).
//
// Dependency rule (ADR-0003): this package may import the Go standard library
// only. It must not know about Kubernetes, Envoy, gRPC, OPA, OTel or any
// serialization format. Entities arrive in Phase 1.
package domain
