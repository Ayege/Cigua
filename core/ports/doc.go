// Package ports declares the interfaces the use cases depend on
// (DetectorRunner, PolicyDecider, FindingPublisher, AssetStore, Clock, ...).
//
// Dependency rule (ADR-0003): may import core/domain and the standard library
// only. Implementations live in adapters/outbound; in-memory fakes for tests
// live in core/ports/fakes. Ports arrive in Phase 1.
package ports
