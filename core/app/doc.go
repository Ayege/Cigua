// Package app contains Thureon's use cases (InspectContent, ScanArtifact,
// AdmitArtifact, RunCampaign, DecideToolCall, ScoreRisk, ...). The same use
// cases serve every surface: CLI, CI, admission, runtime guard and workers.
//
// Dependency rule (ADR-0003): may import core/domain, core/ports and the
// standard library only. Ports are injected through constructors; wiring
// happens in cmd/*/wire.go. Use cases arrive in Phase 1.
package app
