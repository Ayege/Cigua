// Package credentials holds the CredentialBroker adapters (Phase 17.2): the
// sources that mint short-lived upstream credentials for agents, the client
// the guard uses to reach thureon-broker, and the mint audit log.
//
// Every source speaks plain HTTP with the standard library; there are no
// cloud SDKs. Credential values, subject tokens and JWT-SVIDs are secrets:
// they are never logged, never put in errors and never written to the audit
// log (SEC-06).
package credentials
