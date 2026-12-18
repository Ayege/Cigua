package domain

import "time"

// Session assessment across turns (ADR-0036).

// Session detection ids, emitted by the built-in detector SessionDetector.
const (
	DetectionMultiTurnEscalation DetectionID = "CG-MT-001"
	DetectionProbing             DetectionID = "CG-MT-002"
	DetectionSlowExfiltration    DetectionID = "CG-EXF-003"
)

// DetectionProviderHistory is reported by the guard for a request that
// continues a conversation the provider holds (previous_response_id,
// conversation): its earlier turns are not inspected with it (B25). Only a
// profile that lists it gets it.
const DetectionProviderHistory DetectionID = "CG-MT-003"

// DetectionSessionBound is emitted by SessionDetector for a turn whose
// session the store cannot track: its identity holds as many live session
// keys as -session-max-per-agent allows (B505, decided 2026-12-17: fail
// closed). Without it the identity's new sessions were decided turn by turn.
// Unlisted, it takes the profile's default action, except for the anonymous
// identity every caller without one shares, which it flags.
const DetectionSessionBound DetectionID = "CG-MT-004"

// SessionDetector names the built-in detector of session signals.
const SessionDetector = "cigua-session"

// SessionPolicy turns on session assessment for a profile and sets its
// thresholds. The zero value is off; zero fields take the defaults.
type SessionPolicy struct {
	Enabled bool
	// Floor is the score at or above which a turn counts as suspicious, and
	// personal data counts toward slow exfiltration (default 0.2).
	Floor float64
	// MinTurns suspicious turns among the last Window distinct turns
	// (defaults 3 and 6), with a rise of at least MinRise (default 0.1),
	// trip CG-MT-001.
	MinTurns, Window int
	MinRise          float64
	// MaxBlocks blocked prompts of a session, or MaxIdentityBlocks of an
	// identity, within BlockWindow trip CG-MT-002 (defaults 3, 10, 10 min).
	MaxBlocks, MaxIdentityBlocks int
	BlockWindow                  time.Duration
	// ExfilCount unredacted personal-data passes within TTL trip CG-EXF-003
	// (default 5).
	ExfilCount int
	// TTL is how long a session is kept after its last turn (default 30 min).
	TTL time.Duration
}

// WithDefaults returns s with zero fields set to their defaults.
func (s SessionPolicy) WithDefaults() SessionPolicy {
	if s.Floor <= 0 {
		s.Floor = 0.2
	}
	if s.MinTurns <= 0 {
		s.MinTurns = 3
	}
	if s.Window <= 0 {
		s.Window = 6
	}
	if s.Window < s.MinTurns {
		s.Window = s.MinTurns
	}
	if s.MinRise <= 0 {
		s.MinRise = 0.1
	}
	if s.MaxBlocks <= 0 {
		s.MaxBlocks = 3
	}
	if s.MaxIdentityBlocks <= 0 {
		s.MaxIdentityBlocks = 10
	}
	if s.BlockWindow <= 0 {
		s.BlockWindow = 10 * time.Minute
	}
	if s.ExfilCount <= 0 {
		s.ExfilCount = 5
	}
	if s.TTL <= 0 {
		s.TTL = 30 * time.Minute
	}
	return s
}

// MaxSessionTurns bounds the turns of each direction a session keeps, so a
// session keeps at most MaxSessionTurns times the four directions (B348).
const MaxSessionTurns = 16

// SessionTurn is what a session keeps of one turn: never the text (SEC-08).
type SessionTurn struct {
	At time.Time
	// Hash is the first 16 bytes of the SHA-256 of the direction and the
	// inspected text: it recognizes a resent turn.
	Hash      [16]byte
	Direction Direction
	Level     float64 // highest suspicious score, 0 when none reached the floor
}

// SessionState is the state of one session (or, for probing, one identity,
// or, for a provider's reply, the link to its conversation).
type SessionState struct {
	Turns  []SessionTurn
	Blocks []time.Time // prompts blocked by other detections
	Exfil  []time.Time // unredacted personal data that passed
	Last   time.Time
	// Link is the conversation a provider's reply belongs to (a hash, never
	// the reply id itself), so a request that continues the reply continues
	// the conversation (B25).
	Link string
}

// SessionFacts summarize a session for one decision (Rego input.session).
type SessionFacts struct {
	Turns          int     // distinct turns kept
	Suspicious     int     // suspicious turns among the last Window
	Rise           float64 // latest suspicious level minus the lowest of them
	Blocks         int     // blocked prompts of the session within BlockWindow
	IdentityBlocks int     // blocked prompts of the identity within BlockWindow
	Exfil          int     // unredacted personal-data passes within TTL
}
