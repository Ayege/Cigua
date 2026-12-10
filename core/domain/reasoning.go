package domain

// Encrypted reasoning items (B208, ADR-0049). Providers return a model's
// hidden reasoning as an opaque, encrypted value the client sends back on
// later turns. Such a value can be replayed into another session, user or
// model (arXiv 2608.09867, 2026-08-10); the guard records which ones it saw
// issued to an agent, session and model, and finds the others.

// ReasoningItemKind names the field an encrypted reasoning item came from.
type ReasoningItemKind string

// Reasoning item kinds.
const (
	// ReasoningOpenAI is the encrypted_content of an OpenAI Responses (Open
	// Responses) item of type "reasoning".
	ReasoningOpenAI ReasoningItemKind = "openai.reasoning.encrypted_content"
	// ReasoningThinking is the signature of an Anthropic "thinking" block.
	ReasoningThinking ReasoningItemKind = "anthropic.thinking.signature"
	// ReasoningRedacted is the data of an Anthropic "redacted_thinking"
	// block.
	ReasoningRedacted ReasoningItemKind = "anthropic.redacted_thinking.data"
	// ReasoningGemini is the thoughtSignature of a Gemini content part
	// (B243).
	ReasoningGemini ReasoningItemKind = "gemini.part.thought_signature"
	// ReasoningConverseSignature is the signature of a Bedrock Converse
	// reasoningContent.reasoningText block (B243).
	ReasoningConverseSignature ReasoningItemKind = "bedrock.converse.reasoning_text.signature"
	// ReasoningConverseRedacted is the redactedContent of a Bedrock Converse
	// reasoningContent block (B243).
	ReasoningConverseRedacted ReasoningItemKind = "bedrock.converse.redacted_content"
)

// ReasoningItem is one encrypted reasoning item found in traffic. Value is
// opaque and may be large; the core keeps only a keyed hash of it (SEC-08)
// and never logs it.
type ReasoningItem struct {
	Kind  ReasoningItemKind
	Value string
}

// ReasoningKey scopes issued reasoning items: the agent identity, session
// and model of the exchange whose reply carried them. The model is the one
// the request named.
type ReasoningKey struct {
	Agent, Session, Model string
}
