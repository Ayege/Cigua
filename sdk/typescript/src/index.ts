// @cigua/scan-api: the client of the Cigua Scan API.
//
// generated.ts (types, one method per operation) is written by hack/sdkgen
// from api/openapi.yaml; runtime.ts is the transport.
export * from "./generated.js";
export { CiguaRefusedError, CiguaUnavailableError, type ClientOptions } from "./runtime.js";
export {
  checkSessionId,
  type ClaimActor,
  type ClaimParent,
  MAX_SESSION_CLAIM_ACTORS,
  MAX_SESSION_CLAIM_TTL,
  MAX_SESSION_ID_LEN,
  MIN_SESSION_KEY_LEN,
  PARENT_SESSION_HEADER,
  SESSION_CLAIM_HEADER,
  SESSION_CLAIM_TYPE,
  SESSION_HEADER,
  SESSION_KEY_NAME_PATTERN,
  type SessionBinding,
  sessionHeaders,
  SessionSigner,
} from "./session.js";
