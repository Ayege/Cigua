package credtest

// AWSSecret is a fixture AWS secret access key. SigV4's first HMAC key is
// "AWS4" and the secret, and FIPS 140-only mode refuses HMAC keys under 112
// bits, so a fixture secret needs at least 10 characters (real ones have 40).
const AWSSecret = "test-secret-access-key" // #nosec G101 -- a test fixture, not a credential
