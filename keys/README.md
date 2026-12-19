# keys/

Run `npm run keys` to generate a test RS256 keypair here (`private.pem`,
`public.pem`). These are local test keys for signing and verifying demo tokens.

They are gitignored and must never be committed. In a real deployment the
authorization server holds the signing key and the resource server fetches the
public key from the issuer's JWKS endpoint.
