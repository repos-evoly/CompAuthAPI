# Company Gateway session hardening

## Release preparation

Keep web, admin CMS, CompAuth, CompGate and the mobile BFF on compatible releases. Schedule a coordinated cutover with financial submissions paused. Back up the two databases, settings and releases. Review the migrations on a restored copy before UAT. A downgrade cannot recover revoked sessions.

* Generate a separate 3072-bit RSA pair for each environment in a restricted workspace. From CompAuthAPI, run `python scripts/provision_session_keys.py Staging` or `python scripts/provision_session_keys.py Production` with Python and cryptography installed. The script expects the sibling CompGateApi checkout and refuses tracked files or existing keys. Run once per environment, then distribute the same settings to all nodes of that environment. Never commit these files. Restrict file access to the service and deployment identities.
* Only CompAuth receives `Jwt.PrivateKeyPem`. CompGate receives `Jwt.PublicKeyPem`. Match issuer and audience across the pair. Existing service-token keys have a separate purpose. Do not mix these with user signing keys. Verify the correct environment-specific settings file is loaded. Do not ship private keys from other environments in published artifacts.
* Check the configured CompGate base URL in CompAuth and AuthApiBase in CompGate. Each must reach the corresponding environment. Use private authenticated TLS links wherever available. If CompAuth has multiple instances, use a shared protected ASP.NET Data Protection key ring for password proofs.
* Review and apply only the intended migrations after verifying prior migration history. CompAuth uses 20261228084240_SecureSessionsAndAudit. CompGate uses 20261228084242_CorrelateSecurityAudit. The Auth migration invalidates prior sessions and clears legacy refresh credentials. Users must sign in again. Do not restore old tokens.
* Update both APIs and the BFF before reopening clients. Release compgateway2 and the admin CMS together with these changes. Update the Expo app for the matching inactivity rules. No new CMS page is required.
* Restrict the admin CMS to HTTPS. It still calls APIs directly and uses browser-readable cookies. Moving its credentials to HttpOnly cookies would require a server-side proxy for its authenticated requests.

## Behavior and verification

Verify password plus Authenticator for an approved company, a restricted company, a bank administrator with an active global role, and a mobile device. Test initial enrollment and recovery as well. Confirm that an existing active session blocks a second login.

Access tokens expire in five minutes by default. Clients renew around one minute before expiry during active use. Refresh never extends the idle deadline. The server rejects sessions after five minutes without an accepted activity heartbeat or three hours since login. Each refresh credential is single-use. Reuse revokes that session. Test logout and immediate sign-in from a second device.

In UAT, exercise simultaneous tabs routed through both web nodes and an interrupted refresh. The web single-flight cache is per process. Web Locks serialize normal browser heartbeats where supported. A duplicate refresh across nodes or a lost response can still require a fresh sign-in. Verify an idle screen cannot perform a protected action.

Test missing permissions, inactive company, CompAuth outage and audit-storage failure using isolated fixtures. Confirm rejected writes do not reach a bank adapter. Confirm a valid test transfer links to the correct user and bank reference. Check API latency and audit volume under load.

## Investigation

Use UTC throughout. Find the transfer in CompGate AuditLogs by TransactionId and Path, then use SessionCorrelationId to locate CompAuth SecurityAuditEvents. LoginEventId refers to UserLoginEvents where one was recorded. TokenId is the JWT identifier, never the token. CorrelationId is the request trace for matching calls, not proof of identity. Authenticated mutations have a started record before execution and a final HTTP outcome. A start without a final event must be reconciled against banking records before retrying. An HTTP success alone does not prove settlement.

Monitor TOKEN_REUSE_DETECTED, NEW_DEVICE, CONCURRENT_SESSION_DENIED, SESSION_ADDRESS_CHANGED, MFA_REJECTED and critical audit write failures. These are events for monitoring, not outbound notifications. Restrict access to audit data. Set retention and archival policies before production, including disposal of expired ConsumedRefreshTokens after their session expiry. Existing historical logs and exposed credentials are not remediated by this change.

## Network attribution

No forwarded header is trusted by default. Ip and PeerIp record the immediate socket peer. A reverse proxy may be that peer. Do not treat that address as a customer's public IP, or a device reference as proof of a specific person.

Only configure ClientIpTracking.TrustedProxies with exact immediate proxy IPs after confirming the trusted chain strips client-supplied identity headers and overwrites X-Verified-Client-IP, X-Verified-Client-Port and X-Waf-Request-Id. The application proxies do not relay arbitrary incoming identity headers. End-to-end public IP attribution needs verified propagation on every hop. Test geofencing before rollout. If BypassPrivateIps is enabled and the peer is an internal proxy, location enforcement may be bypassed until trusted client IP forwarding is configured.

## Company web browser binding

CompGateway2 uses Web Crypto and IndexedDB to keep a non-exportable P-256 signing key per browser profile and origin. The company login and Authenticator verification must use the same key. Protected fetches sign the session marker, method, path and query, content type, body digest, timestamp and a fresh nonce. The readable cgBinding cookie is a correlation hash. Credentials remain HttpOnly.

Next verifies the signature before translating the route. The APIs authenticate the translated request with a server-only HMAC, including its audience and bearer digest. CompAuth checks the browser key and records a single-use nonce across nodes. A refresh has its own nonce namespace so an automatic refresh and its original request can both complete. Replays are rejected even across replicas. This is an application-specific protocol. Compromise of a trusted relay server, malicious same-origin JavaScript or malware controlling the original browser is outside its protection.

### Coordinated rollout

1. Start on UAT over trusted HTTPS. Plain HTTP on a LAN IP cannot use Web Crypto. Use TLS on internal hops, synchronized clocks (60 seconds allowed), secure cookies and browser storage. Preserve X-CG-Browser on the public route. Strip external X-CG-Relay headers at ingress. Keep API routes private and do not rewrite signed paths, query strings or request bodies.
2. On a fresh workstation with sibling repositories, run python scripts/provision_browser_proof.py Staging from CompAuthAPI once. Repeat separately for Production. Skip this step where provisioned. The command refuses to replace existing keys.
3. Select only the matching appsettings environment for CompAuth, CompGate and CompGate Mobile API. BrowserProof.RelayKey must match on all instances within the environment. The mobile API publish excludes these settings, so mount the matching file at runtime or set BrowserProof__RelayKey privately. Exclude other environments from every release.
4. Supply CG_WEB_PROOF_KEY to each Next server at runtime. Use the matching ignored compgateway2/.env.browser-proof.staging.local or .env.browser-proof.production.local as a Docker --env-file, or explicitly load that file in the PM2 launcher before starting Next. Next does not automatically load this filename. Never use NEXT_PUBLIC for this key or place it in client code.
5. Drain web traffic and stop old sign-ins. Apply CompAuth migration 20261228121329_BindCompanyBrowserProof after SecureSessionsAndAudit. It ends active pre-binding company web sessions. Users must sign in again. Switch CompAuth, CompGate, the mobile API device administration routes and all CompGateway2 nodes together. Do not mix old and new nodes.
6. Use a dedicated test company. Verify login with Authenticator, refresh during activity, data reads, file upload, device management and logout followed by immediate login in a second profile. In an isolated test harness check that copied credentials alone, a different key and replayed signed requests fail with 401. Check company_browser_proof_rejected in Next logs and BROWSER_PROOF_REJECTED or BROWSER_PROOF_REPLAY in relevant server audits. Do not log credentials or raw proofs.

Clearing browser storage loses the private key. The old session may remain until idle expiry or administrative revocation. Do not disable proof validation for recovery.
