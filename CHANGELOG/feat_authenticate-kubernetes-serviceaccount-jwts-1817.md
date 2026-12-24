## Features

### Authentication

- New opt-in server flag `--jwt-subject-auth` (env `KMS_JWT_SUBJECT_AUTH`, `[idp_auth] jwt_subject_auth`): a JWT with no `email` claim, such as a Kubernetes projected ServiceAccount token, is authenticated as its `sub` claim (`system:serviceaccount:<namespace>:<name>`, suffixed `#<issuer>` for secondary providers), so access rights can be granted per workload. The token must carry a non-empty `aud` claim and a non-blank `sub`; a verified `email` still takes priority, and SPIFFE subjects keep the JWT-SVID identity when `--jwt-svid-auth` is also set. The server refuses to start when the flag is set and a `--jwt-auth-provider` has no audience, or two providers share an issuer. Without the flag, behavior is unchanged ([#1817](https://github.com/Cosmian/kms/issues/1817))

## Documentation

- New how-to "Authenticate Kubernetes workloads with ServiceAccount tokens" and a "Tokens without an email claim" section in the authentication page ([#1817](https://github.com/Cosmian/kms/issues/1817))

## Testing

- Test-vector identities accept a bearer `access_token` instead of a client certificate; new vector `access_control/jwt_subject_identity` ([#1817](https://github.com/Cosmian/kms/issues/1817))

---

Closes #1817
