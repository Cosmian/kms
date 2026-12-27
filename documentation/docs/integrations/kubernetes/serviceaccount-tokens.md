# Authenticate Kubernetes workloads with ServiceAccount tokens

A workload running in Kubernetes can authenticate to the Eviden KMS with its **projected ServiceAccount
token**, without any provisioned secret. The kubelet mounts a short-lived JWT, minted for the KMS audience, in
the pod; the workload sends it as a bearer token; the KMS validates it against the cluster's public signing keys
and identifies the workload by the token's `sub` claim, `system:serviceaccount:<namespace>:<name>`. Access
rights are then granted per workload.

ServiceAccount tokens carry no `email` claim, so the KMS accepts them only when started with
`--jwt-subject-auth` (see [Tokens without an email claim](../../configuration/authentication.md#tokens-without-an-email-claim)).

![Kubernetes ServiceAccount token authentication to the Eviden KMS](diagrams/serviceaccount-tokens_overview.svg)

---

## Prerequisites

| Requirement | Details |
|---|---|
| Eviden KMS | Started with `--jwt-subject-auth`, reachable from the workload pods |
| Kubernetes cluster | ServiceAccount token projection and issuer discovery (stable since Kubernetes v1.21) |
| JWKS reachable by the KMS | `/openid/v1/jwks` of the API server, or the public OIDC issuer of a managed cluster |

---

## Find the issuer and the JWKS URI

The KMS compares the token's `iss` claim with the configured issuer, so copy the issuer exactly:

```bash
kubectl get --raw /.well-known/openid-configuration | jq -r .issuer
kubectl get --raw /.well-known/openid-configuration | jq -r .jwks_uri
```

The KMS fetches the JSON Web Key Set without credentials. Either:

- let anonymous clients read the discovery documents. The default `system:service-account-issuer-discovery`
  ClusterRole is bound to ServiceAccounts only; bind it to `system:unauthenticated` when your security policy
  allows it:

    ```bash
    kubectl create clusterrolebinding kms-oidc-discovery \
      --clusterrole=system:service-account-issuer-discovery \
      --group=system:unauthenticated
    ```

- or use the public OIDC issuer URL that managed clusters (EKS, GKE, ASK) publish, and its JWKS URI.

When the KMS fetches the JWKS from the in-cluster API server URL (`https://kubernetes.default.svc/...`), the
cluster CA must be in the trust store of the KMS container: the fetch verifies the server certificate.

---

## Configure the KMS

Declare the cluster as a JWT provider, **with an audience**, and enable `--jwt-subject-auth`:

=== "Command line"

    ```bash
    cosmian_kms \
      --jwt-auth-provider="https://kubernetes.default.svc.cluster.local,https://kubernetes.default.svc/openid/v1/jwks,cosmian-kms" \
      --jwt-subject-auth
    ```

=== "kms.toml"

    ```toml
    [idp_auth]
    # issuer,jwks_uri,audience
    jwt_auth_provider = ["https://kubernetes.default.svc.cluster.local,https://kubernetes.default.svc/openid/v1/jwks,cosmian-kms"]
    jwt_subject_auth = true
    ```

The server refuses to start when `--jwt-subject-auth` is set and a `jwt_auth_provider` entry has no audience:
without it, a token minted for the API server or another service could be replayed against the KMS.

---

## Mount the token in the workload

Request a token for the KMS audience with a projected volume:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: velo-client
  namespace: velo
spec:
  serviceAccountName: svc
  containers:
    - name: app
      image: <your-image>
      volumeMounts:
        - name: kms-token
          mountPath: /var/run/secrets/tokens
          readOnly: true
  volumes:
    - name: kms-token
      projected:
        sources:
          - serviceAccountToken:
              path: kms-token
              audience: cosmian-kms
              expirationSeconds: 3600
```

The `audience` must be one of the audiences configured on the KMS provider. Send the token in the
`Authorization` header of every KMS request:

```bash
curl -s -X POST https://kms.example.com/kmip/2_1 \
  -H "Authorization: Bearer $(cat /var/run/secrets/tokens/kms-token)" \
  -H "Content-Type: application/json" \
  -d @request.json
```

![A workload authenticates to the KMS with its projected ServiceAccount token](diagrams/serviceaccount-tokens_token-flow.svg)

The kubelet rotates the token when it is older than 80% of its lifetime or older than 24 hours. Read the token
file again before each request, or periodically (for example every 5 minutes), never once at startup.

---

## Grant access rights

The workload's KMS user is the token's `sub` claim, `system:serviceaccount:<namespace>:<name>`. For the pod
above, grant rights to `system:serviceaccount:velo:svc`:

```bash
ckms access-rights grant system:serviceaccount:velo:svc --object-uid <OBJECT_UID> get encrypt decrypt
```

When the cluster is not the first `jwt_auth_provider` entry, the user is suffixed with the issuer, like an
email: `system:serviceaccount:velo:svc#https://kubernetes.default.svc.cluster.local`. ServiceAccount names are
not unique across clusters, so each cluster needs its own issuer (`--service-account-issuer` of the API
server): the KMS refuses to start when two `jwt_auth_provider` entries share an issuer and `--jwt-subject-auth`
is set.

---

## Troubleshooting

| Symptom (KMS log) | Cause and fix |
|---|---|
| `No email in JWT` | `--jwt-subject-auth` is not set. |
| `bad JWT` | Signature, issuer, audience or expiry check failed: compare the issuer with `kubectl get --raw /.well-known/openid-configuration`, the projected `audience` with the provider audience, and check that the KMS can reach the JWKS URI. |
| `JWT identified by its 'sub' claim must carry a non-empty 'aud' claim` | The token has no audience: set `audience` in the projected volume. |
| Startup error: `jwt_subject_auth` requires an audience on every `jwt_auth_provider` | Append the audience to every `--jwt-auth-provider` entry (`issuer,jwks_uri,audience`). |
| Startup error: `jwt_subject_auth` requires a distinct issuer on every `jwt_auth_provider` | Two clusters share an issuer; give each cluster its own service account issuer. |
| Legacy secret-based token rejected | Tokens stored in `kubernetes.io/service-account-token` Secrets have no `exp` and another issuer; use a projected token. |
| `External identity collides with the KMS default_username` | The `sub` equals the server's `default_username`; rename one of them. |

---

## Security notes

- `--jwt-subject-auth` is global: every configured `jwt_auth_provider` then authenticates its email-less tokens
  by `sub`. Enable it only when the `sub` values of every provider can be trusted as KMS user names.
- An audience is mandatory on every provider, and every token must carry a non-empty `aud` claim. Use an
  audience dedicated to the KMS (`cosmian-kms`), never the API server's default audience (the issuer URL):
  every pod's automounted token carries that one.
- Tokens are validated offline: deleting a Pod or a ServiceAccount takes effect only when its tokens expire.
  Keep `expirationSeconds` short.
- Each cluster must have its own issuer: subjects are only unique per issuer.
- A verified `email` always takes priority over `sub`; an unverified email is rejected.
- SPIRE is an alternative: with its Kubernetes workload attestor and `--jwt-svid-auth`, workloads present
  JWT-SVIDs (`sub = spiffe://<trust-domain>/ns/<ns>/sa/<sa>`) instead. It needs SPIRE in the cluster.
