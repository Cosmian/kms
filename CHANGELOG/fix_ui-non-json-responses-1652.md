## Bug Fixes

### Web UI

- Surface a readable error with the HTTP status and stripped text snippet instead of a raw `SyntaxError` or `TypeError` when a reverse proxy or expired SSO portal answers with a non-JSON 2xx response, and strip HTML from CRL download error responses ([#1652](https://github.com/Cosmian/kms/issues/1652)).
