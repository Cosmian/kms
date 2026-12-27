## Bug Fixes

### Authentication

- API token authentication answers `503 Service Unavailable` instead of `401 No authentication provided.` when the API token key cannot be read because the database is unreachable, so clients and load balancers fail over instead of treating an outage as bad credentials. A missing or wrong token still gets `401` ([#1759](https://github.com/Cosmian/kms/issues/1759), part of [#1764](https://github.com/Cosmian/kms/issues/1764)).
