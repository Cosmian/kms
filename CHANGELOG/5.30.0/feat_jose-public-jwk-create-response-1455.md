## Features

- JOSE `POST /v1/crypto/keys` now returns the public JWK members (`x`, `y` for EC/OKP, `n`, `e` for RSA) of generated key pairs, matching `/.well-known/jwks.json` ([#1455](https://github.com/Cosmian/kms/issues/1455)).
