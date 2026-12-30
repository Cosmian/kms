## Bug Fixes

- JOSE `POST /v1/crypto/encrypt` with `alg=dir` is faster: the algorithm-policy check no longer copies the whole request (plaintext and AAD), and the returned ciphertext, which is not secret, is no longer zeroized byte by byte when it is dropped.
