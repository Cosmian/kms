## Features

### HSM

- Check `hsm_transport_key` at startup: the server refuses to start when a slot of a configured HSM instance holds no copy of the newest generation of the transport key. Until now the first Encrypt or Decrypt on a sensitive HSM key of that slot failed instead. **Upgrade action:** load the copy of the transport key (AES key, or public key of the RSA/EC pair) on every configured slot before restarting.
