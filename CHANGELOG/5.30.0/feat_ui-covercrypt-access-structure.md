## Features

### Web UI

- Add a Covercrypt "Access Structure" page (`/ui/cc/access-structure`, Covercrypt menu): re-key or prune an access policy,
  add, rename, disable or remove an attribute, and add an anarchic or hierarchical dimension (one encryption hint per
  attribute). It mirrors `ckms cc keys rekey/prune` and `ckms cc access-structure add-attribute/rename-attribute/disable-attribute/remove-attribute/add-dimension`
  and uses the `*_cc_*_ttlv_request` WASM exports. `access-structure view` (reads a key file) has no UI counterpart.

## Testing

### Web UI

- Add an E2E flow adding a dimension and an attribute through the new page, and the page to the route smoke test.
