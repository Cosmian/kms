## Bug Fixes

### Azure EKM
- Keep the key id registered in Azure Managed HSM usable after `Re-Key` / `Re-Key Key Pair`. `/metadata` and `/wrapkey` now use the newest generation of the key (found by following the Replacement Object links) and `/unwrapkey` opens data wrapped by any generation, newest first. Previously both returned `KeyDisabled` once the registered key was Deactivated. The Azure identity's grant on the registered key covers its rotation lineage, only through the `/azureekm` routes; a successor owned by another user ends the lineage. After an RSA rotation `/metadata` returns the new public key.
