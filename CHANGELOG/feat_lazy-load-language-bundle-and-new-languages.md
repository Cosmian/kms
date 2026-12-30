## Refactor

### UI
- Split non-default Web UI locales (`zh-CN`, `ja`) into on-demand Vite chunks while keeping `en` and `fr` in the initial bundle, and add `pnpm run check:locales` for bundle parity ([#1942](https://github.com/Cosmian/kms/issues/1942))
