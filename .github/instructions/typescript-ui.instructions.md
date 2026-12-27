---
name: 'TypeScript Web UI'
description: 'React 19 + Ant Design 5 + Tailwind 4 conventions for the KMS Web UI'
applyTo: 'ui/src/**/*.{ts,tsx}'
---

# Web UI conventions

Every UI feature ships positive, negative and edge tests: see `.github/instructions/rust.instructions.md` § Positive, negative and edge tests.

## Stack

- **React 19** with functional components and hooks only (no class components).
- **Vite 7** for bundling — use `import.meta.env` for environment variables.
- **Ant Design 5** for UI components — prefer AntD components over custom implementations.
- **Tailwind CSS 4** for utility styling — no inline `style={}` props.
- **pnpm** as package manager (not npm or yarn).

## FIPS guard pattern

Non-FIPS features (PQC, Covercrypt, AES-XTS) must be wrapped with a FIPS detection guard:

```tsx
{!isFips && <NonFipsFeatureComponent />}
```

Never expose non-FIPS algorithms in the UI when running in FIPS mode.

## TypeScript strictness

- **No `any` type** — use proper interfaces, generics, or `unknown` with type guards.
- Enable all strict checks (`strict: true` in `tsconfig.json`).
- Prefer `interface` over `type` for object shapes.

## Testing attributes

- Add `data-testid` on **every interactive element** (buttons, inputs, selects, links).
- Format: `data-testid="feature-action"` (e.g., `data-testid="symmetric-create-key"`).

## User-facing text and storage

- Every user-facing string (labels, toasts, error messages shown to the user, `aria-label`, link text) comes from `useTranslation()`; never hardcoded English, including inside `throw new Error(..)` messages that reach the UI. Conventions and parity across every shipped locale: `i18n.instructions.md`.
- No `console.log` / `console.debug` in committed code (`console.warn` / `console.error` for real faults only). Never put tokens, keys or secrets in `localStorage`, `sessionStorage` or cookies (today only `darkMode`, `locale` and the Server Health auto-refresh period `serverHealthRefreshSeconds` are stored).
- External links with `target="_blank"` carry `rel="noopener noreferrer"`.

## WASM integration

- KMS client logic comes from `cosmian_kms_client_wasm` (compiled from `crate/clients/wasm/`).
- WASM module is loaded asynchronously — handle loading states.

## Actions structure

Find forms under [ui/src/actions/](../../ui/src/actions/). Follow imports in [App.tsx](../../ui/src/App.tsx) to match a route to its form.

> For deeper guidance on patterns and component structure, run `/react-ant-patterns`.
