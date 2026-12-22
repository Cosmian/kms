## Features

### Web UI

- Quick jump: press `Ctrl+K` (`Cmd+K` on macOS) or select the new search field in the header to open a search box that opens any page of the left menu. It matches page names, the English names in every language, route names and algorithm aliases (`ml-kem`, `aes`, `x509`, ...), ignores case and accents, and follows the FIPS mode, the enabled features and the Create right, like the left menu. The text you typed is highlighted in bold blue in each result, and pages whose name or section starts with it come before pages that only contain it (`ec` lists the Elliptic Curve pages before `Decrypt`). The search field takes the focus as soon as the box shows, so keys typed right after `Ctrl+K` are kept. It is keyboard-operable (arrow keys, `Enter`, `Esc`), announces the result count to screen readers and ignores `Enter` while an input method (CJK) is composing.
- Header: the logo is followed by a compact `KMS` title on laptop-size screens, and by the full product name on very wide screens (1920 px and above). The search field is centred in the header and shrinks to an icon button on small windows instead of pushing the other controls out of the header. In development mode the "DEV unrestricted mode" notice moved from the header to the top of the page. When the server does not serve `/ui/config`, the same notice now says that the default menu is shown (it was a hover tooltip).

## Testing

- Unit tests for the search ranking, the match highlighting (accents, overlapping words), the shortcut detection, the dialog behaviour (keyboard, IME, FIPS, Create right) and the header title; Playwright spec `quick-jump.spec.ts`, including the focus delay after `Ctrl+K`.
