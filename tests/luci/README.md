# LuCI regression tests

Run the Node tests from the repository root. The build workflow runs the same
`tests/test-*.js` files, including the CIDR disclosure and refresh checks.

```sh
for test in tests/test-*.js; do node "$test" || exit 1; done
```

## Browser checks

The separate browser suite uses Node.js, Playwright Core and a locally installed
Chrome. To keep dependencies outside the checkout, run these commands from the
repository root in PowerShell.

```powershell
$tools = '../ASClash-artifacts/.luci-browser-test'
npm install --prefix $tools --no-save playwright-core@1.65.2
$env:NODE_PATH = (Resolve-Path "$tools/node_modules").Path
node tests/luci/browser.cjs
```

On Linux, use the same npm command with a directory of your choice and set
`NODE_PATH` to its absolute `node_modules` directory. Override the Playwright
channel with `LUCI_BROWSER` if needed. Pass one or more view names to run a
subset, for example `node tests/luci/browser.cjs status settings`.

Each scenario starts in a new browser context. The runner serves the local
LuCI sources, Ace assets and Russian translations, with simulated RPC responses
and a sticky header. It blocks requests outside the test origin. It does not
require router access. By default the suite writes no screenshots.

To review the rendered Minimal + Hybrid pages, set `LUCI_SCREENSHOTS` to an
absolute directory outside the checkout. Russian scenarios save full-page
PNGs at 1280 and 360 pixels in both themes before interacting with the page.
The images use fixture data. The browser checks cover shared surfaces, link
colors, responsive layouts and controls with valid target IDs.

| View | Behaviors covered |
| --- | --- |
| status | Three independent CIDR disclosures, keyboard controls, mobile AND rows, single-line counters, Smart leader, service actions, repository lock and candidate YAML editing |
| settings | Horizontal navigation, responsive traffic summary, one visible category, search, single undo, five proxy modes, automatic interfaces, filtering 138 interfaces, hidden validation errors, rollback and save retry |
| config | Source tabs, stale URL previews, isolated undo, YAML search, zoom, wrapping, comparison, unload warning, full-screen editing, undo and Fake-IP preview cancellation |
| diagnostics | Responsive summary, problem filter, DNS retry over TCP, expanded help, failed refresh and recovery, copying a report |
| log | Responsive columns, unread entries, warning filter, cross-column matches, row and bulk copy with clipboard fallback, full screen, pause and scroll position |

Set `LUCI_SCREENSHOTS` to an output directory to capture the five Russian
views at 360 and 1280 pixels in both themes. Full-page captures keep action
bars in document flow and show desktop YAML tools expanded. Interaction
checks run with the original sticky behavior. They verify the gradient stays
behind controls, opening interfaces preserves the route diagram width,
and actionable diagnostics precede the overview.

The runner checks English and Russian, light and dark themes, and widths of
320, 360, 768, 1024 and 1280 CSS pixels. The 1024 case reserves space for a
sidebar. These checks exercise DOM behavior and layout. They do not cover
real router RPC, third-party theme CSS or a physical phone keyboard.
