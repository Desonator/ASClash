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
require router access or write screenshots into the repository.

| View | Behaviors covered |
| --- | --- |
| status | Three independent CIDR disclosures, keyboard controls, mobile AND rows, Smart leader and service actions |
| settings | One visible category, search, single undo, five proxy modes, automatic interfaces, filtering 138 interfaces, hidden validation errors, rollback and save retry |
| config | YAML search, wrapping, comparison, unload warning, full-screen editing, undo and Fake-IP preview cancellation |
| diagnostics | Problem filter, DNS retry over TCP, expanded help, failed refresh and recovery, copying a report |
| log | Warning filter, highlighted matches, row and bulk copy, full screen, pause and scroll position |

The runner checks English and Russian, light and dark themes, and widths of
320, 360, 768, 1024 and 1280 CSS pixels. The 1024 case reserves space for a
sidebar. These checks exercise DOM behavior and layout. They do not cover
real router RPC, third-party theme CSS or a physical phone keyboard.
