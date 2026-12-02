# Diagram sources

Each diagram is one Mermaid file here. The documentation pages include these
files, and the exported images in `docs/images/diagrams/` are rendered from
the same files, so a change is made once.

Every file is included by at least one page. The exported images are for
slides: pages include the `.mmd` sources, never the images.

| File | Diagram | Included in | Exports, for slides (`docs/images/diagrams/`) |
|------|---------|-------------|------------------------------------------------|
| `d-a-system-context.mmd` | System context: the components and how they connect | `architecture.md` | `d-a-system-context.svg`, `.png` |
| `d-a-overview.mmd` | System overview | `index.md` | `d-a-overview.svg`, `.png` |
| `d-b-tool-call.mmd` | One tool call, from the AI client to the tool and back | `architecture.md` | `d-b-tool-call.svg`, `.png` |
| `d-c-evidence-path.mmd` | Evidence: register, ingest, indices, queries | `user-guide.md` | `d-c-evidence-path.svg`, `.png` |
| `d-d-finding-lifecycle.mmd` | A finding's life, from draft to report | `concepts.md` | `d-d-finding-lifecycle.svg`, `.png` |
| `d-e1-solo.mmd` | Deployment: solo analyst | `architecture.md` | `d-e1-solo.svg`, `.png` |
| `d-e2-sift-windows-remnux.mmd` | Deployment: SIFT, Windows and REMnux | `architecture.md` | `d-e2-sift-windows-remnux.svg`, `.png` |
| `d-e3-remote-client.mmd` | Deployment: remote client | `architecture.md` | `d-e3-remote-client.svg`, `.png` |
| `d-e4-multi-examiner.mmd` | Deployment: multi-examiner | `architecture.md` | `d-e4-multi-examiner.svg`, `.png` |
| `d-f1-install.mmd` | Install | `deployment.md` | `d-f1-install.svg`, `.png` |
| `d-f2-update.mmd` | Update | `updating.md` | `d-f2-update.svg`, `.png` |
| `d-f3-windows-join.mmd` | Windows join | `deployment.md` | `d-f3-windows-join.svg`, `.png` |
| `d-g-case-folder-audit.mmd` | Case folder and audit trail | `concepts.md` | `d-g-case-folder-audit.svg`, `.png` |

## Style

Every flowchart uses the same classes, defined at the end of each file, and
has the same legend:

| Class | Used for |
|-------|----------|
| `human` | A person |
| `onbox` | A Valhuntir component |
| `optional` | An optional Valhuntir component |
| `store` | A data store |
| `otherhost` | Another host or service |
| `untrusted` | Untrusted input |

`mermaid-config.json` sets the theme and font for the exported images. The
site uses its own light and dark palette.

## Rendering the images

The exports are drawn with mermaid 11, the major version the site loads, so they
have the site's layout. The current mermaid-cli bundles mermaid 12, which lays
the diagrams out differently, so it doesn't reproduce these files.

The committed images were made this way:

- Renderer: mermaid 11.17.2, from the npm package `mermaid-11.17.2.tgz` (sha512
  `57a2b70bc101744b0f1595d228c25eea9a50384371b87011afd1af1d7e21878ee501b84c443f6a7f8a042bb2e869143150b31af34feab798073bbdda0a578106`).
  Its `dist/mermaid.min.js` has sha256
  `581ed7d74bd9048d0e3a91363927d72ef22942d7722546b27f7cc29e35390eb8`.
- Browser: chrome-headless-shell, Google Chrome for Testing 159.0.8154.6, offline.
- Seed: `mermaid-config.json` sets `handDrawnSeed` to 1. Mermaid draws some
  shapes, such as the rounded person nodes, with a randomized path; the
  default seed, 0, picks a new random seed on every render, so the same source
  gave different files. With a fixed seed those paths are drawn from the same
  seed on every render.
- Config: `mermaid-config.json`, passed whole to `mermaid.initialize()`, with
  `startOnLoad: false` and `securityLevel: "strict"` added.
- SVG: in a page that loads `mermaid.min.js`, read the `.mmd` source and call
  `mermaid.parse(src)`, then `mermaid.render("my-svg", src)`. Insert the result
  into the page and serialize it with
  `new XMLSerializer().serializeToString(svgElement)`. Start the root `<svg>`
  element's `style` attribute with `background-color: white; `.
- PNG: show that SVG as an `<img>` on a white page with no margin, scaled so
  its long side is 2400 px, at device scale 1, and take a screenshot of it with
  chrome-headless-shell (`--default-background-color=ffffffff
  --window-size=<width>,<height> --screenshot=<file>`).

Commit the `.mmd` change and both images together.

The current images were rendered from the sources at vhir commit
`6d4dfed647be2e9c08bb9defdef54eba36619fdd`. Their SHA-256s:

| File | SVG | PNG |
|------|-----|-----|
| `d-a-overview` | `60432b98bb032354a3914fa724c033a6648226084c822a81cc7d55fef3eb5ed4` | `24a2fc2534b149edfc4a739c6a166d3184dcebc0cd97f0b44e1f58488c79614a` |
| `d-a-system-context` | `c59cb3fb4ba09376074eabef6b7aba9453c16f830bc96c30ce39bc86b56c8091` | `a61c1fc15a1a8e5d43e2e2c81f64d2ac86bb9a07781660590978434908350cdf` |
| `d-b-tool-call` | `2255d23eceb688708f033c01db711f5c1628e8c3f46de7b2d9f07b663581b28d` | `83b31fb01592fbcca41cc5b58d374b509d7c2cd35e3a4cc2605c6e53e729631e` |
| `d-c-evidence-path` | `f33fcf93cdf81173c6f4f4ce628b091bc3f0c41b4590692c028bc358c33fb8f0` | `8f4a0da3c1cf2c96d3c82233fa5612398788a28398845bdc3c32bea6d819f6dd` |
| `d-d-finding-lifecycle` | `4cc3ec4d9fcbeec050f84dfd96f0539c2006f7cbc7d6c094a26507fdf272fcf1` | `d9a6c78e2d90865ea96ba37c5a395df72c8f78d4a21502b7c2879d35bb52f9f7` |
| `d-e1-solo` | `0c2203a988b0394baa6abb3b492eca6c40a6d4095510e9c2bf39a2c6616f5b6f` | `43f416633766ccf71ad7d774c4a7a8424b07b83701032aa96905fa78683b45fd` |
| `d-e2-sift-windows-remnux` | `dbbeb1881b98ab559242ede9a54d8c7a27f163b00aad6fb04e6176bb4b3dba24` | `5c5652b6f7051be4a7979a6a71e7a8c48b7322dc812a30387fdb6bd270d9176d` |
| `d-e3-remote-client` | `d433f4ee0e843375f5818956c69bb6f9e530699706bf92d1ac74fb8565271ec5` | `98fb37b4f5fe6c46c1445a18469a19abd419bf683fb19a86b60aebcdca9d8d1a` |
| `d-e4-multi-examiner` | `e85607329e8b7178ab65b4a773c574409fa66f7361d0209c38e807bd28af6b44` | `e4b90d3d8f0a9f71706d9d462bd009cb3681e1d254a94192d9ccc7a3ad5c0d0b` |
| `d-f1-install` | `820914b60f0fe30f3d1ecc7a1069ed4b781f05e657c5890c89dc7919c1d9fbb1` | `89a6c83311fd4f828b33a01aac53208ac4e8e0b742c0bf5fddbd267e13887f36` |
| `d-f2-update` | `b5e97976a5d052e74ed35209b6c548bd82f14328d4d20706f89e66df406aa406` | `c798e9e6fa62f71df8f7852a4a3b2ef5b411911a7b85832f7fff811e491a760b` |
| `d-f3-windows-join` | `55f94df1f7edee970c043c6e337b3fa4dd1ae2e2ca6e835550e3b04e4da7c197` | `0051ab59b24733dc2ebbf13ee2acad472c1a2d667d257fb72771fde69e183a0e` |
| `d-g-case-folder-audit` | `c1ef4b0197e24f521c95d7f042947f18e4ef2c79ea46debbd8cacfaf1c450eda` | `a8975be5521181b912e04f97c7dfcbd34f59ab4b88019db15b0c90610eb69180` |
