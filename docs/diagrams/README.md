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
`74e44e1ab2571801cb80972839e20bae185c6276`. Their SHA-256s:

| File | SVG | PNG |
|------|-----|-----|
| `d-a-overview` | `4aa77c68e2301da8d6fc2f06200a5a687b54b486e8cd0b5757693113dce486b9` | `f1a1cb987643923572fbd8c0891fd704b2696ff7441c35503d043763759934d0` |
| `d-a-system-context` | `dd810177845d7e0ce707f95140d17811a5547a73a0859007b31dfd84e6644b44` | `2b607f27dc71fdddfe72fcf1324f9979c0162552693778a03d528a50138cbf92` |
| `d-b-tool-call` | `2255d23eceb688708f033c01db711f5c1628e8c3f46de7b2d9f07b663581b28d` | `83b31fb01592fbcca41cc5b58d374b509d7c2cd35e3a4cc2605c6e53e729631e` |
| `d-c-evidence-path` | `885a6db4956dcfc7da250517e0738bce083a18eefdac9d212f17b4f226913198` | `efa9214d109c4f4567dd1fc48921fed1ec17e827e59916c0d16750e215518494` |
| `d-d-finding-lifecycle` | `3df010e59aef19c410bf3a535b8c7e3b12851246ed4f9dceb753377a1b17066e` | `345dbffc7ae6a214754d63c12e7034bf02ffa8d9b02a39b167737ee0a03a122b` |
| `d-e1-solo` | `cf55ddfe1cb442d2b448b406b49fbb56442c80868e9381194e96050ab8e822a6` | `75527aa331dbdbddee664ad7ec5b04015af08a23e9db26b769085e08b18027dd` |
| `d-e2-sift-windows-remnux` | `a9a9a89a5db992a73f9380447e62027d406649162ca2ae6d8d3f044cb5387637` | `e0a10fbd9e62f3e96bbf7e70732fab6c5d6ba570426e22fc3be7bf7ec8ce8e97` |
| `d-e3-remote-client` | `044bc9f47f31c0382da4bbd525e476e7edc0dd4d9ee749767d67999e46158df2` | `3490ce6a189c34bf3a71464899f6a1e6dcb2de2d2b62c5ca2fe9d72cd2504b1d` |
| `d-e4-multi-examiner` | `d0430761e5d0321eda9639bc894560f3074c11434439777b3412de002d61dafd` | `7bd526244c8ec04f695b076dd77171fc49fb84603e2fe6bb391d0876fcc2a153` |
| `d-f1-install` | `ec48996bbfd5cee4af53fd8e4665a3c169b5385ddca467b83adeb0309522aede` | `655f25d3b1587994ca2ad0779bd645307df0d6ce37e72296882fb207b21b1391` |
| `d-f2-update` | `e0737b8308756acb1c148eb3ebf8d075e9a83ccfed1cbfef32af8c63d0631d00` | `5e4e7174eddaf9510c201762d4da3847f44f0e693ceb97b9688fffa5cb11e978` |
| `d-f3-windows-join` | `55f94df1f7edee970c043c6e337b3fa4dd1ae2e2ca6e835550e3b04e4da7c197` | `0051ab59b24733dc2ebbf13ee2acad472c1a2d667d257fb72771fde69e183a0e` |
| `d-g-case-folder-audit` | `658e303db5f8e1c2b47d45782e74752401f707f3ad186747ae98dd7d777ef167` | `3a73ac18ac0a2e323b957aede105c82cb79c935d7596a764c9a865766b0f5f5e` |
