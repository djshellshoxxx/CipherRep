# Circuit Drift Labs branding and navigation

[CDL homepage](https://djshellshoxxx.github.io/circuitdriftlabs/) · [All public projects](https://djshellshoxxx.github.io/circuitdriftlabs/#projects)

## Required identity

This repository belongs to the owner's Circuit Drift Labs portfolio. Keep its product name, licensing, development status and functional behavior intact.

Use the existing official waveform mark in [branding/cdl-mark.svg](branding/cdl-mark.svg). It is copied unchanged from the public homepage's `assets/mark.svg`, source blob `8b2dc2e2ae48bd667cf089bf8bd3155d8588dcdf`. Do not substitute a generated or approximate mark.

The [shared web tokens](branding/cdl-theme.css) use the approved CDL background `#0E1116`, panel `#171B22`, border `#2A303A`, primary accent `#E8532A`, secondary accent `#4FB6C4`, text `#E6E8EC`, muted text `#8A929E`, success `#7BC96F`, and warning `#F2C14E`. Use local/system font fallbacks. Retain accessible user-selected themes and existing product-specific exceptions.

## Every user-facing page

- Include a visible official logo and a descriptive **Circuit Drift Labs** link to `https://djshellshoxxx.github.io/circuitdriftlabs/`.
- Put the identity in the existing shared header/footer or application layout so nested routes, help and error pages inherit it.
- Provide a link to the complete public project index at `https://djshellshoxxx.github.io/circuitdriftlabs/#projects`.
- Bundle logo and stylesheet locally and include them in build/copy manifests and offline caches where applicable. Do not load branding scripts, fonts or images from external hosts at runtime.
- Keep navigation available without JavaScript where the platform permits. Use descriptive link text, keyboard focus, readable contrast and layouts that work on small screens.
- Preserve CSP, offline behavior, privacy requirements, application controls and meaningful light/high-contrast modes. Record any existing protected navigation boundary that requires a dedicated exit flow rather than weakening it.

Use relative asset paths appropriate to the deployed page and its base path. A reusable static footer is:

```html
<footer class="cdl-brand">
  <a href="https://djshellshoxxx.github.io/circuitdriftlabs/">
    <img src="branding/cdl-mark.svg" width="32" height="32" alt="">
    <span>Circuit Drift Labs</span>
  </a>
  <a href="https://djshellshoxxx.github.io/circuitdriftlabs/#projects">All projects</a>
</footer>
```

Load the local stylesheet from the page's head. Frameworks should render this through their shared layout. Native applications should use their established theme/asset APIs and open the homepage only after a user activates the link; no network work belongs in audio callbacks.

## Catalog and verification

Every public project must remain listed on the [CDL homepage](https://djshellshoxxx.github.io/circuitdriftlabs/#projects), with its exact repository URL and a documented project-page URL when available. Private repository details stay private. A repository entry does not imply a stable release or a security audit.

Before publishing page changes, check nested routes and asset resolution, keyboard/mobile layout, and the current deployment. Verify builds and native hosts when their UI code changes. Static source review is not browser, platform or hardware verification.

Canonical public guidance: [Circuit Drift Labs BRAND.md](https://github.com/djshellshoxxx/circuitdriftlabs/blob/main/BRAND.md).
