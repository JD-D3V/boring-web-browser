# The Quartz Prism Mark

Approved 3-facet geometric crystal cube logo for **Boring Browser**.
This is the browser's shipping product mark, not a placeholder.

## Mark geometry and palette

The mark is pure geometric vector art on a 64x64 viewBox with zero
runtime or build-time font dependencies:

- **Obsidian squircle plate (`b-tile.svg`):** 60x60 rounded squircle at
  `(2, 2)`, corner radius `13.5`, matte obsidian fill `#131417` with a
  subtle `0.5`-unit dark chamfer edge `#262932`.
- **Tilted 3-facet Quartz prism cube:** centered at `(32, 32)`, spanning
  `39 x 41` units (`65.0% x 68.3%` of the squircle) across 7 vertices:
  - Top facet (pearl white): `#FFFFFF`
  - Right facet (vivid electric indigo): `#4F46E5`
  - Bottom-left facet (fresh glacier cyan): `#06B6D4`

`source/chromium_doc.ico` and `source/chromium_pdf.ico` are Chromium's
own document icons (BSD licence). Their page silhouettes are kept and
the Chromium emblem is replaced with the Quartz prism tile.

## How the files are made

Two SVG masters drive every product icon slot:

    master/b-tile.svg    obsidian squircle + 3-facet prism, 64 box (app icons and favicons)
    master/b-glyph.svg   standalone 3-facet prism, transparent background, 64 box

From that geometry, `tools/export_brand.py` writes the masters, every
ICO, PNG, `.icon`, SVG logo and the `brand_mark.h` header under
`chromium_src/` and `components/boring/branding/`, so `tools/apply.py`
overlays them onto the build tree. To regenerate and verify:

    python boring-core/tools/export_brand.py
    python boring-core/tools/export_brand.py --check

`--check` regenerates into a temporary directory and compares every
hash against what is checked in, so a hand-edited icon is caught.
`manifest.json` lists every output, its destination in the Chromium tree
and its hash.

Output is deterministic: the same inputs give byte-identical files.

## Small-size optical tuning and OS icon caches

- The 16, 20 and 24 px icons use a full-bleed squircle plate (`64x64`)
  and scale the prism slightly (`1.16x`, `1.12x`, `1.08x`) about
  `(32, 32)` so all three facets remain sharp and unmistakable at
  taskbar and tab-favicon sizes.
- Shared interior facet edges use analytical disjoint multi-facet
  compositing in the rasteriser and subtle interior-only underlaps in
  the SVG and `.icon` outputs so no background seam bleeds through.
- Windows caches shell icons per executable path, so Explorer can keep
  showing an older icon after a rebuild. That is the cache, not the
  build.
