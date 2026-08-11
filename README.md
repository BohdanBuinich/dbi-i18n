# DBI i18n Patch

Patches DBI 898 to load runtime translations from the SD card. It also
repairs DBI's embedded bitmap font, which is missing Ukrainian glyphs.

## Supported Version

This patcher supports **DBI 898 only**. It is complete and suitable for regular
use with that release.

Later DBI versions removed the function used by the current runtime hook. They
require a new patching approach and are not supported.

## Install

Requirements:

- Python 3.12 or newer
- [devkitA64](https://devkitpro.org/) installed at `/opt/devkitpro`

Install the Python dependency:

```sh
python3 -m pip install -r requirements.txt
```

## Patch DBI

Place the original DBI 898 NRO in `bin/`, then run:

```sh
python3 tools/patch_dbi.py \
  --nro bin/DBI.898.ru.nro \
  --output bin/DBI.898.patched.nro \
  --debug none
```

Copy the patched NRO to the Switch. Copy a compatible translation table to:

```text
sdmc:/switch/DBI/translation.bin
```

The table may contain any language pair. Matching uses the exact UTF-8 source
text.

## Debug Modes

| Mode | Behavior |
| --- | --- |
| `none` | Disable runtime diagnostics |
| `console` | Emit trace markers through `OutputDebugString` |
| `file` | Append missing strings to `missing_translations.csv` |
| `both` | Enable console and file diagnostics |

File diagnostics are written to:

```text
sdmc:/switch/DBI/missing_translations.csv
```

## Project layout

```text
src/dbi_i18n/
    header.py        NRO0 header parsing
    nacp.py          NACP version/author metadata
    layout.py        file-section layout and code-cave discovery
    linking.py       AArch64 branch-with-link encoding and patching
    signatures.py    byte-pattern signatures for DBI's core helpers
    hooks.py         hook-site discovery and address resolution
    font.py          embedded bitmap font discovery and glyph patching
    asm/             generated hook assembly, linker script, devkitA64 toolchain
    patch.py         end-to-end patching workflow
    cli.py           command-line entry point
```

## Verify

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q src tools tests
```

With the `dev` extra installed (`pip install -e .[dev]`):

```sh
ruff check src tests tools
mypy
```

## Credits

Thanks to [Morce3232](https://github.com/Morce3232/) for the inspiration.

Thanks to [dev-chin](https://github.com/dev-chin/) for identifying that
launcher-reused memory can leave the runtime hook's BSS state holding a
previous homebrew app's leftover bytes.
