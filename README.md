# DBI Translation Patcher

Patches a compatible DBI NRO to load translations from the SD card.

## Requirements

- Python 3.11+
- [devkitA64](https://devkitpro.org/) installed at `/opt/devkitpro`
- Python packages from `requirements.txt`

```sh
python3 -m pip install -r requirements.txt
```

## Usage

```sh
python3 tools/nro_translate_patcher.py \
  --nro bin/DBI.nro \
  --output bin/DBI.patched.nro \
  --debug none
```

The patcher automatically discovers the required AArch64 functions and patch
sites. It also updates the embedded font with Ukrainian glyphs.

## Translation File

Copy a compatible translation table to:

```text
sdmc:/switch/DBI/translation.bin
```

The runtime hook performs exact UTF-8 source-to-target matching. Translation
tables may contain any language pair.

## Debug Modes

| Mode | Behavior |
| --- | --- |
| `none` | Disable runtime diagnostics |
| `console` | Emit trace markers through `OutputDebugString` |
| `file` | Append missing strings to `missing_translations.csv` |
| `both` | Enable console and file diagnostics |

Missing strings are written to:

```text
sdmc:/switch/DBI/missing_translations.csv
```

## Verification

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q src tools tests
```
