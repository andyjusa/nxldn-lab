# Third-party notices

`src/nxldn_lab/pk8.py` contains a Python adaptation of PK8 encryption,
decryption, checksum, and block-shuffle behavior from
[PKHeX](https://github.com/kwsch/PKHeX), which is licensed under GPL-3.0.

This repository is therefore distributed under GPL-3.0-only. See `LICENSE`.

No PKHeX binaries, Nintendo firmware, console keys, game dumps, save files,
packet captures, or Pokémon data files are distributed in this repository.

The Tomodachi Life LDN profile and CLTP interoperability behavior were
researched with reference to [sbjessee/LDN-TL-LTD](https://github.com/sbjessee/LDN-TL-LTD),
a GPL-3.0 fork of [kinnay/LDN](https://github.com/kinnay/LDN). Tested revision:
`06c92bdae510b995f8256049388c2109c9dfb5a8`. No source files from either
repository are vendored here; compatibility changes are distributed as patch
files under `patches/`.

`patches/python-netlink-trio022.patch` targets `python-netlink` 0.0.15, which
is GPLv3. Its source is not vendored.
