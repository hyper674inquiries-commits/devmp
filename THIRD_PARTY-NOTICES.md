# Third-party notices

This project builds on:

- **Unicorn Engine** — GPL-2.0. https://github.com/unicorn-engine/unicorn
- **Capstone** — BSD-3-Clause. https://github.com/capstone-engine/capstone
- **Triton** — Apache-2.0 / custom; see upstream. https://github.com/JonathanSalwan/Triton
- **llvmlite** / **LLVM** — BSD-2 / Apache-2.0-with-LLVM-exception.
- **pefile** — MIT.

Licensing note: the C++ engine statically links Unicorn, which is **GPL-2.0**.
Any distributed **binary** of the engine is therefore a GPL-2.0 derivative and
must be offered under GPL-2.0 with corresponding source. If you ship prebuilt
binaries (e.g. GitHub Releases), license this repository **GPL-2.0** to match.
Source-only distribution of your own files may use a more permissive license,
but the linked binary still carries Unicorn's terms.
