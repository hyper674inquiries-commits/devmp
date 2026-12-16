# tools/pe_rebuild.py — OEP + IAT image rebuild

Rebuilds a dumped image into a standalone PE: reconstructs the import directory
from the resolver's `(dll, func, iat-slot)` list, repoints the IMPORT data
directory, and sets EP = recovered OEP.

```
python pe_rebuild.py dumped.exe rebuilt.exe
```
(The __main__ demo recovers the import spec from the input PE to show a faithful
round-trip. In real use, feed the resolver's recovered imports + the OEP.)

Validated structurally: output parses with 0 warnings, imports match the source
exactly (names + IAT slot addresses), EP set. Running the rebuilt PE requires
Windows.
