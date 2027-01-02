#!/usr/bin/env python3
"""Build the Chocolatey .nupkg without requiring Windows or the choco CLI."""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent
ID = "plasma-edr"
VERSION = "2.4.0"

CONTENT_TYPES = f"""<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml" />
  <Default Extension="ps1" ContentType="application/octet" />
  <Default Extension="txt" ContentType="text/plain" />
  <Default Extension="nuspec" ContentType="application/octet" />
  <Default Extension="psmdcp" ContentType="application/vnd.openxmlformats-package.core-properties+xml" />
</Types>
"""
RELS = """<?xml version="1.0" encoding="utf-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Type="http://schemas.microsoft.com/packaging/2010/07/manifest" Target="/plasma-edr.nuspec" Id="R0" />
  <Relationship Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="/package/services/metadata/core-properties/core.psmdcp" Id="R1" />
</Relationships>
"""
CORE = f"""<?xml version="1.0" encoding="utf-8"?>
<coreProperties xmlns="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <dc:creator>Hyperspace Technologies</dc:creator>
  <dc:description>Plasma EDR Chocolatey package</dc:description>
  <dc:identifier>{ID}</dc:identifier>
  <version>{VERSION}</version>
  <keywords>edr security windows neuralos</keywords>
  <lastModifiedBy>DrOlu</lastModifiedBy>
</coreProperties>
"""


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist" / f"{ID}.{VERSION}.nupkg"
    out.parent.mkdir(parents=True, exist_ok=True)
    nuspec = ROOT / f"{ID}.nuspec"
    ET.parse(nuspec)  # validate XML before packaging
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CONTENT_TYPES)
        zf.writestr("_rels/.rels", RELS)
        zf.writestr("package/services/metadata/core-properties/core.psmdcp", CORE)
        zf.write(nuspec, nuspec.name)
        for path in sorted((ROOT / "tools").rglob("*")):
            if path.is_file():
                zf.write(path, "tools/" + path.relative_to(ROOT / "tools").as_posix())
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
