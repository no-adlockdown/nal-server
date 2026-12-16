"""Rebuild the offline console font. Input is Pretendard Variable 1.3.9.

Install fonttools[woff]==4.69.1 and pass the upstream WOFF2 path:
https://github.com/orioncactus/pretendard/blob/v1.3.9/packages/pretendard/dist/web/variable/woff2/PretendardVariable.woff2
The font and this renamed subset are OFL-1.1. See OFL.txt.
"""
import hashlib
from pathlib import Path
import sys

from fontTools import subset
from fontTools.ttLib import TTFont


def main(source):
    dest = Path(__file__).resolve().parent
    assert hashlib.sha256(source.read_bytes()).hexdigest() == (
        "9599f12fd42fc0bce1cd50b47a0c022e108d7aa64dd0d1bb0ed44f3282d900b4"
    ), "expected upstream v1.3.9"
    font = TTFont(source, recalcTimestamp=False)
    options = subset.Options()
    options.name_IDs = ["*"]
    options.name_languages = ["*"]
    sub = subset.Subsetter(options)
    # Dynamic paths, directory names and other languages use the OS fallback.
    text = "".join((dest.parent / "src" / f).read_text(encoding="utf8")
                   for f in ["console.js", "index.html", "console.css"])
    sub.populate(unicodes=set(range(32, 127)) | set(map(ord, text)))
    sub.subset(font)
    for record in font["name"].names:
        if record.nameID in (1, 3, 4, 6, 16, 25) or record.nameID >= 256:
            value = record.toUnicode().replace("Pretendard", "NALConsole")
            record.string = value.encode(record.getEncoding())
    font["name"].setName((dest / "OFL.txt").read_text(encoding="utf8"), 13, 3, 1, 1033)
    font.save(dest / "console.woff2")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
