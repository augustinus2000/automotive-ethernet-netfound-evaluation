"""C0-1: record input zips and extract the benign + ethernet traces with a CRC check.

Writes
  results/c0_cards_dataset/01_inputs.csv    sha256 of each nested zip, CRC vs the same member inside curated.zip
  results/c0_cards_dataset/01_extract.csv   one row per extracted trace: size, zip CRC, file CRC, match
  data/derived/c0_cards_dataset/pcapng/<curated_split>/<category>/<name>.pcapng
An existing extracted file is kept if its size and CRC match the zip entry; otherwise it is re-extracted.
"""
import sys
import zipfile
import zlib
from multiprocessing import Pool

import pandas as pd

import cards_common as C


def crc_file(path, chunk=1 << 24):
    c = 0
    with open(path, "rb") as f:
        while b := f.read(chunk):
            c = zlib.crc32(b, c)
    return f"{c:08x}"


def extract(row):
    dst = C.pcapng_path(row["trace"])
    if dst.exists() and dst.stat().st_size == row["file_size"] and crc_file(dst) == row["zip_crc32"]:
        action = "kept"
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_suffix(".part")
        c = 0
        with zipfile.ZipFile(C.CARDS_DIR / row["zip"]) as z, z.open(row["member"]) as src, open(tmp, "wb") as out:
            while b := src.read(1 << 24):
                c = zlib.crc32(b, c)
                out.write(b)
        if f"{c:08x}" != row["zip_crc32"]:
            raise RuntimeError(f"CRC mismatch while extracting {row['trace']}")
        tmp.rename(dst)
        action = "extracted"
    got = crc_file(dst)
    return dict(trace=row["trace"], file_size=dst.stat().st_size, zip_crc32=row["zip_crc32"], file_crc32=got,
                crc_match=got == row["zip_crc32"] and dst.stat().st_size == row["file_size"]), action


def main():
    C.OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = []
    with zipfile.ZipFile(C.CARDS_DIR / C.CURATED_ZIP) as cz:
        inner = {i.filename: i for i in cz.infolist()}
    for split, rel in C.ZIPS.items():
        p = C.CARDS_DIR / rel
        crc = crc_file(p)
        m = inner[C.CURATED_MEMBERS[split]]
        rows.append(dict(file=rel, size=p.stat().st_size, sha256=C.sha256(p), crc32=crc,
                         curated_member=C.CURATED_MEMBERS[split], curated_member_crc32=f"{m.CRC:08x}",
                         same_as_curated_member=crc == f"{m.CRC:08x}" and p.stat().st_size == m.file_size))
    inp = pd.DataFrame(rows)
    inp.to_csv(C.OUT_DIR / "01_inputs.csv", index=False)
    if not inp.same_as_curated_member.all():
        sys.exit("nested zip differs from curated.zip member")

    cat = C.catalog()
    todo = cat[cat.category.isin(C.EXTRACT_CATS)].to_dict("records")
    with Pool(min(C.N_PROC, 8)) as pool:
        res = pool.map(extract, todo)
    out = pd.DataFrame([r for r, _ in res])
    out.to_csv(C.OUT_DIR / "01_extract.csv", index=False)
    acts = pd.Series([a for _, a in res]).value_counts().to_dict()
    print(f"extract: {len(out)} traces, {out.file_size.sum() / 1e9:.2f} GB, actions {acts}, all CRC match: {out.crc_match.all()}")
    if not out.crc_match.all():
        sys.exit("CRC mismatch")


if __name__ == "__main__":
    main()
