"""Small deterministic byte strings generated from scratch, with no file dependencies."""
import io
import json
import struct
import warnings
import zipfile


def make_zip(items, codec=zipfile.ZIP_STORED):
    buffer = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(buffer, "w") as archive:
        warnings.filterwarnings("ignore", message="Duplicate name:")
        for name, content in items:
            entry = zipfile.ZipInfo(name)  # constant default timestamp
            entry.create_system = 3
            archive.writestr(entry, content, compress_type=codec)
    return buffer.getvalue()


def fcs(label="demo", text_only=False, event_count=2):
    start = 256
    payload = struct.pack("<f", 0.5) * event_count
    end = start + len(payload) - 1
    text = (f"|$PAR|1|$TOT|{event_count}|$MODE|L|$DATATYPE|F|$BEGINDATA|{start}|"
            f"$ENDDATA|{end}|$FIL|a||b.fcs|$PROJ|{label}|GUID|sample-{label}|").encode()
    first, last = (0, 0) if text_only else (start, end)
    header = b"FCS3.1    " + b"".join(b"%8d" % v for v in (58, 57+len(text), first, last, 0, 0))
    if len(header) + len(text) > start:
        raise ValueError("fixture label too long")
    return (header + text).ljust(start) + payload + b"trailer"


def project(history):
    contents = {"Id": "example-project", "History": history,
                "Worksheets": {"Items": [{"Id": "table-a", "Name": "demo"}]},
                "Commands": {"Items": []}}
    return make_zip([("project_metadata_1.json", json.dumps(contents).encode())])


def synthetic_archive():
    child = make_zip([("inner.fcs", fcs("alpha")), ("empty/", b"")])
    workspace = (b'<Workspace><Sample><DataSet sampleID="1" uri="inner.fcs"/>'
                 b'<Keyword name="GUID" value="sample-alpha"/>'
                 b'<SampleNode sampleID="1"><Population name="group"><Gate/>'
                 b'</Population></SampleNode></Sample></Workspace>')
    return make_zip([("one.zip", child), ("two.zip", child), ("outer.fcs", fcs("beta")),
                     ("example.wsp", workspace), ("first.mpx", project(["start"])),
                     ("second.bak", project(["start", "next"]))], zipfile.ZIP_DEFLATED)

