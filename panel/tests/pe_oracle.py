"""Reference values from pefile, to check the JavaScript PE parser."""
import hashlib, json, sys
from datetime import datetime, timezone
import pefile

out = []
for path in sys.argv[1:]:
    try:
        pe = pefile.PE(path)
    except pefile.PEFormatError:
        continue
    data = open(path, "rb").read()
    ts = pe.FILE_HEADER.TimeDateStamp
    vi = {}
    for fi in getattr(pe, "FileInfo", None) or []:
        for entry in fi:
            for st in getattr(entry, "StringTable", []) or []:
                for k, v in st.entries.items():
                    vi[k.decode(errors="ignore")] = v.decode(errors="ignore").strip()
        break
    out.append({
        "path": path,
        "sha1": hashlib.sha1(data).hexdigest(),
        "dps": datetime.fromtimestamp(ts, timezone.utc).strftime("%Y/%m/%d:%H:%M:%S"),
        "pcasvc": format(pe.OPTIONAL_HEADER.SizeOfImage, "08x"),
        "ProductName": vi.get("ProductName", ""),
        "FileDescription": vi.get("FileDescription", ""),
        "InternalName": vi.get("InternalName", ""),
    })
print(json.dumps(out))
