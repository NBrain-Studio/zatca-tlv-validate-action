#!/usr/bin/env python3
import argparse, base64, json, os, re, sys

def validate_tlv(payload: str) -> dict:
    raw = base64.b64decode(re.sub(r"\s+", "", payload), validate=True)
    i, tags, fields = 0, [], {}
    while i + 2 <= len(raw):
        t, l = raw[i], raw[i + 1]; i += 2
        if i + l > len(raw): raise ValueError(f"Truncated TLV tag {t}")
        val = raw[i:i + l]; i += l
        tags.append(t)
        fields[t] = val.hex().upper() if t >= 6 else val.decode("utf-8", errors="strict")
    has_p1 = all(t in tags for t in (1, 2, 3, 4, 5))
    vat_ok = bool(re.fullmatch(r"3\d{13}3", str(fields.get(2, "")).strip()))
    phase = "phase_2" if any(t in tags for t in (6, 7, 8, 9)) else ("phase_1" if has_p1 else "incomplete")
    return {"valid": has_p1 and vat_ok, "phase": phase, "tags": tags}

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--payload", default="")
    ap.add_argument("--uae-trn", default="")
    a = ap.parse_args()
    out = {"valid": True, "phase": "none"}
    if a.payload:
        out = validate_tlv(a.payload)
    if a.uae_trn:
        trn_ok = bool(re.fullmatch(r"100\d{12}", a.uae_trn.strip()))
        out["uae_trn_valid"] = trn_ok
        out["peppol_endpoint"] = f"0235:{a.uae_trn.strip()[:10]}" if trn_ok else None
        out["valid"] = out["valid"] and trn_ok
    print(json.dumps(out))
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(f"valid={str(out['valid']).lower()}\nphase={out.get('phase','none')}\n")
    if not out["valid"]:
        sys.exit(1)

if __name__ == "__main__":
    main()
