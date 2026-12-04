"""Mede o motor: python avaliar.py <pasta_apps_legitimos> <pasta_amostras>"""
import sys
from pathlib import Path

from engine import report

for label, folder in (("legítimos (alertas = falso positivo)", sys.argv[1]), ("amostras (alertas = detecção)", sys.argv[2])):
    total = flagged = errors = 0
    for apk in sorted(Path(folder).glob("*.apk")):
        try:
            r = report([str(apk)])
        except Exception as e:
            errors += 1
            print("  erro", apk.name, e)
            continue
        total += 1
        hits = [c["id"] for c in r["chains"]] + [y["rule"] for y in r["yara"]]
        flagged += bool(hits)
        print(" ", apk.name, hits or "-")
    print(f"{label}: {flagged}/{total} com alerta, {errors} com erro\n")
