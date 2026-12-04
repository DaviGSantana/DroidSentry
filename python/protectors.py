"""Empacotadores, crypters e truques contra análise. Tudo estático: nada do APK é executado."""
import math
import re
import zipfile
from collections import Counter

# prefixo do nome da biblioteca ou arquivo -> protetor
LIBS = {
    "libjiagu": "Qihoo 360 Jiagu", "libprotectClass": "Qihoo 360", "libsecexe": "Bangcle", "libsecmain": "Bangcle",
    "libDexHelper": "SecNeo", "libshella": "Tencent Legu", "libshellx": "Tencent Legu", "libshell-super": "Tencent Legu",
    "libtosprotection": "Tencent", "libnesec": "NetEase Yidun", "libbaiduprotect": "Baidu", "libmobisec": "Alibaba",
    "libaliprotect": "Alibaba", "libexecmain": "ijiami", "ijiami": "ijiami", "libapkprotect": "APKProtect",
    "libdexprotector": "DexProtector", "libcovault-appsec": "AppSealing", "libappsealing": "AppSealing",
    "libnqshield": "NQ Shield", "libpairipcore": "Google Play (pairip)", "libkiwi": "Kiwi/Amazon DRM", "libapktoolplus": "ApkToolPlus",
}
# proteções comuns em apps legítimos: aparecem no relatório, mas não pontuam
LEGITIMATE = {"Google Play (pairip)", "Kiwi/Amazon DRM"}
STUBS = {
    "com.stub.StubApp": "Qihoo 360 Jiagu", "com.tencent.StubShell.TxAppEntry": "Tencent Legu",
    "com.secneo.apkwrapper.ApplicationWrapper": "SecNeo", "com.shell.SuperApplication": "ijiami",
    "com.SecShell.SecShell.ApplicationWrapper": "SecShell", "s.h.e.l.l.S": "ijiami",
}
MAGIC = {"png": b"\x89PNG", "jpg": b"\xff\xd8", "jpeg": b"\xff\xd8", "gif": b"GIF8", "webp": b"RIFF", "ogg": b"OggS",
         "zip": b"PK", "jar": b"PK", "apk": b"PK", "pdf": b"%PDF", "ttf": b"\x00\x01\x00\x00", "mp4": None}
KNOWN_HEADS = (b"\x89PNG", b"\xff\xd8", b"GIF8", b"RIFF", b"OggS", b"PK", b"%PDF", b"\x1f\x8b", b"7z\xbc\xaf",
               b"\x00\x01\x00\x00", b"OTTO", b"wOF", b"SQLite", b"\x28\xb5\x2f\xfd", b"\xfd7zXZ", b"ID3", b"BZh", b"\x04\x22\x4d\x18")


def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def xor_dex(data):
    """DEX escondido com XOR de chave repetida de até 4 bytes. A chave sai do próprio cabeçalho."""
    if len(data) < 112 or data[:4] == b"dex\n":
        return None
    key = bytes(a ^ b for a, b in zip(data[:4], b"dex\n"))
    plain = bytes(data[i] ^ key[i % 4] for i in range(4, 8))
    if plain[:1] == b"0" and plain[1:3].isdigit() and plain[3] == 0:
        return key.hex()
    return None


def zip_anomalies(path):
    """Estruturas que o Android tolera e que quebram ferramentas de análise; raras em apps normais."""
    out = []
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
    names = Counter(i.filename for i in infos)
    important = re.compile(r"(AndroidManifest\.xml|classes\d*\.dex|resources\.arsc)$")
    if any(i.flag_bits & 1 for i in infos):
        out.append("Entradas do ZIP marcadas como cifradas (o Android ignora a marca; analisadores travam)")
    if any(i.compress_type not in (0, 8) for i in infos):
        out.append("Método de compressão inexistente em entradas do ZIP")
    if any(c > 1 and important.search(n) for n, c in names.items()):
        out.append("Manifest ou DEX repetido dentro do ZIP")
    if any(n.startswith(("AndroidManifest.xml/", "classes.dex/", "resources.arsc/")) for n in names):
        out.append("Pastas com o nome do Manifest ou do DEX, usadas para confundir descompactadores")
    return out


def inspect(entries, application, components, defined):
    """entries: [(nome, bytes)]; application: classe Application do manifest;
    components: classes declaradas; defined: classes presentes no DEX (formato com pontos) ou None."""
    vendors, reasons, payloads = set(), [], []
    for name, data in entries:
        base = name.rsplit("/", 1)[-1]
        for prefix, vendor in LIBS.items():
            if base.startswith(prefix):
                vendors.add(vendor)
                reasons.append(f"Biblioteca de empacotador ({vendor}): {name}")
        if not name.startswith(("assets/", "res/raw/")):
            continue
        ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
        key = xor_dex(data)
        if key:
            payloads.append(f"DEX escondido com XOR (chave {key}) em {name}")
        elif data[:4] == b"\x7fELF":
            payloads.append(f"Binário nativo escondido em {name}")
        elif MAGIC.get(ext) and len(data) > 20_000 and not data.startswith(MAGIC[ext]) \
                and not data.startswith(KNOWN_HEADS) and entropy(data[:200_000]) > 7.9:
            payloads.append(f"Arquivo .{ext} que não é .{ext} e parece cifrado: {name}")
        elif len(data) > 100_000 and ext in ("", "dat", "bin", "db", "so", "dex", "jar", "enc") \
                and not data.startswith(KNOWN_HEADS) and entropy(data[:200_000]) > 7.95:
            payloads.append(f"Possível carga cifrada: {name}")
    if application in STUBS:
        vendors.add(STUBS[application])
        reasons.append(f"Classe de entrada é a casca do empacotador {STUBS[application]}: {application}")
    missing = 0.0
    if defined is not None and len(components) >= 5:
        absent = [c for c in components if c not in defined]
        missing = len(absent) / len(components)
        if missing > 0.6:
            reasons.append(f"{len(absent)} de {len(components)} componentes do manifest não existem no código: o código real é carregado depois")
    hostile = vendors - LEGITIMATE
    if payloads and missing > 0.6:
        verdict = "cifrado"
    elif hostile or missing > 0.6:
        verdict = "empacotado"
    elif payloads:
        verdict = "carga oculta"
    else:
        verdict = "sem sinais"
    return {"verdict": verdict, "vendors": sorted(vendors), "reasons": sorted(set(reasons)), "payloads": sorted(set(payloads))[:20], "anomalies": []}
