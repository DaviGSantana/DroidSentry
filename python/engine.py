"""Motor de engenharia reversa do DroidSentry. Só lê o APK; nunca executa o código analisado.

uso: engine.py report <apk...>
     engine.py classes <filtro> <apk...>
     engine.py code <classe> <apk...>
"""
import hashlib
import json
import math
import re
import sys
import time
import zipfile
from collections import Counter
from pathlib import Path

from loguru import logger

logger.remove()  # o androguard é muito verboso; a saída precisa ser só JSON

from androguard.core.apk import APK  # noqa: E402
from androguard.core.dex import DEX  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))  # -I tira a pasta do script do caminho
import protectors  # noqa: E402
from protectors import entropy  # noqa: E402

ANDROID = "{http://schemas.android.com/apk/res/android}"
MAX_ENTRY = 60 * 1024 * 1024
BUDGET_SECONDS = 150

# Bibliotecas comuns não contam como evidência: quase todo app legítimo as contém.
LIBRARIES = ("Landroid/", "Landroidx/", "Lkotlin/", "Lkotlinx/", "Ljava/", "Ljavax/", "Lcom/google/",
             "Lokhttp3/", "Lokio/", "Lretrofit2/", "Lcom/facebook/", "Lcom/squareup/", "Lio/reactivex/",
             "Lorg/apache/", "Lorg/intellij/", "Lorg/jetbrains/", "Lcom/bumptech/", "Lio/flutter/")

# id: (descrição, [(classe, método)])
APIS = {
    "tela": ("Lê o conteúdo da tela", [("AccessibilityService;", "getRootInActiveWindow"), ("AccessibilityEvent;", "getSource")]),
    "gesto": ("Simula toques e botões", [("AccessibilityService;", "dispatchGesture"), ("AccessibilityService;", "performGlobalAction"), ("AccessibilityNodeInfo;", "performAction")]),
    "janela": ("Cria janelas flutuantes", [("Landroid/view/WindowManager;", "addView")]),
    "captura": ("Grava ou espelha a tela", [("MediaProjection;", "createVirtualDisplay")]),
    "sms_ler": ("Extrai o texto de SMS", [("Landroid/telephony/SmsMessage;", "createFromPdu"), ("Landroid/telephony/SmsMessage;", "getMessageBody")]),
    "sms_enviar": ("Envia SMS", [("SmsManager;", "sendTextMessage"), ("SmsManager;", "sendMultipartTextMessage")]),
    "local": ("Obtém a localização", [("LocationManager;", "requestLocationUpdates"), ("LocationManager;", "getLastKnownLocation"), ("FusedLocationProviderClient;", "getLastLocation")]),
    "microfone": ("Grava áudio", [("Landroid/media/MediaRecorder;", "setAudioSource"), ("Landroid/media/AudioRecord;", "startRecording")]),
    "camera": ("Usa a câmera", [("Landroid/hardware/Camera;", "takePicture"), ("CameraManager;", "openCamera")]),
    "rede": ("Comunica pela rede", [("Ljava/net/URL;", "openConnection"), ("Ljava/net/Socket;", "<init>"), ("Lokhttp3/OkHttpClient;", "newCall"), ("HttpClient;", "execute")]),
    "dex_dinamico": ("Carrega código em tempo de execução", [("Ldalvik/system/DexClassLoader;", "<init>"), ("Ldalvik/system/InMemoryDexClassLoader;", "<init>")]),
    "instalar": ("Instala outros pacotes", [("Landroid/content/pm/PackageInstaller;", "createSession"), ("PackageInstaller$Session;", "commit")]),
    "comando": ("Executa comandos do sistema", [("Ljava/lang/Runtime;", "exec"), ("Ljava/lang/ProcessBuilder;", "start")]),
    "esconder": ("Liga ou desliga componentes (pode ocultar o ícone)", [("PackageManager;", "setComponentEnabledSetting")]),
    "reflexao": ("Chama métodos por reflexão", [("Ljava/lang/reflect/Method;", "invoke")]),
    "cripto": ("Cifra ou decifra dados", [("Ljavax/crypto/Cipher;", "doFinal")]),
    "contas": ("Lê contas, contatos ou área de transferência", [("AccountManager;", "getAccounts"), ("ClipboardManager;", "getPrimaryClip")]),
}

# Cadeia = todos os passos obrigatórios. Cada passo aceita qualquer um dos itens listados.
CHAINS = [
    ("banco", "Padrão compatível com trojan bancário", [["tela", "svc_acessibilidade"], ["janela"], ["rede"], ["gesto", "sms_ler", "rcv_sms"]]),
    ("remoto", "Padrão compatível com controle remoto", [["captura"], ["gesto"], ["rede"]]),
    ("sms", "Padrão compatível com roubo de SMS", [["rcv_sms"], ["sms_ler"], ["rede"]]),
    ("espiao", "Padrão compatível com vigilância", [["rcv_boot"], ["local"], ["microfone", "camera", "sms_ler", "svc_notificacoes"], ["rede"]]),
    ("dropper", "Padrão compatível com instalador de carga (dropper)", [["dex_dinamico", "instalar"], ["perm_instalar", "dex_embutido"], ["rede"]]),
    ("adware", "Padrão compatível com anúncios invasivos", [["janela"], ["perm_sobrepor"], ["rcv_boot", "rcv_tela"], ["rede"]]),
]

def read_entries(paths, errors=None):
    """(nome, bytes) das entradas relevantes de todos os APKs, com limite de tamanho."""
    for path in paths:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                n = info.filename
                if not info.is_dir() and info.file_size <= MAX_ENTRY and (
                        re.fullmatch(r"classes\d*\.dex", n) or n.startswith(("assets/", "lib/", "res/raw/"))):
                    info.flag_bits &= ~1  # o Android ignora a falsa marca de cifrado
                    try:
                        data = z.read(info)
                    except Exception as e:  # compressão inválida de propósito, CRC errado
                        if errors is not None:
                            errors.append(f"{n}: {type(e).__name__}")
                        continue
                    yield n, data


def manifest(apk):
    root = apk.get_android_manifest_xml()
    pkg = apk.get_package()
    app = root.find("application")
    entry = app.get(ANDROID + "name", "") if app is not None else ""
    entry = pkg + entry if entry.startswith(".") else entry
    components, flags = [], {}
    for el in (app if app is not None else []):
        if el.tag not in ("activity", "activity-alias", "service", "receiver", "provider"):
            continue
        name = el.get(ANDROID + "name", "")
        name = pkg + name if name.startswith(".") else name
        actions = [a.get(ANDROID + "name", "") for a in el.iter("action")]
        permission = el.get(ANDROID + "permission")
        exported = el.get(ANDROID + "exported")
        is_exported = exported == "true" or (exported is None and bool(actions))
        components.append({"type": el.tag, "name": name, "exported": is_exported, "permission": permission, "actions": actions})

        def flag(key):
            flags.setdefault(key, []).append(name)

        if permission == "android.permission.BIND_ACCESSIBILITY_SERVICE":
            flag("svc_acessibilidade")
        if permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE":
            flag("svc_notificacoes")
        if permission == "android.permission.BIND_DEVICE_ADMIN":
            flag("rcv_admin")
        if el.tag == "receiver":
            if any(a.endswith(("SMS_RECEIVED", "SMS_DELIVER")) for a in actions):
                flag("rcv_sms")
            if any(a.endswith("BOOT_COMPLETED") for a in actions):
                flag("rcv_boot")
            if any(a.endswith(("USER_PRESENT", "SCREEN_ON")) for a in actions):
                flag("rcv_tela")
    perms = sorted(set(apk.get_permissions()))
    if "android.permission.SYSTEM_ALERT_WINDOW" in perms:
        flags["perm_sobrepor"] = ["SYSTEM_ALERT_WINDOW"]
    if "android.permission.REQUEST_INSTALL_PACKAGES" in perms:
        flags["perm_instalar"] = ["REQUEST_INSTALL_PACKAGES"]
    info = {
        "package": pkg, "application": entry or None, "version": apk.get_androidversion_name(), "minSdk": apk.get_min_sdk_version(),
        "targetSdk": apk.get_target_sdk_version(), "permissions": perms,
        "debuggable": app is not None and app.get(ANDROID + "debuggable") == "true",
        "components": components[:600],
    }
    return info, flags


def pretty(cls, method):
    return f"{cls[1:-1].replace('/', '.')}.{method}"


def defined_classes(dex_blobs):
    return {c.get_name()[1:-1].replace("/", ".") for blob in dex_blobs for c in DEX(blob).get_classes()}


def scan_code(dex_blobs, deadline):
    found = {}
    stats = {"classes": 0, "methods": 0, "short_names": 0, "truncated": False}
    for blob in dex_blobs:
        for cls in DEX(blob).get_classes():
            name = cls.get_name()
            if name.startswith(LIBRARIES):
                continue
            if time.monotonic() > deadline:
                stats["truncated"] = True
                return found, stats
            stats["classes"] += 1
            if len(name[1:-1].split("/")[-1]) <= 2:
                stats["short_names"] += 1
            for m in cls.get_methods():
                stats["methods"] += 1
                for ins in m.get_instructions():
                    if not ins.get_name().startswith("invoke"):
                        continue
                    target = re.search(r"(L[^;]+;)->([\w$<>]+)\(", ins.get_output())
                    if not target:
                        continue
                    owner, called = target.groups()
                    for key, (_, apis) in APIS.items():
                        if any(called == method and owner.endswith(suffix) for suffix, method in apis):
                            where = found.setdefault(key, [])
                            ref = {"cls": name, "where": pretty(name, m.get_name()), "api": pretty(owner, called)}
                            if len(where) < 8 and ref not in where:
                                where.append(ref)
    return found, stats


def concealment(entries, stats):
    out, embedded = [], []
    for name, data in entries:
        base = name.rsplit("/", 1)[-1]
        if name.startswith(("assets/", "res/raw/")):
            if data[:4] == b"dex\n":
                embedded.append(name)
            elif data[:2] == b"PK" and (b"classes.dex" in data[-65536:]):
                embedded.append(name)
            elif len(data) > 100_000 and "." not in base and entropy(data[:200_000]) > 7.95:
                out.append(f"Arquivo sem extensão com conteúdo cifrado ou comprimido: {name}")
    out += [f"Código executável escondido em {n}" for n in embedded]
    if stats["classes"] > 50 and stats["short_names"] / stats["classes"] > 0.6:
        out.append("Maioria das classes com nomes de 1 ou 2 letras (ofuscação; comum também em apps legítimos)")
    return sorted(set(out)), embedded


def yara_scan(entries, rules_dir):
    files = sorted(p for p in Path(rules_dir).glob("*.yar*"))
    if not files:
        return [], "Nenhuma regra YARA em /rules"
    try:
        import yara_x
    except Exception as e:  # DLL bloqueada pela politica do Windows, ou ausente
        return [], f"YARA indisponível neste PC, regras não aplicadas: {e}"
    try:
        compiler = yara_x.Compiler()
        for f in files:
            compiler.new_namespace(f.stem)
            compiler.add_source(f.read_text(encoding="utf-8"))
        scanner = yara_x.Scanner(compiler.build())
        scanner.set_timeout(30)
        hits = {}
        for name, data in entries:
            for rule in scanner.scan(data).matching_rules:
                meta = dict(rule.metadata)
                hit = hits.setdefault(rule.identifier, {"rule": rule.identifier, "description": meta.get("description", ""),
                                                       "points": int(meta.get("points", 20)), "files": []})
                if len(hit["files"]) < 5:
                    hit["files"].append(name)
        return list(hits.values()), None
    except Exception as e:  # regra inválida ou timeout precisa aparecer no relatório
        return [], f"YARA não executado: {e}"


def build_chains(found, flags, embedded):
    def evidence(key):
        if key in found:
            return [{"text": APIS[key][0], "where": r["where"], "cls": r["cls"], "source": "código"} for r in found[key][:3]]
        if key in flags:
            labels = {"svc_acessibilidade": "Declara serviço de acessibilidade", "svc_notificacoes": "Declara leitor de notificações",
                      "rcv_sms": "Recebe SMS assim que chegam", "rcv_boot": "Inicia junto com o aparelho",
                      "rcv_tela": "Reage ao ligar ou desbloquear a tela", "perm_sobrepor": "Pede para desenhar sobre outros apps",
                      "perm_instalar": "Pede para instalar apps"}
            return [{"text": labels.get(key, key), "where": flags[key][0], "cls": None, "source": "manifest"}]
        if key == "dex_embutido" and embedded:
            return [{"text": "Traz código executável escondido", "where": embedded[0], "cls": None, "source": "arquivo"}]
        return []

    chains = []
    for cid, title, steps in CHAINS:
        resolved = [next((evidence(k) for k in options if evidence(k)), []) for options in steps]
        if all(resolved):
            chains.append({"id": cid, "title": title, "steps": [r[0] for r in resolved]})
    return chains


def report(paths):
    deadline = time.monotonic() + BUDGET_SECONDS
    notes = []
    info, flags = None, {}
    certs = set()
    for p in paths:
        apk = APK(p)
        try:  # inclui assinaturas só v1, comuns em amostras antigas
            ders = [apk.get_certificate_der(n) for n in apk.get_signature_names()]
            ders += apk.get_certificates_der_v2() + apk.get_certificates_der_v3()
            certs.update(hashlib.sha1(d).hexdigest() for d in ders if d)
        except Exception as e:
            notes.append(f"Certificados não lidos: {type(e).__name__}")
        if apk.get_android_manifest_xml() is not None and (info is None or Path(p).name.startswith("base")):
            info, flags = manifest(apk)
    if info is None:
        notes.append("Manifest ilegível")
    unreadable = []
    entries = list(read_entries(paths, unreadable))
    dexes = [d for n, d in entries if n.endswith(".dex") and n.startswith("classes")]
    if not dexes:
        notes.append("O APK não traz código DEX; as APIs não puderam ser analisadas")
    found, stats = scan_code(dexes, deadline)
    if stats["truncated"]:
        notes.append("App grande: a análise de código parou no limite de tempo e está incompleta")
    hidden, embedded = concealment(entries, stats)
    declared = [c["name"] for c in (info or {}).get("components", []) if c["type"] != "activity-alias"]
    try:
        defined = defined_classes(dexes) if dexes and not stats["truncated"] else None
    except Exception:
        defined = None
    protection = protectors.inspect(entries, (info or {}).get("application"), declared, defined)
    for p in paths:
        try:
            protection["anomalies"] += protectors.zip_anomalies(p)
        except Exception as e:
            notes.append(f"Estrutura do ZIP não conferida: {type(e).__name__}")
    protection["anomalies"] = sorted(set(protection["anomalies"]))
    # a casca de um empacotador esconde o código: não achar nada nela não significa nada
    if protection["verdict"] in ("empacotado", "cifrado"):
        notes.append("Código empacotado: a análise estática vê só a casca e não substitui a análise dinâmica")
    if unreadable:
        notes.append(f"Entradas que não puderam ser lidas: {', '.join(unreadable[:5])}")
    matches, yara_note = yara_scan(entries, Path(__file__).resolve().parent.parent / "rules")
    if yara_note:
        notes.append(yara_note)
    return {
        "certs": sorted(certs),
        "complete": info is not None and not stats["truncated"] and not (yara_note or "").startswith("YARA não executado")
        and protection["verdict"] not in ("empacotado", "cifrado") and not unreadable,
        "protection": protection,
        "manifest": info, "chains": build_chains(found, flags, embedded),
        "apis": [{"id": k, "label": APIS[k][0], "refs": v} for k, v in found.items()],
        "concealment": hidden, "yara": matches, "stats": stats, "notes": notes,
    }


def load_dexes(paths):
    return [DEX(d) for n, d in read_entries(paths) if re.fullmatch(r"classes\d*\.dex", n)]


def classes(query, paths):
    q = query.lower().replace(".", "/")
    names = [c.get_name() for d in load_dexes(paths) for c in d.get_classes() if q in c.get_name().lower()]
    return {"total": len(names), "classes": sorted(names)[:300]}


def yara_draft(name, strings):
    useful = sorted({s for s in strings if 8 <= len(s) <= 120 and s.isascii() and s.isprintable()
                     and not s.startswith(("android.", "java.", "androidx."))}, key=len, reverse=True)[:8]
    if len(useful) < 3:
        return None
    ident = re.sub(r"\W", "_", name[1:-1])[-80:]
    body = "\n".join(f"    $s{i} = {json.dumps(s)}" for i, s in enumerate(useful))
    return (f"rule rascunho_{ident} {{\n  meta:\n    description = \"Rascunho gerado: revise antes de usar\"\n"
            f"  strings:\n{body}\n  condition:\n    {max(3, len(useful) // 2)} of them\n}}\n")


def code(name, paths):
    for d in load_dexes(paths):
        for cls in d.get_classes():
            if cls.get_name() != name:
                continue
            out, strings = [], []
            for m in cls.get_methods():
                out.append(f".method {m.get_access_flags_string()} {m.get_name()}{m.get_descriptor()}")
                offset = 0
                for ins in m.get_instructions():
                    text = ins.get_output()
                    out.append(f"  {offset:04x}  {ins.get_name():<24} {text}")
                    if ins.get_name().startswith("const-string"):
                        strings.append(ins.get_raw_string() if hasattr(ins, "get_raw_string") else text.split(", ", 1)[-1].strip('"\''))
                    offset += ins.get_length()
                    if len(out) > 6000:
                        break
                out.append(".end method\n")
                if len(out) > 6000:
                    out.append("# saída cortada")
                    break
            return {"name": name, "superclass": cls.get_superclassname(), "smali": "\n".join(out),
                    "java": decompile(d, cls), "strings": sorted(set(strings))[:200], "yara": yara_draft(name, strings)}
    raise ValueError("Classe não encontrada")


def decompile(d, cls):
    try:
        from androguard.core.analysis.analysis import Analysis
        from androguard.decompiler.decompile import DvClass
        dx = Analysis(d)
        dc = DvClass(cls, dx)
        dc.process()
        return dc.get_source()[:200_000]
    except Exception as e:
        return f"// A descompilação falhou ({type(e).__name__}). Use o bytecode ao lado."


def selftest():
    """O essencial já foi importado no topo; aqui só falta saber do YARA."""
    try:
        import yara_x  # noqa: F401
        return {"engine": True, "yara": True}
    except Exception as e:
        return {"engine": True, "yara": False, "error": str(e)}


def main(argv):
    if argv == ["selftest"]:
        return selftest()
    if len(argv) >= 2 and argv[0] == "report":
        return report(argv[1:])
    if len(argv) >= 3 and argv[0] == "classes":
        return classes(argv[1], argv[2:])
    if len(argv) >= 3 and argv[0] == "code":
        return code(argv[1], argv[2:])
    raise SystemExit(__doc__)


if __name__ == "__main__":
    try:
        print(json.dumps(main(sys.argv[1:])))
    except Exception as e:
        print(f"{type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)
