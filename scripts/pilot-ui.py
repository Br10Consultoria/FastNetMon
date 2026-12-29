"""Publicação seletiva da interface 4b10611 sobre o piloto fb35af2."""
import argparse
import copy
import fcntl
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
BASE = "fb35af2921ba0d26c09887a6a3d4cf41b4783c9c"
UI = "4b1061118c5022dea7a962ede9e09eaff53eb592"
LIVE = Path("/opt/orbymon/src/fmn_filters")
PYTHON = "/opt/orbymon/.venv/bin/python"
BOARDS = Path("/var/lib/grafana/dashboards/orbymon")
STATE = Path("/root/orbyflow-ui-4b10611-backup")
STAGE = Path("/opt/orbyflow-ui-4b10611")
ADMIN = "orbymon-admin.service"
DROP = Path("/etc/systemd/system/orbymon-admin.service.d/95-orbyflow-ui.conf")
CONFIG = f"[Service]\nBindReadOnlyPaths={STAGE}/fmn_filters:{LIVE}\n".encode()
OBSERVER = "orbyflow-soc-observer.service"
FILES = ("admin/app.py", "admin/templates/attacks.html", "admin/templates/attack_detail.html",
         "admin/templates/port_investigation.html", "soc_triage.py", "port_investigation.py",
         "attacks.py", "ip_class.py")
NAMES = ("orbyflow-portas-scans", "orbyflow-analise-ataques", "orbyflow-ataques-originados",
         "orbyflow-overview", "orbyflow-cgnat-assinantes")


class Stop(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Stop(message)


def command(*args):
    return subprocess.check_output(args, timeout=60, stderr=subprocess.PIPE)


def ctl(*args):
    return command("systemctl", "--no-pager", *args).decode().strip()


def blob(commit, path):
    return command("git", "-C", str(ROOT), "show", commit + ":" + path)


def regular(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_size < 16*1024*1024, f"Arquivo inesperado {path.name}")
        return stream.read(), (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))


def atomic(path, data, owner):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchown(fd, *owner[:2])
            os.fchmod(fd, owner[2] & 0o777)
            os.fsync(fd)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def package(folder, verify=True):
    data = command("git", "-C", str(ROOT), "archive", BASE, "src/fmn_filters")
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for entry in archive:
            if entry.isdir():
                continue
            path = Path(entry.name)
            require(entry.isfile() and ".." not in path.parts and path.parts[:2] == ("src", "fmn_filters"),
                    "Conteúdo inesperado na base.")
            relative = path.relative_to("src/fmn_filters")
            raw = archive.extractfile(entry).read()
            if verify:
                require(regular(LIVE / relative)[0] == raw, f"Personalização local preservada em {relative}.")
            target = folder / "fmn_filters" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
    for name in FILES:
        (folder / "fmn_filters" / name).write_bytes(blob(UI, "src/fmn_filters/" + name))
    for path in folder.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    folder.chmod(0o755)
    command(PYTHON, "-IB", "-c", """
import sys
sys.path.insert(0,sys.argv[1])
from fmn_filters.admin.app import create_app
from fmn_filters import attacks, soc_triage, port_investigation, ip_class
assert ip_class.classify("100.64.0.1") == "shared"
app = create_app(env={"ORBYMON_ADMIN_TESTING":"1"})
for name in ("attacks.html","attack_detail.html","port_investigation.html"):
    app.jinja_env.get_template(name)
""", str(folder))


def migrate(name, live):
    uid = "orbyflow-ddos-overview" if name == "orbyflow-overview" else name
    require(live["uid"] == uid, f"UID divergente em {name}.")
    result = copy.deepcopy(live)
    panels = {item["id"]: item for item in result["panels"]}
    if name == NAMES[0]:
        from build_port_investigation import traffic_filters
        variables = result["templating"]["list"]
        require(len(panels) == 13, "Revisar versão do painel Huawei.")
        for index in range(1, 7):
            target, = panels[index]["targets"]
            uid = target["datasource"]["uid"]
            require(uid in ("orbyflow-clickhouse", "orbyflow-mysql"), "Fonte Huawei desconhecida.")
            choices, extra = traffic_filters(uid == "orbyflow-clickhouse")
            sql = target["rawSql"]
            marker = " AND bucket_utc < "
            require(sql.count(marker) == 1 and " FROM orby_ip_pairs_minute " in sql and "src_class:" not in sql,
                    "Consulta Huawei diferente da esperada.")
            target["rawSql"] = sql.replace(marker, extra + marker)
        require(not {v["name"] for v in variables}.intersection(v["name"] for v in choices),
                "Seletores já instalados.")
        variables.extend(choices)
        result["description"] = "Tipo e família filtram os seis painéis de tráfego. Achados e cobertura são independentes."
    else:
        path = "grafana/dashboards/" + name + ".json"
        old, new = [json.loads(blob(commit, path)) for commit in (BASE, UI)]
        def update(obj, a, b):
            for field in ("title", "description", "rawSql"):
                if a.get(field) == b.get(field):
                    continue
                value = obj.get(field, "")
                require(value.endswith(a[field]) and (field != "rawSql" or value == a[field]),
                        f"Campo local diferente em {name} ({field}).")
                obj[field] = value[:-len(a[field])] + b[field]
        update(result, old, new)
        for a, b in zip(old["panels"], new["panels"], strict=True):
            if a == b:
                continue
            obj = panels[a["id"]]
            update(obj, a, b)
            for item, previous, current in zip(obj["targets"], a["targets"], b["targets"], strict=True):
                if previous != current:
                    require(item["datasource"]["uid"] == current["datasource"]["uid"], "Fonte SQL divergente.")
                    update(item, previous, current)
    require(result != live, f"Sem alterações aplicáveis em {name}.")
    return result


def plan():
    require(BOARDS.resolve() == BOARDS, "Diretório Grafana inesperado.")
    changes = {}
    for name in NAMES:
        path = BOARDS / (name + ".json")
        if name != NAMES[0] and not path.exists():
            print("Painel ausente, ignorado", name)
            continue
        original, owner = regular(path)
        changed = migrate(name, json.loads(original))
        changes[path] = original, (json.dumps(changed, ensure_ascii=False, indent=2)+"\n").encode(), owner
        print("Conferido", name)
    return changes


def observer():
    require(ctl("is-active", OBSERVER) == "active", "Observador fora de execução.")
    token = ctl("show", OBSERVER, "-p", "InvocationID", "--value")
    require(len(token) == 32, "Identidade do observador indisponível.")
    return token


def healthy():
    for _ in range(20):
        try:
            if (ctl("is-active", ADMIN) == "active" and
                    command("curl", "-ksS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3",
                            "https://127.0.0.1:8443/login") == b"200"):
                return
        except subprocess.SubprocessError:
            pass
        time.sleep(1)
    raise Stop("Login indisponível.")


def rollback():
    require(STATE.is_dir() and not STATE.is_symlink() and STATE.stat().st_uid == os.geteuid(), "Backup indisponível.")
    require(BOARDS.resolve() == BOARDS and DROP.parent.resolve() == DROP.parent, "Diretório inesperado.")
    require(DROP.exists() and regular(DROP)[0] == CONFIG, "Complemento ausente ou alterado. Preservado.")
    skipped = []
    for name in NAMES:
        item = STATE / name
        if not item.exists():
            continue
        path = BOARDS / (name + ".json")
        try:
            data, owner = regular(path)
            old = (item / "old").read_bytes()
            if data != old:
                require(data == (item / "new").read_bytes(), "Alteração local.")
                atomic(path, old, owner)
        except (OSError, Stop):
            skipped.append(name)
    DROP.unlink(missing_ok=True)
    ctl("daemon-reload")
    ctl("restart", ADMIN)
    healthy()
    require(not skipped, f"Admin restaurado. Confira manualmente os painéis {skipped}.")
    print("Interface anterior restaurada. Backup preservado em", STATE)


def apply(changes, token):
    STATE.mkdir(mode=0o700)
    for path, (old, new, _) in changes.items():
        item = STATE / path.stem
        item.mkdir()
        (item / "old").write_bytes(old)
        (item / "new").write_bytes(new)
    print("Backup", STATE, flush=True)
    DROP.parent.mkdir(exist_ok=True, mode=0o755)
    require(DROP.parent.resolve() == DROP.parent and DROP.parent.stat().st_uid == os.geteuid()
            and not DROP.parent.stat().st_mode & 0o022, "Diretório systemd inesperado.")
    require(observer() == token, "Observador mudou antes da publicação.")
    with DROP.open("xb") as stream:
        stream.write(CONFIG)
    try:
        ctl("daemon-reload")
        require(str(DROP) in ctl("show", ADMIN, "-p", "DropInPaths", "--value").split(),
                "Complemento do Admin não carregado.")
        ctl("restart", ADMIN)
        healthy()
        pid = int(ctl("show", ADMIN, "-p", "MainPID", "--value"))
        require(pid > 1 and (Path(f"/proc/{pid}/root") / LIVE.relative_to("/") / "ip_class.py").samefile(
                STAGE / "fmn_filters/ip_class.py"), "Admin sem o pacote da homologação.")
        for path, (old, new, owner) in changes.items():
            require(regular(path) == (old, owner), f"{path.name} mudou durante a publicação.")
            atomic(path, new, owner)
            require(regular(path)[0] == new, "Falha ao conferir painel.")
        require(observer() == token, "A execução do observador mudou.")
        healthy()
        print("Admin com filtros de IP, login HTTP 200. Observador preservado. Arquivos Grafana instalados.")
    except BaseException:
        print("Falha na publicação. Tentando restaurar a interface anterior.", flush=True)
        rollback()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "apply", "rollback"))
    args = parser.parse_args()
    require(os.geteuid() == 0, "Execute como root.")
    sys.path[:0] = [str(ROOT / "src"), str(ROOT / "grafana")]
    with open("/run/orbyflow-ui.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.mode == "rollback":
            rollback()
            return
        require(not any(p.exists() or p.is_symlink() for p in (DROP, STATE, STAGE)),
                "Já há uma área de homologação. Não sobrescrever.")
        require(LIVE.resolve() == LIVE and not (LIVE / "ip_class.py").exists(), "Base do piloto inesperada.")
        token = observer()
        healthy()
        require(ctl("is-active", "grafana-server.service") == "active", "Grafana inativo.")
        require("fmn_filters.admin.app" in ctl("show", ADMIN, "-p", "ExecStart", "--value"),
                "Comando do Admin inesperado.")
        changes = plan()
        with tempfile.TemporaryDirectory(dir="/opt") as temp:
            package(Path(temp))
            if args.mode == "apply":
                Path(temp).rename(STAGE)
                apply(changes, token)
            else:
                print("Pacote validado. Nenhuma mudança nos serviços ou painéis.")


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit(str(exc))
    except Exception as exc:
        sys.exit(f"Interrompido ({type(exc).__name__}). Não repita a aplicação. Confira o Admin e o backup.")
