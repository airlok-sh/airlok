#!/usr/bin/env python3
"""Части server-base.sh и app-deploy.sh, которые на bash вышли бы хрупкими.

  serverbase.py daemon-json ФАЙЛ [--dockerd-flags ФЛАГИ] [--swarm] [--no-new-privileges]
      дописать в настройки Docker ротацию логов и live-restore, не трогая заданное человеком
  serverbase.py firewall-ports [--listening]
      порты SSH, 80 и 443, а с --listening ещё все, что слушают не только на localhost, кроме служебных портов системы
  serverbase.py nginx-has ДИРЕКТИВА
      есть ли директива на уровне http в чужих файлах; nginx-has, nginx-reads и nginx-includes читают вывод nginx -T из
      stdin и выходят с кодом 0, если да, 10 — если нет
  serverbase.py nginx-reads ФАЙЛ…
      читает ли nginx сейчас все эти файлы
  serverbase.py nginx-includes ФАЙЛ…
      прочёл бы nginx хоть один из файлов, появись он: по include уровня http в чужих файлах
  serverbase.py nginx-domain ДОМЕН ФАЙЛ…
      напечатать файлы, сайты которых отвечают по домену на порту 80 или 443: из вывода nginx -T в stdin и названные
  serverbase.py nginx-taken ФАЙЛ…
      какие из этих сайтов Airlok стоят на домене, который по выводу nginx -T в stdin уже обслуживает сайт человека
  serverbase.py nginx-late ФАЙЛ
      сайт человека, который nginx прочтёт позже этого файла: запросы по IP достались бы уже не ему
  serverbase.py nginx-uploads
      дописать запрет ссылок на чужие файлы в /uploads/ сайтов, опубликованных раньше
  serverbase.py uploads-group КАТАЛОГ ГРУППА
      отдать группе всё в каталоге загрузок, не переходя по ссылкам, которые там оставило приложение

daemon-json печатает, что дописал, и выходит с кодом 0, если файл изменился, 10 — если менять
нечего, 11 — если файл не JSON-объект: такой файл не трогаем. nginx-uploads печатает изменённые
сайты и выходит с кодом 0, если что-то дописал, 10 — если нечего, 12 — если nginx не принял
конфиг: тогда файлы возвращены как были.
"""
import argparse
import fnmatch
import glob
import grp
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile

EXIT_UNCHANGED = 10
EXIT_NOT_JSON = 11
EXIT_NGINX_FAILED = 12
NGINX_SITES = "/etc/nginx/sites-available/airlok-*.conf"
UPLOADS_LOCATION = "\n    location /uploads/ {\n"
UPLOADS_ALIAS = re.compile(r"( +)alias (/[A-Za-z0-9._/-]+)/shared/uploads/;\n")
LOG_OPTS = {"max-size": "10m", "max-file": "3"}


def merge_daemon(conf, flags="", swarm=False, no_new_privileges=False):
    """Новый словарь настроек: наши ключи добавляются, только если их нет ни в файле, ни во флагах
    dockerd — ключ, заданный и там и там, не даст Docker запуститься."""
    out = dict(conf)

    def free(key, flag):
        return key not in out and flag not in flags

    opts = out.get("log-opts", {})
    if free("log-driver", "--log-driver") and "--log-opt" not in flags and isinstance(opts, dict):
        out["log-driver"] = "json-file"
        out["log-opts"] = {**LOG_OPTS, **opts}
    # В режиме swarm Docker с live-restore не запускается.
    if not swarm and free("live-restore", "--live-restore"):
        out["live-restore"] = True
    if no_new_privileges and free("no-new-privileges", "--no-new-privileges"):
        out["no-new-privileges"] = True
    return out


# Комментарий, строка в кавычках, знак или слово: в слове бывает ${переменная}.
NGINX_TOKEN = re.compile(r"""#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{};]|(?:\$\{[^}\n]*\}|\\.|[^\s{};\\])+""", re.S)


def nginx_directives(text):
    """Директивы и открытия блоков: слова, внешние блоки и открывает ли строка блок."""
    blocks, words = [], []
    for token in NGINX_TOKEN.findall(text):
        if token[0] == "#":
            continue
        if token not in "{};":
            words.append(token)
            continue
        if token != "}" and words:
            yield words, list(blocks), token == "{"
        if token == "{":
            blocks.append(words[0] if words else "")
        elif token == "}":
            del blocks[-1:]
        words = []


def dump_files(dump):
    """Файлы из вывода nginx -T: путь и текст."""
    parts = re.split(r"^# configuration file (.*):\n", dump, flags=re.M)
    return list(zip(parts[1::2], parts[2::2]))


def http_directives(dump):
    """Директивы уровня http из вывода nginx -T, кроме файлов Airlok. Подключённый файл начинается с того уровня,
    на котором его подключили, а nginx -T его не называет: сниппеты для server тоже считаем уровнем http."""
    for path, text in dump_files(dump):
        if re.match(r"(00-|zz-)?airlok", os.path.basename(path)):
            continue
        for words, blocks, opens in nginx_directives(text):
            if not opens and blocks in ([], ["http"]):
                yield words


def unquote(word):
    return word[1:-1] if word[0] in "\"'" and word[-1] == word[0] else word


def real_folder(path):
    """Путь без ссылок, «//» и «..» в папке; имя файла — как есть, в нём бывает маска."""
    folder, name = os.path.split(os.path.join("/etc/nginx", path))
    return os.path.join(os.path.realpath(folder), name)


def takes_file(words, path):
    if len(words) < 2:
        return False
    # Звёздочка в include, как и у nginx, не заменяет косую черту, а [^…] в fnmatch пишется как [!…].
    masks = real_folder(unquote(words[1])).replace("[^", "[!").split("/")
    parts = real_folder(path).split("/")
    return len(masks) == len(parts) and all(map(fnmatch.fnmatchcase, parts, masks))


def nginx_reads(dump, paths):
    read = {os.path.realpath(path) for path, _ in dump_files(dump)}
    return all(os.path.realpath(path) in read for path in paths)


def web_port(address):
    """Отвечает ли listen на 80 или 443. Без порта это 80, порты бывают и диапазоном."""
    if address.startswith("unix:"):
        return False
    m = re.search(r"(?:^|:)(\d+)(?:-(\d+))?$", address)
    first, last = (int(m.group(1)), int(m.group(2) or m.group(1))) if m else (80, 80)
    return first <= 80 <= last or first <= 443 <= last


def sites(text):
    """Блоки server по порядку: имена, отвечает ли сайт на 80 или 443 и назначен ли отвечать, когда своего у запроса нет."""
    servers = []
    for words, blocks, opens in nginx_directives(text):
        if opens:
            if words == ["server"]:
                servers.append({"listen": [], "server_name": []})
        elif blocks[-1:] == ["server"] and servers and words[0] in servers[-1]:
            servers[-1][words[0]].append([unquote(w) for w in words[1:]])
    found = []
    for s in servers:
        listens = [words for words in s["listen"] or [["80"]] if words and web_port(words[0])]
        found.append({"names": {n.lower() for names in s["server_name"] for n in names}, "web": bool(listens),
                      "default": any("default_server" in words[1:] for words in listens)})
    return found


def serves_domain(text, domain):
    """Есть ли в файле сайт с точно таким именем на 80 или 443. Маски и регулярные выражения не мешают: точное имя
    для nginx главнее."""
    return any(s["web"] and s["names"] & {domain.lower(), "." + domain.lower()} for s in sites(text))


def is_own(path):
    return re.match(r"(00-|zz-)?airlok", os.path.basename(os.path.realpath(path))) is not None


def taken_sites(dump, paths):
    """Сайты Airlok из paths, домен которых уже обслуживает сайт человека: путь, домен и чей файл."""
    foreign = [(path, text) for path, text in dump_files(dump) if not is_own(path)]
    for path in filter(os.path.isfile, paths):
        with open(path, encoding="utf-8", errors="replace") as f:
            domains = sorted(set().union(*(s["names"] for s in sites(f.read()))))
        held = next(((domain, other) for domain in domains for other, text in foreign if serves_domain(text, domain)), None)
        if held:
            yield path, *held


def sites_after(dump, path):
    """Файл с сайтом человека, который nginx прочтёт позже файла path. Запросы без своего сайта nginx отдаёт первому
    прочитанному, если человек не назначил для них default_server."""
    files = dump_files(dump)
    theirs = {name: sites(text) for name, text in files if not is_own(name)}
    if not files or any(s["default"] for found in theirs.values() for s in found):
        return ""
    after, passed = False, 0
    for words, blocks, opens in nginx_directives(files[0][1]):
        if words == ["server"] and opens and not after:
            passed += 1
        if blocks != ["http"] or words[0] != "include":
            continue
        if not after:
            after = takes_file(words, path)
            continue
        for name, found in theirs.items():
            if takes_file(words, name) and any(s["web"] for s in found):
                return name
    return files[0][0] if after and any(s["web"] for s in theirs[files[0][0]][passed:]) else ""


def domain_files(domain, dump, paths):
    texts = dict(dump_files(dump))
    for path in paths:
        if path not in texts and os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                texts[path] = f.read()
    return [path for path, text in texts.items() if serves_domain(text, domain)]


def added_keys(before, after):
    return [k for k in after if before.get(k) != after[k]]


def write_atomic(path, text):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    try:
        mode = os.stat(path).st_mode & 0o7777
    except FileNotFoundError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(dir=directory, prefix="." + os.path.basename(path) + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def daemon_json(path, flags, swarm, no_new_privileges):
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        text = ""
    conf = {}
    if text.strip():
        try:
            conf = json.loads(text)
        except ValueError as e:
            print(f"{path} не разобрать как JSON: {e}", file=sys.stderr)
            return EXIT_NOT_JSON
        if not isinstance(conf, dict):
            print(f"{path} — не объект JSON", file=sys.stderr)
            return EXIT_NOT_JSON
    merged = merge_daemon(conf, flags, swarm, no_new_privileges)
    if merged == conf:
        return EXIT_UNCHANGED
    write_atomic(path, json.dumps(merged, indent=2, ensure_ascii=False) + "\n")
    print(", ".join(added_keys(conf, merged)))
    return 0


def ssh_ports(sshd_config, socket_listen):
    """Порты из sshd -T и из Listen у ssh.socket: с ним (Ubuntu 24.04+) порт слушает systemd."""
    ports = set()
    for line in sshd_config.splitlines():
        key, _, value = line.strip().partition(" ")
        if key == "port" and value.isdigit():
            ports.add(int(value))
        elif key == "listenaddress":
            m = re.search(r":(\d+)$", value)
            if m:
                ports.add(int(m.group(1)))
    for m in re.finditer(r"(?:^|[\s:])(\d+) \(Stream\)", socket_listen):
        ports.add(int(m.group(1)))
    return sorted(ports) or [22]


def is_local(host):
    host = host.strip("[]")
    if host.endswith("%lo"):
        return True
    host = host.split("%")[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip.is_link_local


# Их слушает сама система, а не программа человека: получатель адреса по DHCP и поиск имён в локальной сети (на чистой Debian 13
# открыт LLMNR, 5355). Отвечать на это интернету незачем, а DHCP и mDNS в своей сети ufw пропускает и сам.
SYSTEM_PORTS = {(68, "udp"), (546, "udp"), (5353, "udp"), (5355, "tcp"), (5355, "udp")}


def listening_ports(tcp, udp):
    """Порты из ss -H -tln и ss -H -uln, кроме тех, что слушают только на localhost, и служебных портов системы."""
    ports = set()
    for proto, text in (("tcp", tcp), ("udp", udp)):
        for line in text.splitlines():
            cols = line.split()
            if len(cols) < 4:
                continue
            host, _, port = cols[3].rpartition(":")
            if port.isdigit() and not is_local(host):
                ports.add((int(port), proto))
    return [f"{port}/{proto}" for port, proto in sorted(ports - SYSTEM_PORTS)]


def run(*cmd):
    """Вывод команды; пустой, если она не запустилась или упала."""
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout if out.returncode == 0 else ""


def firewall_ports(listening):
    socket = ""
    if run("systemctl", "is-active", "ssh.socket").strip() == "active":
        socket = run("systemctl", "show", "ssh.socket", "-p", "Listen", "--value")
    ports = [f"{p}/tcp" for p in ssh_ports(run("sshd", "-T"), socket)] + ["80/tcp", "443/tcp"]
    if listening:
        ports += listening_ports(run("ss", "-H", "-tln"), run("ss", "-H", "-uln"))
    return list(dict.fromkeys(ports))


def uploads_symlinks_line(app_dir):
    """Та же строка, что в шаблоне сайта app-deploy.sh. if_not_owner: ссылку приложения на его же файл
    nginx отдаёт, а на файл другого владельца — нет; from= — выше загрузок ссылки не проверяются."""
    return "disable_symlinks if_not_owner from=%s/shared/uploads;" % app_dir


def with_uploads_symlinks(text):
    """Конфиг сайта с запретом ссылок в /uploads/ — как в шаблоне. None — конфиг не похож на шаблон
    Airlok, его не трогаем."""
    if "location /uploads/ {" not in text or "disable_symlinks" in text:
        return text
    if text.count(UPLOADS_LOCATION) != 1:
        return None
    start = text.index(UPLOADS_LOCATION) + len(UPLOADS_LOCATION)
    m = UPLOADS_ALIAS.match(text, start)
    if not m:
        return None
    return text[:m.end()] + m.group(1) + uploads_symlinks_line(m.group(2)) + "\n" + text[m.end():]


def nginx_uploads(pattern=NGINX_SITES, runner=subprocess.run):
    done, skipped = [], []
    for path in sorted(glob.glob(pattern)):
        with open(path, "rb") as f:
            old = f.read()
        try:
            new = with_uploads_symlinks(old.decode())
        except UnicodeDecodeError:
            new = None
        if new is None:
            skipped.append(os.path.basename(path))
            continue
        if new.encode() == old:
            continue
        write_atomic(path, new)
        done.append((path, old))
    for name in skipped:
        print(f"{name} не похож на шаблон Airlok, загрузки в нём проверятся после публикации", file=sys.stderr)
    if not done:
        return EXIT_UNCHANGED
    test = runner(["nginx", "-t", "-q"], capture_output=True, text=True)
    if test.returncode != 0:
        for path, old in done:
            with open(path, "wb") as f:
                f.write(old)
        print("nginx не принял запрет ссылок в загрузках, конфиги возвращены: %s" % test.stderr.strip()[:500], file=sys.stderr)
        return EXIT_NGINX_FAILED
    print(", ".join(os.path.basename(p)[len("airlok-"):-len(".conf")] for p, _ in done))
    return 0


def uploads_group(top, group):
    """Группа и setgid на каталогах, чтобы новые файлы получали ту же группу. Каталог пишет приложение,
    поэтому всё через дескрипторы и без перехода по ссылкам: подменённый на ссылку путь не уведёт
    chown за пределы загрузок. Сам каталог — последним: если обход оборвётся, его повторит следующая
    публикация."""
    gid = grp.getgrnam(group).gr_gid
    for _, _, files, dirfd in os.fwalk(top, topdown=False):
        for name in files:
            # Приложение работает и может удалить файл посреди обхода.
            try:
                st = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                if not stat.S_ISLNK(st.st_mode) and st.st_gid != gid:
                    os.chown(name, -1, gid, dir_fd=dirfd, follow_symlinks=False)
            except FileNotFoundError:
                continue
        st = os.fstat(dirfd)
        if st.st_gid != gid:
            os.fchown(dirfd, -1, gid)
        if not st.st_mode & stat.S_ISGID:
            os.fchmod(dirfd, stat.S_IMODE(st.st_mode) | stat.S_ISGID)


def main(argv):
    parser = argparse.ArgumentParser(prog="serverbase.py")
    sub = parser.add_subparsers(dest="cmd", required=True)
    daemon = sub.add_parser("daemon-json")
    daemon.add_argument("path")
    daemon.add_argument("--dockerd-flags", default="")
    daemon.add_argument("--swarm", action="store_true")
    daemon.add_argument("--no-new-privileges", action="store_true")
    fw = sub.add_parser("firewall-ports")
    fw.add_argument("--listening", action="store_true")
    has = sub.add_parser("nginx-has")
    has.add_argument("directive")
    for name in ("nginx-reads", "nginx-includes"):
        sub.add_parser(name).add_argument("files", nargs="+")
    domain = sub.add_parser("nginx-domain")
    domain.add_argument("domain")
    domain.add_argument("files", nargs="+")
    sub.add_parser("nginx-taken").add_argument("files", nargs="+")
    sub.add_parser("nginx-late").add_argument("file")
    sub.add_parser("nginx-uploads")
    group = sub.add_parser("uploads-group")
    group.add_argument("path")
    group.add_argument("group")
    args = parser.parse_args(argv[1:])
    # Комментарии в чужих настройках бывают не в UTF-8.
    sys.stdin.reconfigure(errors="replace")
    if args.cmd == "daemon-json":
        return daemon_json(args.path, args.dockerd_flags, args.swarm, args.no_new_privileges)
    if args.cmd == "nginx-has":
        return 0 if any(words[0] == args.directive for words in http_directives(sys.stdin.read())) else EXIT_UNCHANGED
    if args.cmd == "nginx-reads":
        return 0 if nginx_reads(sys.stdin.read(), args.files) else EXIT_UNCHANGED
    if args.cmd == "nginx-includes":
        includes = [words for words in http_directives(sys.stdin.read()) if words[0] == "include"]
        return 0 if any(takes_file(words, path) for words in includes for path in args.files) else EXIT_UNCHANGED
    if args.cmd == "nginx-domain":
        print("\n".join(domain_files(args.domain, sys.stdin.read(), args.files)))
        return 0
    if args.cmd == "nginx-taken":
        print("".join("\t".join(row) + "\n" for row in taken_sites(sys.stdin.read(), args.files)), end="")
        return 0
    if args.cmd == "nginx-late":
        print(sites_after(sys.stdin.read(), args.file))
        return 0
    if args.cmd == "nginx-uploads":
        return nginx_uploads()
    if args.cmd == "uploads-group":
        uploads_group(args.path, args.group)
        return 0
    print("\n".join(firewall_ports(args.listening)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
