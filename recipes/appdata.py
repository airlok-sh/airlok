#!/usr/bin/env python3
"""Части восстановления, которым мало bash (app-data.sh):

  appdata.py dump ФАЙЛ                              — дамп дочитывается до конца; печатает его размер без сжатия
  appdata.py unpack АРХИВ НОВАЯ ПРЕЖНЯЯ UID ПРЕДЕЛ  — архив в НОВУЮ папку с правами и группой ПРЕЖНЕЙ
  appdata.py exchange ПАПКА ПАПКА                   — поменять папки местами одним действием ядра

Архив — чужой ввод: его писало приложение или другой сервер. Папку распаковываем рядом с рабочей, поэтому
любая ошибка здесь ничего не меняет.
"""
import ctypes
import errno
import gzip
import os
import resource
import stat
import sys
import tarfile
import zlib

CHUNK = 1 << 20
# Опись, с которой начинается архив томов (volumes.py). У архива папки имена начинаются с «./», поэтому файлом приложения она быть не может.
VOLUMES = ".airlok-volumes.json"
BLOCK = 4096
DUMP_END = b"-- PostgreSQL database dump complete"
# Заголовок pax tarfile читает в память целиком, а его длину задаёт архив.
MEMORY = 1 << 30
AT_FDCWD = -100
RENAME_EXCHANGE = 2
# Где эти папки у приложения внутри контейнера (write_compose в app-deploy.sh).
INSIDE = {"data": "/data/", "uploads": "/data/uploads/"}


class DataError(Exception):
    pass


def check_dump(path):
    """pg_dump заканчивает дамп своей строкой: без неё файл обрезан, хотя сам gzip может быть целым."""
    size, tail = 0, b""
    try:
        with gzip.open(path) as f:
            if f.peek(len(VOLUMES)).startswith(VOLUMES.encode()):
                raise DataError("это копия приложения, запущенного из compose, а здесь оно запускается иначе")
            while chunk := f.read(CHUNK):
                size += len(chunk)
                tail = (tail + chunk)[-BLOCK:]
    except (OSError, EOFError, zlib.error) as e:
        raise DataError(f"дамп базы повреждён: {e}")
    if DUMP_END not in tail:
        raise DataError("дамп базы обрезан: в нём нет конца")
    return size


class Source:
    """Поток архива, который помнит последнее чтение: испорченный заголовок посреди архива tarfile принимает за его
    конец, а настоящий конец — блок нулей."""

    def __init__(self, raw):
        self.raw, self.last = raw, b""

    def read(self, size=-1):
        self.last = self.raw.read(size)
        return self.last

    def seek(self, pos):
        return self.raw.seek(pos)

    def seekable(self):
        return True

    def tell(self):
        return self.raw.tell()


def inside(name):
    """Путь из архива относительно папки, "" — сама папка. Выход за её пределы — ошибка."""
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if name.startswith("/") or ".." in parts or "\0" in name:
        raise DataError(f"в архиве путь за пределы папки: {name[:200]!r}")
    return "/".join(parts)


def safe_link(name, target, root):
    """Ссылка останется в папке, если поднимается только в начале и не выше корня: дальше — одни имена, и каждое
    из них либо настоящее, либо такая же ссылка. root — путь этой папки внутри контейнера: приложение знает её по нему."""
    if target.startswith(root):
        return ".." not in target.split("/")
    parts = target.split("/")
    ups = 0
    while ups < len(parts) and parts[ups] == "..":
        ups += 1
    return bool(target) and not target.startswith("/") and ".." not in parts[ups:] and ups <= name.count("/")


class Unpacker:
    # Права файлов и папок, которые берём из архива.
    FILE_MODE, DIR_MODE = 0o777, 0o777

    def __init__(self, limit, setgid, root):
        self.left, self.limit, self.setgid, self.root = limit, limit, setgid, root
        self.dirs, self.skipped = {}, []

    def spend(self, size):
        self.left -= -(-size // BLOCK) * BLOCK + BLOCK
        if self.left < 0:
            raise DataError(f"не хватает места: на распаковку есть {self.limit >> 20} МБ, а нужно больше")

    def parents(self, name):
        """Каталоги до файла. Идти через ссылку нельзя: она могла прийти из этого же архива."""
        path = ""
        for part in name.split("/")[:-1]:
            path = f"{path}/{part}" if path else part
            try:
                if not stat.S_ISDIR(os.lstat(path).st_mode):
                    raise DataError(f"в архиве путь через файл или ссылку: {name[:200]!r}")
            except FileNotFoundError:
                self.make_dir(path, 0o750)

    def make_dir(self, name, mode):
        self.spend(0)
        os.mkdir(name, 0o700)
        self.dirs[name] = (mode, None)

    def own(self, name, member):
        """Чьё это: здесь всё создаёт сам пользователь приложения."""

    def special(self, member, name):
        raise DataError(f"в архиве устройство или другой особый файл: {name[:200]!r}")

    def link_fits(self, name, target):
        return safe_link(name, target, self.root)

    def clear(self, name):
        """tar допускает один путь дважды, верен последний."""
        try:
            if stat.S_ISDIR(os.lstat(name).st_mode):
                raise DataError(f"в архиве и папка, и файл с одним именем: {name[:200]!r}")
            os.unlink(name)
        except FileNotFoundError:
            pass

    def linkable(self, mode):
        return stat.S_ISREG(mode)

    def file(self, tar, member, name):
        self.clear(name)
        chunks = member.sparse if member.sparse is not None else [(0, member.size)]
        # Карту дыр тоже пишет архив: отрицательный или повторный кусок обошёл бы счёт места.
        end = 0
        for offset, size in chunks:
            if size < 0 or offset < end or offset + size > member.size:
                raise DataError(f"в архиве неверная карта файла {name[:200]!r}")
            end = offset + size
        self.spend(sum(size for _, size in chunks))
        source = tar.extractfile(member)
        with open(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as out:
            for offset, size in chunks:
                source.seek(offset)
                out.seek(offset)
                while size > 0:
                    chunk = source.read(min(size, CHUNK))
                    if not chunk:
                        raise DataError(f"архив обрезан на файле {name[:200]!r}")
                    out.write(chunk)
                    size -= len(chunk)
            out.truncate(member.size)
        self.own(name, member)
        os.chmod(name, member.mode & self.FILE_MODE)
        os.utime(name, (member.mtime, member.mtime))

    def add(self, tar, member):
        self.put(tar, member, inside(member.name))

    def put(self, tar, member, name):
        if member.isdir():
            if name:
                self.parents(name)
                if not os.path.lexists(name):
                    self.make_dir(name, 0)
                elif not stat.S_ISDIR(os.lstat(name).st_mode):
                    raise DataError(f"в архиве и папка, и файл с одним именем: {name[:200]!r}")
                self.own(name, member)
                self.dirs[name] = (member.mode & self.DIR_MODE, member.mtime)
            return
        if not name:
            raise DataError("в архиве вместо папки что-то другое")
        self.parents(name)
        if member.isreg():
            self.file(tar, member, name)
        elif member.issym():
            if not self.link_fits(name, member.linkname):
                self.skipped.append(name)
                return
            self.clear(name)
            self.spend(0)
            os.symlink(member.linkname, name)
            self.own(name, member)
        elif member.islnk():
            target = self.target(member.linkname)
            self.parents(target)
            if target == name or not os.path.lexists(target) or not self.linkable(os.lstat(target).st_mode):
                raise DataError(f"в архиве жёсткая ссылка в никуда: {name[:200]!r}")
            self.clear(name)
            self.spend(0)
            os.link(target, name, follow_symlinks=False)
        else:
            self.special(member, name)

    def target(self, name):
        return inside(name)

    def finish(self):
        # Права каталогам — в конце и с самых глубоких: в закрытый на запись файл уже не положить.
        for name in sorted(self.dirs, key=lambda n: n.count("/"), reverse=True):
            mode, mtime = self.dirs[name]
            os.chmod(name, mode | self.setgid)
            if mtime is not None:
                os.utime(name, (mtime, mtime))


def drop_root(uid, gid):
    """Дальше — от пользователя приложения: даже ошибка в разборе архива не запишет ничего мимо его папки."""
    if os.geteuid() != 0:
        return
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)


def limit_memory():
    _, hard = resource.getrlimit(resource.RLIMIT_AS)
    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY, hard))


def next_member(tar):
    """Следующая запись. В файлах с дырами, которые писал GNU tar, tarfile ошибается дважды: вместо имени не из ASCII берёт служебное, а после файла
    больше 8 ГБ ищет следующую запись не там."""
    member = tar.next()
    if member is None or member.pax_headers.get("GNU.sparse.major") != "1" or member.sparse is None:
        return member
    head = member.pax_headers
    member.name = head.get("GNU.sparse.name", member.name)
    member.size = int(head.get("GNU.sparse.realsize", member.size))
    if "size" in head:
        # Карта дыр лежит перед данными и входит в их размер.
        listing = blocks(len(f"{len(member.sparse)}\n" + "".join(f"{offset}\n{size}\n" for offset, size in member.sparse)))
        packed = blocks(int(head["size"]))
        if packed < listing:
            raise DataError("архив повреждён: неверный размер файла с дырами")
        tar.offset = member.offset_data - listing + packed
    return member


def blocks(size):
    return -(-size // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE


def each_member(f, add, finish):
    """Прочесть архив до последнего байта: add(tar, member) на каждую запись, finish() — после них."""
    try:
        with gzip.GzipFile(fileobj=f) as raw:
            source = Source(raw)
            with tarfile.open(fileobj=source, mode="r:") as tar:
                while member := next_member(tar):
                    add(tar, member)
                    tar.members = []  # иначе список миллиона файлов остался бы в памяти
            if source.last != bytes(tarfile.BLOCKSIZE):
                raise DataError("архив обрезан или повреждён")
            # Контрольная сумма gzip — в самом конце, до неё tarfile не дочитывает.
            while raw.read(CHUNK):
                pass
            finish()
    except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile, UnicodeError, ValueError, OverflowError) as e:
        raise DataError(f"архив повреждён: {e}")
    except MemoryError:
        raise DataError("архив повреждён: заголовок не помещается в память")


def unpack(archive, new, old, uid, limit):
    was = os.stat(old)
    os.mkdir(new, 0o700)
    os.chown(new, uid, was.st_gid)
    os.chmod(new, stat.S_IMODE(was.st_mode))
    limit_memory()
    with open(archive, "rb") as f:
        os.chdir(new)
        drop_root(uid, was.st_gid)
        os.umask(0o022)
        out = Unpacker(limit, was.st_mode & stat.S_ISGID, INSIDE[os.path.basename(old)])

        def add(tar, member):
            if member.name == VOLUMES:
                raise DataError("это копия приложения, запущенного из compose, а здесь оно запускается иначе")
            out.add(tar, member)

        each_member(f, add, out.finish)
    return out.skipped


def exchange(a, b):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(AT_FDCWD, os.fsencode(a), AT_FDCWD, os.fsencode(b), RENAME_EXCHANGE):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), a)


def main():
    op, args = sys.argv[1] if len(sys.argv) > 1 else "", sys.argv[2:]
    try:
        if op == "dump" and len(args) == 1:
            print(check_dump(args[0]))
        elif op == "unpack" and len(args) == 5:
            skipped = unpack(*args[:3], int(args[3]), int(args[4]))
            if skipped:
                print(f"ссылки за пределы папки не восстановлены: {', '.join(s[:100] for s in skipped[:5])}"
                      + (f" и ещё {len(skipped) - 5}" if len(skipped) > 5 else ""))
        elif op == "exchange" and len(args) == 2:
            exchange(*args)
        else:
            sys.exit("использование: appdata.py dump ФАЙЛ | unpack АРХИВ НОВАЯ ПРЕЖНЯЯ UID ПРЕДЕЛ | exchange ПАПКА ПАПКА")
    except DataError as e:
        sys.exit(str(e))
    except OSError as e:
        sys.exit("на диске кончилось место" if e.errno in (errno.ENOSPC, errno.EDQUOT) else str(e))
    return 0


if __name__ == "__main__":
    sys.exit(main())
