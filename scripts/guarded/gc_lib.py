"""Shared helpers of the guarded check: hashes, pins, one held child, the total alarm, what the owner's Mac looks like.
Every signal goes to a process group this run started, through its Popen handle, with the leader kept unreaped so its PID stays reserved."""
import ctypes, errno, hashlib, json, os, pwd, re, select, signal, stat, struct, subprocess, sys, time, unicodedata
from pathlib import Path

PY = '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python'
XCODE = '/Applications/Xcode.app/Contents/Developer'
TC = XCODE + '/Toolchains/XcodeDefault.xctoolchain/usr/bin'
NM = TC + '/llvm-nm'
SANDBOX = '/usr/bin/sandbox-exec'
GIT = XCODE + '/usr/bin/git'  # Ruling (12): the real git by its full path. /usr/bin/git is an xcrun shim.
# Every unsandboxed call of the driver carries no DEVELOPER_DIR and this xcrun_db: <run root>/driver-xcrun_db once the root exists (set_tripwire), a file no call may make.
# Before the root only git rev-parse (GIT) and mktemp run; they get a path that cannot be made.
SMALL_ENV = dict(PATH='/usr/bin:/bin', LC_ALL='C', xcrun_db='/var/empty/xcrun_db')


def set_tripwire(root):
    """Ruling (12): an unsandboxed xcrun writes its cache here; the summary fails a run where the file exists."""
    SMALL_ENV['xcrun_db'] = str(Path(root, 'driver-xcrun_db'))
    return SMALL_ENV['xcrun_db']


def owner_home(lookup=pwd.getpwuid, wait=60):
    """The owner's home from the user database, which can be away while the owner's session restarts: asked again each second for at most 60 s, then one plain line and exit 2, before any run root is made. No fallback to HOME or a variable. lookup and wait are the controls' seam."""
    end = time.monotonic() + wait
    while True:
        try:
            return lookup(os.getuid()).pw_dir
        except (KeyError, OSError):
            if time.monotonic() >= end:
                print('the user database did not answer for uid %d: try again' % os.getuid(), file=sys.stderr, flush=True)
                raise SystemExit(2)
            time.sleep(1)


OWNER = owner_home()
TOTAL_CAP = 3540  # The owner's cap is 3600 s; 60 s stay for the last reads and the summary.

deadline = None   # monotonic second of the total alarm
stop_signal = 0


def user_temp():
    # The T path comes from the system, never from a literal.
    out = subprocess.run(['/usr/bin/getconf', 'DARWIN_USER_TEMP_DIR'], env=SMALL_ENV, capture_output=True, check=True).stdout.decode().strip()
    return os.path.realpath(out)


def start_clock(seconds=TOTAL_CAP):
    global deadline
    deadline = time.monotonic() + seconds
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, _on_signal)


def _on_signal(signum, frame):
    global stop_signal
    stop_signal = signum


def stopping():
    if stop_signal:
        return 'signal %d' % stop_signal
    if deadline is not None and time.monotonic() >= deadline:
        return 'total alarm'
    return None


def time_left(cap):
    return cap if deadline is None else min(cap, max(0, deadline - time.monotonic()))


def extend_deadline(seconds):
    # A hold wait is idle time: it does not spend the owner's cap.
    global deadline
    if deadline is not None:
        deadline += seconds


# ---- Files. Every read of a path a lane could write goes through here: no link is followed and no FIFO can block past the alarm.
class Custody(Exception):
    """A sealed file changed, the commit under test tried something the export refuses, or a native attempt's clean-up after an early end raised (R4-3). A safety reason: the steps left do not start."""


def _open_regular(p):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(errno.EINVAL, 'not a regular file', str(p))
    return fd


def sha(p):
    h = hashlib.sha256()
    fd = _open_regular(p)
    try:
        for b in iter(lambda: os.read(fd, 4194304), b''):
            h.update(b)
    finally:
        os.close(fd)
    return h.hexdigest()


def read_regular(p, start=0):
    fd = _open_regular(p)
    try:
        os.lseek(fd, start, os.SEEK_SET)
        return b''.join(iter(lambda: os.read(fd, 4194304), b''))
    finally:
        os.close(fd)


def head(p, n):
    fd = _open_regular(p)
    try:
        return os.read(fd, n)
    finally:
        os.close(fd)


def load(p):
    return json.loads(read_regular(p))


# Sealed files: generated profiles, the tool copy, the guard library. Outside every write root, read only, their hashes held only in this process, compared before every use.
SEALED = {}


def seal_file(p, data, mode=0o400):
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    os.chmod(p, mode)
    SEALED[str(p)] = hashlib.sha256(data).hexdigest()
    return p


def seal_existing(p):
    SEALED[str(p)] = sha(p)
    return p


def sealed(p):
    try:
        same = sha(p) == SEALED.get(str(p))
    except OSError as e:
        raise Custody('sealed file unreadable: %s: %r' % (p, e))
    if not same:
        raise Custody('sealed file changed: %s' % p)
    return p


def check_sealed():
    for p in list(SEALED):
        sealed(p)


# ---- A tree name is refused before anything is written for it.
def check_tree_name(path, seen):
    """No empty, dot or dot-dot part, no absolute path, no .git part, no name that folds onto another, no name below a file or link. seen: folded prefix -> (prefix, kind)."""
    parts = path.split('/')
    if path.startswith('/') or any(x in ('', '.', '..') or x.casefold() == '.git' for x in parts):
        raise Custody('refused tree name: %r' % path)
    for i in range(1, len(parts) + 1):
        prefix = '/'.join(parts[:i])
        row = (prefix, 'folder' if i < len(parts) else 'leaf')
        old = seen.setdefault(unicodedata.normalize('NFD', prefix).casefold(), row)
        if old != row or (row[1] == 'leaf' and old is not row):
            raise Custody('refused tree name: %r collides with %r on a folding filesystem, or sits below a file or link' % (path, old[0]))


def compare_copy(root, R, ignore=()):
    """Tracked rows against a copy. Returns changed or removed rows, and new names outside ignore."""
    root, rows = Path(root), {x['path']: x for x in load(Path(R, 'manifest.json'))['rows']}
    bad, new = [], []
    for p, x in rows.items():
        try:
            f = root / p
            s = os.lstat(f)
            same = stat.S_IMODE(s.st_mode) == x['mode'] and (x['kind'] == 'dir' or (sha(f) == x['sha256'] if x['kind'] == 'file' else hashlib.sha256(os.readlink(f).encode()).hexdigest() == x['sha256']))
        except OSError:  # Gone, a link, a FIFO: never opened, never blocked on.
            same = False
        if not same:
            bad.append(str(root / p))
    for d, ns, fs in os.walk(root):
        rel = os.path.relpath(d, root)
        rel = '' if rel == '.' else rel + '/'
        ns[:] = [n for n in ns if rel + n not in ignore]
        for n in ns + fs:
            if rel + n not in rows:
                new.append(rel + n)
    return bad, new


def save(p, x):
    with Path(p).open('x') as f:
        json.dump(x, f, indent=1, sort_keys=True)
        f.write('\n')


def mkdirs(*paths):
    for p in paths:
        Path(p).mkdir(mode=0o700, parents=True, exist_ok=True)


def pin(p):
    """What the plans compared: identity and bytes. No FIFO or socket is ever opened: regular files only, after lstat, with O_NOFOLLOW."""
    st = os.lstat(p)
    x = dict(path=str(p), device=st.st_dev, inode=st.st_ino, mode=stat.S_IMODE(st.st_mode), kind=stat.S_IFMT(st.st_mode), size=st.st_size, mtime_ns=st.st_mtime_ns, ctime_ns=st.st_ctime_ns, uid=st.st_uid, gid=st.st_gid, nlink=st.st_nlink, flags=st.st_flags)
    if stat.S_ISREG(st.st_mode):
        x['sha256'] = sha(p)
    elif stat.S_ISLNK(st.st_mode):
        x['link'] = os.readlink(p)
    elif not stat.S_ISDIR(st.st_mode):
        x['unexpected_vnode'] = True
    return x


def tree(root, skip=()):
    """Every path under root, pinned. A folder in skip is recorded itself, its contents are not."""
    root = str(root)
    live = {root: pin(root)}
    for d, ns, fs in os.walk(root, followlinks=False):
        if d in skip:
            ns[:] = []
            continue
        for n in ns + fs:
            q = os.path.join(d, n)
            live[q] = pin(q)
    return live


def identity(p):
    s = Path(p).stat()
    return dict(device=s.st_dev, inode=s.st_ino, size=s.st_size, mode=stat.S_IMODE(s.st_mode), mtime_ns=s.st_mtime_ns, uid=s.st_uid)


# ---- One held child.
def ps_rows(flag, value):
    q = subprocess.run(['/bin/ps', flag, value, '-o', 'pid=,ppid=,pgid=,stat=,comm='], env=SMALL_ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    # ps exits 1 with empty stderr when nothing matches. Anything else means the read failed: a row that can only fail the run, so a survivor is never missed by timing.
    if q.returncode not in (0, 1) or q.stderr:
        return [dict(pid=-1, parent=-1, pgid=int(value) if flag == '-g' else -1, state='?', image='ps failed: %r' % q.stderr[:100])]
    rows = []
    for line in q.stdout.decode('utf-8', 'replace').splitlines():
        a = line.split(None, 4)
        if len(a) == 5:
            rows.append(dict(pid=int(a[0]), parent=int(a[1]), pgid=int(a[2]), state=a[3], image=a[4]))
    return rows


def group_rows(leader):
    """Live members of the group by PID, parent and image, without the leader. Names a survivor before any signal goes out."""
    return [x for x in ps_rows('-g', str(leader)) if x['pgid'] == leader and x['pid'] != leader and not x['state'].startswith('Z')]


def group_rows_any(pids):
    return ps_rows('-p', ','.join(str(p) for p in pids)) if pids else []


def signal_group(proc, sig):
    # Only while the leader is unreaped: its PID, so its group ID, cannot have been reused.
    assert proc.returncode is None
    try:
        os.killpg(proc.pid, sig)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def group_absent(pid):
    try:
        os.killpg(pid, 0)
        return False
    except ProcessLookupError:
        return True
    except PermissionError:
        return False


def wait_exit(proc, until, check=None, obey_alarm=True):
    """kqueue NOTE_EXIT, leader left unreaped. None when it exited, else why the wait ended."""
    q = select.kqueue()
    try:
        try:
            q.control([select.kevent(proc.pid, filter=select.KQ_FILTER_PROC, flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT)], 0, 0)
        except ProcessLookupError:
            return None  # A fast child exited before the registration.
        while True:
            why = (stopping() if obey_alarm else None) or ('cap' if time.monotonic() >= until else None) or (check() if check else None)
            if why:
                return why
            if q.control(None, 1, min(.25, max(.001, until - time.monotonic()))):
                return None
    finally:
        q.close()


def close_group(proc, until=30):
    """After the leader's exit. Same-group members are named by PID and image, get the SIGKILL while the PID is reserved, are read again, and only then is the leader reaped."""
    seen = group_rows(proc.pid)
    signaled = signal_group(proc, signal.SIGKILL)
    code = proc.wait(timeout=until)
    end = time.monotonic() + 5
    left = group_rows(proc.pid)
    while left and time.monotonic() < end:
        time.sleep(.05)
        left = group_rows(proc.pid)
    return dict(exit=code, survivors=seen, survivor_signaled=signaled, left_after_kill=left, group_absent=group_absent(proc.pid))


def stop_group(proc, grace=20):
    signal_group(proc, signal.SIGTERM)
    wait_exit(proc, time.monotonic() + grace, obey_alarm=False)


def held(argv, cwd, env, out, err, cap, check=None, preexec=None, grace=20, on_start=None):
    """One child in its own group, capped by cap and the total alarm. Every way out returns a row."""
    start = time.monotonic()
    row = dict(argv=[str(a) for a in argv], cwd=str(cwd), cap=round(cap, 1), stopped=None)
    with open(out, 'xb') as o, open(err, 'xb') as e:
        p = subprocess.Popen([str(a) for a in argv], cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=o, stderr=e, start_new_session=True, preexec_fn=preexec)
        row['pid'] = p.pid
        if on_start:
            on_start(p.pid)
        row['stopped'] = wait_exit(p, start + cap, check)
        if row['stopped']:
            stop_group(p, grace)
        row.update(close_group(p))
    row['seconds'] = round(time.monotonic() - start, 3)
    return row


def row_clean(row):
    """Exit 0, not stopped, nothing left in its group."""
    return row.get('exit') == 0 and not row.get('stopped') and not row.get('survivors') and row.get('group_absent')


# ---- The owner's Mac: read only.
SENTINELS = ['Library/Preferences/com.apple.dt.Xcode.plist', 'Library/Preferences/com.apple.dt.xcodebuild.plist', 'Library/Developer/Xcode/DerivedData', 'Library/Developer/Xcode/UserData', 'Library/Caches/org.swift.swiftpm', 'Library/org.swift.swiftpm', '.cargo/config.toml', '.swiftpm']


HASH_MAX = 4194304  # R4-7: a sentinel file larger than 4 MiB is not hashed; its size and mtime are still compared.


def sentinels(owner=None):
    """Ruling (16): each path's errno when absent, else by lstat its mode, inode, links, uid, gid, mtime and ctime, and a file's size. R4-7 (F-1012) adds what a write with its times put back still changes:
    a regular file's SHA-256, opened without following a link (above 4 MiB 'over 4 MiB, not hashed'); a folder's count of names and the SHA-256 of its sorted names, one level, never the names themselves;
    a link's text. A path that cannot be read records why, so a change in that reads as a change too."""
    out = {}
    for p in SENTINELS:
        q = (owner or OWNER) + '/' + p
        try:
            s = os.lstat(q)
        except OSError as e:
            out[p] = e.errno
            continue
        out[p] = row = dict(mode=s.st_mode, inode=s.st_ino, nlink=s.st_nlink, uid=s.st_uid, gid=s.st_gid, mtime_ns=s.st_mtime_ns, ctime_ns=s.st_ctime_ns)
        try:
            if stat.S_ISDIR(s.st_mode):
                names = sorted(os.listdir(os.fsencode(q)))
                row.update(names=len(names), names_sha256=hashlib.sha256(b'\0'.join(names)).hexdigest())
                continue
            row['size'] = s.st_size
            if stat.S_ISLNK(s.st_mode):
                row['link'] = os.readlink(q)
            elif stat.S_ISREG(s.st_mode):
                row['sha256'] = sha(q) if s.st_size <= HASH_MAX else 'over 4 MiB, not hashed'
        except OSError as e:
            row['unread'] = 'cannot be read: errno %d' % e.errno
    return out


def sentinel_changes(before, after):
    """The one compare of every caller (ruling 16): (changed, ctime_only). A change of anything but ctime, appearing or vanishing included, is changed and stops the run: content, names, link text, mode, owner, size, mtime, inode or links.
    A change of ctime alone is listed as {path, before, after}: only a write that left nothing lasting (R4-7, README limit 17): an extended attribute, an ACL or a flag; a mode changed and changed back; a name made and removed."""
    changed, ctime = [], []
    for p in sorted(set(before) | set(after)):
        x, y = before.get(p), after.get(p)
        if x == y:
            continue
        if isinstance(x, dict) and isinstance(y, dict) and {k for k in set(x) | set(y) if x.get(k) != y.get(k)} == {'ctime_ns'}:
            ctime.append(dict(path=p, before=x['ctime_ns'], after=y['ctime_ns']))
        else:
            changed.append(p)
    return changed, ctime


DEVTOOLS = None  # R4-10: the owner's DeveloperTools cache is read from getconf; a control alone sets a stand-in folder here.


def developer_tools():
    """R4-10 (F-1015): inode, size and mtime of each file under (getconf DARWIN_USER_CACHE_DIR)/com.apple.DeveloperTools, by lstat, at most 500 files (more: the count only). Information, never a gate; never raises."""
    try:
        top = DEVTOOLS or os.path.join(subprocess.run(['/usr/bin/getconf', 'DARWIN_USER_CACHE_DIR'], env=SMALL_ENV, capture_output=True, check=True).stdout.decode().strip(), 'com.apple.DeveloperTools')
        files = {}
        for d, _, fs in os.walk(top):
            for f in fs:
                p = os.path.join(d, f)
                try:
                    s = os.lstat(p)
                    files[os.path.relpath(p, top)] = [s.st_ino, s.st_size, s.st_mtime_ns]
                except OSError as e:
                    files[os.path.relpath(p, top)] = e.errno
        return dict(path=top, count=len(files), files=files if len(files) <= 500 else None)
    except (OSError, subprocess.SubprocessError) as e:
        return dict(unread=repr(e))


def developer_tools_changes(before, after):
    """The names whose inode, size or mtime changed, appeared or went; past 500 files, the count."""
    if not isinstance(before, dict) or not isinstance(after, dict) or 'unread' in before or 'unread' in after:
        return ['not read: %s' % ((before or {}).get('unread') or (after or {}).get('unread') or 'no record')] if before != after else []
    if before.get('files') is None or after.get('files') is None:
        return [] if before.get('count') == after.get('count') else ['%s files, then %s' % (before.get('count'), after.get('count'))]
    return sorted(k for k in set(before['files']) | set(after['files']) if before['files'].get(k) != after['files'].get(k))


LIB = ctypes.CDLL('/usr/lib/libproc.dylib')
LIB.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
LIB.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
LIB.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]


def image(pid):
    buf = ctypes.create_string_buffer(4096)
    return buf.value.decode('utf-8', 'replace') if LIB.proc_pidpath(pid, buf, len(buf)) > 0 else None


def start_time(pid):
    """The kernel's start time of a pid, [seconds, microseconds], or None when it is gone. exec keeps it and a reused pid does not share it: proc_bsdinfo, flavor 3, holds it at byte 120."""
    buf = ctypes.create_string_buffer(136)
    return list(struct.unpack_from('<QQ', buf.raw, 120)) if LIB.proc_pidinfo(pid, 3, 0, buf, 136) == 136 else None


LIBC = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)


def boot_time():
    """kern.boottime, [seconds, microseconds]: a timeval, 8 bytes of seconds and 4 of microseconds."""
    buf, size = ctypes.create_string_buffer(16), ctypes.c_size_t(16)
    if LIBC.sysctlbyname(b'kern.boottime', buf, ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
        raise OSError(ctypes.get_errno(), 'kern.boottime unreadable')
    return list(struct.unpack_from('<qi', buf.raw))


LIBC.renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]


def swap(a, b):
    """Exchanges two names in one step (renamex_np, RENAME_SWAP): at no instant is either name missing. Both must exist."""
    if LIBC.renamex_np(os.fsencode(str(a)), os.fsencode(str(b)), 2) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), str(b))


SIM_DEVICES = 'Library/Developer/CoreSimulator/Devices'


def sim_devices(owner=OWNER):
    """The owner's simulator folder, read only: its uid, and every name under it with its kind, size, inode and times, the SHA-256 of a regular file and the text of a link. Nothing is followed; only regular files are opened.
    xcodebuild has launchd start Apple's simulator service outside every sandbox, and it rewrites device_set.plist there at each native run."""
    top = owner + '/' + SIM_DEVICES
    try:
        st = os.lstat(top)
    except FileNotFoundError:
        return dict(path=top, absent=True, files={})
    files = {}
    for d, ns, fs in os.walk(top, onerror=lambda e: files.update({os.path.relpath(e.filename, top) + '/': dict(error=e.errno)})):  # A folder that cannot be listed is a row, never a silent gap.
        for n in ns + fs:
            p = os.path.join(d, n)
            try:
                s = os.lstat(p)
                row = dict(kind=stat.S_IFMT(s.st_mode), inode=s.st_ino, mtime_ns=s.st_mtime_ns, ctime_ns=s.st_ctime_ns)
                if stat.S_ISREG(s.st_mode):
                    row.update(size=s.st_size, sha256=sha(p))
                elif stat.S_ISLNK(s.st_mode):
                    row['link'] = os.readlink(p)
            except OSError as e:
                row = dict(error=e.errno)
            files[os.path.relpath(p, top)] = row
    return dict(path=top, absent=False, uid=st.st_uid, owners=st.st_uid == os.getuid(), kind=stat.S_IFMT(st.st_mode), files=files)


def images_under(root):
    """Any live process whose image sits under the run root."""
    n = LIB.proc_listallpids(None, 0)
    ids = (ctypes.c_int * (n + 256))()
    got = LIB.proc_listallpids(ids, ctypes.sizeof(ids))
    root = str(root)
    rows = []
    for pid in list(ids)[:max(got, 0)]:
        path = image(pid) if pid > 0 else None
        if path and (path.startswith(root + '/') or path.startswith(root[len('/private'):] + '/')):
            rows.append(dict(pid=pid, path=path))
    return rows


def diag_names(owner=OWNER):
    try:
        return set(os.listdir(owner + '/Library/Logs/DiagnosticReports'))
    except FileNotFoundError:
        return set()


REPORT_NAME = re.compile(r'(.+?)-\d{4}-\d{2}-\d{2}-\d{6}')
ON_PURPOSE = re.compile(r'\d+(guard_child|prompt_child)')  # The two larsal_platform tests that raise SIGQUIT in a forked child on purpose.


def report_body(owner, name):
    """A crash report's body, read with no link followed, or None when it cannot be read or parsed."""
    try:
        _, _, rest = read_regular(owner + '/Library/Logs/DiagnosticReports/' + name).decode('utf-8', 'replace').partition('\n')
        return json.loads(rest)
    except (OSError, ValueError):
        return None


def triggered_frames(body):
    return [f.get('symbol', '') for t in body.get('threads', []) if t.get('triggered') for f in t.get('frames', [])]


def on_purpose_child(owner, name):
    """Which of the two known children wrote this report, or None. Reads only a report that bears this run's own test program name."""
    body = report_body(owner, name)
    if body is None or body.get('exception', {}).get('signal') != 'SIGQUIT':
        return None
    hit = {m.group(1) for f in triggered_frames(body) for m in [ON_PURPOSE.search(f)] if m}
    return sorted(hit)[0] if len(hit) == 1 else None


def rust_toolchain(source):
    """The pinned Rust channel, read from the source given, as the triple the routes name."""
    m = re.search(r'^channel = "([0-9.]+)"$', read_regular(Path(source, 'rust-toolchain.toml')).decode(), re.M)
    assert m, 'rust-toolchain.toml names no numbered channel'
    name = m.group(1) + '-aarch64-apple-darwin'
    assert os.path.isdir(OWNER + '/.rustup/toolchains/' + name), 'toolchain not installed: ' + name
    return name


def swiftlint_path(source, home):
    """check.sh's answer for the pinned binary, read from its install script: $HOME/.local/share/swiftlint/<version>/swiftlint."""
    m = re.search(r'^VERSION=([0-9.]+)$', read_regular(Path(source, 'scripts/install-swiftlint.sh')).decode(), re.M)
    assert m, 'no SwiftLint version in scripts/install-swiftlint.sh'
    return '%s/.local/share/swiftlint/%s/swiftlint' % (home, m.group(1))


def absent_configs(source, cargo_home):
    """Cargo config files Cargo would read, the audit tool's, which it reads from ./.cargo and from the Cargo home, and the Cargo home's bin, where a planted cargo-audit, cargo-deny, cargo-fuzz or rustc would run in the route's place. None may exist: the source's own .cargo/config.toml is the only config."""
    out = [str(Path(source) / '.cargo/config'), str(Path(source) / '.cargo/audit.toml')]
    for p in Path(source).parents:
        out += [str(p / '.cargo/config'), str(p / '.cargo/config.toml')]
    return out + [str(Path(cargo_home) / n) for n in ('config', 'config.toml', 'audit.toml', 'bin')]


def stop_on_configs(source, cargo_home, before):
    left = [p for p in absent_configs(source, cargo_home) if os.path.lexists(p)]
    if left:
        raise Custody('A Cargo home bin or Cargo or audit config files the route does not expect, before %s: %s' % (before, left[:5]))


# ---- The guard library: one build per run, from the tool copy, read by the Rust rows that hold a board or window line and by xctest.
def guard_dylib(R, tool):
    R = Path(R)
    out = R / 'bin/guard-board.dylib'
    if str(out) in SEALED:
        return sealed(out)
    for n in ('bin', 'home', 'tmp', 'modules', 'modules/clang'):
        (R / n).mkdir(mode=0o700, exist_ok=True)
    sdk = XCODE + '/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk'
    env = dict(PATH='/usr/bin:/bin', HOME=str(R / 'home'), TMPDIR=str(R / 'tmp') + '/', CLANG_MODULE_CACHE_PATH=str(R / 'modules/clang'), xcrun_db=SMALL_ENV['xcrun_db'])  # Unsandboxed: no DEVELOPER_DIR (ruling 12).
    subprocess.run([TC + '/clang', '-isysroot', sdk, '-mmacosx-version-min=14.0', '-O1', '-dynamiclib', '-o', 'bin/guard-board.dylib', 'tool/guard-board.c', '-framework', 'AppKit', '-framework', 'CoreFoundation', '-lobjc'], cwd=R, env=env, check=True)
    os.chmod(out, 0o500)
    want = load(Path(tool, 'tables/routes.json'))['binaries']['guard-board.dylib']
    if sha(out) != want:
        raise Custody('the guard library hash %s differs from the table %s' % (sha(out), want))
    return seal_existing(out)


# ---- The guard log: the same gate for xctest and for the Rust rows.
TELEMETRY = {'_NSPasteboardSetPasteVerificationTelemetry', '___NSPasteboardInstallPrevalidationCallbacks_block_invoke'}  # AppKit's own set-up, seen in the discovery run.
REQUEST = re.compile(r'^(\d+) pid (\d+) (\+generalPasteboard|CFPasteboardCreate general|\+pasteboardWithName: general)$')
LOADED = re.compile(r'^(\d+) pid (\d+) loaded, (.*)$')
FRAME = re.compile(r'^\d+\s+(\S+)\s+0x[0-9a-f]+\s+(.*?) \+ \d+$')
OURS = re.compile(r'^(?:Larsal|LarsalTests|LarsalCore|larsal.*)$')


def gate_guard(text, must_load):
    """Each general request must come straight from an AppKit set-up frame. Our frames lower on the stack are the route into AppKit and are counted, not failed: the first frame after the guard decides who asked."""
    report = dict(requests=0, telemetry_first=0, our_frame_lower_on_stack=0, loaded_pids=[], not_found_lines=0, bad=[])
    fails = []
    stacks, cur = [], None
    for line in text.splitlines():
        if LOADED.match(line):
            m = LOADED.match(line)
            if m[3] == 'both methods replaced':
                report['loaded_pids'].append(int(m[2]))
            else:
                report['not_found_lines'] += 1
            cur = None
        elif REQUEST.match(line):
            cur = [line]
            stacks.append(cur)
        elif cur is not None and FRAME.match(line):
            cur.append(line)
        elif cur is not None and line.strip():
            fails.append('guard log line not understood: ' + line[:120])
    for s in stacks:
        report['requests'] += 1
        frames = [FRAME.match(x).groups() for x in s[1:]]
        after = [f for f in frames if f[0] != 'guard-board.dylib']
        first = after[0] if after else ('', '')
        if first[0] == 'AppKit' and first[1] in TELEMETRY:
            report['telemetry_first'] += 1
        else:
            report['bad'].append(s[0] + ' first caller ' + ' '.join(first))
            fails.append('general board request not from an AppKit set-up frame: %s, first caller %s %s' % (s[0], first[0], first[1]))
        if any(OURS.match(f[0]) for f in after[1:]):
            report['our_frame_lower_on_stack'] += 1
    if report['not_found_lines']:
        fails.append('the guard failed to load: %d "methods NOT found" lines' % report['not_found_lines'])
    missing = sorted(set(must_load) - set(report['loaded_pids']))
    if missing:
        fails.append('the guard failed to load: no load line for pid %s' % missing)
    return fails, report


def say(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)
    sys.stdout.flush()
