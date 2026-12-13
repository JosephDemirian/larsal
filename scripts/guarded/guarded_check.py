#!/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python -B -I
"""One guarded check of one commit: guarded_check.py <git-commit-or-tree-path> [--only static,rust,native,docs,fuzz] [--part N/3 [--part-of ROOT]]
    [--repo PATH] [--baseline FILE] [--waivers FILE] [--hold FILE] [--busy FILE [--busy-from WORDS] [--busy-to WORDS]]
See README.md. Exit 0 only for a full run where every step passed and every grant held; 1 FAIL, 3 NEEDS_REVIEW, 4 a part passed."""
import argparse, contextlib, fcntl, hashlib, json, os, shutil, stat, subprocess, sys, time, traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gc_lib as L
import gc_pins, gc_profiles

ORDER = ['static', 'rust', 'native', 'docs', 'fuzz']
# R4-1: the three parts of a run of record, each its own run under the cap (README, The 60-minute cap and the three-part form). One line: the lead's levers read it.
PARTS = {1: ['static'], 2: ['rust'], 3: ['native', 'docs', 'fuzz']}
SKIP_EMPTY = {'.git', 'target', '.serena', '.impeccable'}
HOLD_POLL, HOLD_MAX = 30, 1800
# Replace refs and grafts off: a local ref or file must not change what a commit's hash reads as, in no diff. The variable wins over the repository's own core.useReplaceRefs.
# Ruling (12): the real git by its full path, with no DEVELOPER_DIR; xcrun_db is the run's tripwire once the root exists.
GIT_ENV = dict(L.SMALL_ENV, GIT_OPTIONAL_LOCKS='0', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null', HOME='/nonexistent', GIT_NO_REPLACE_OBJECTS='1', GIT_GRAFT_FILE='/dev/null')
GIT_MODES = ('100644', '100755', '120000')


def git(repo, *a, data=None):
    return subprocess.run([L.GIT, '-C', str(repo), '-c', 'core.fsmonitor=false', *a], env=GIT_ENV, input=data, capture_output=True, check=True).stdout


def resolve(arg, repo):
    # With --repo the word is a commit. Without it, only a repo's top folder counts as a tree path, so a commit word that is also a folder name stays a commit word.
    given, ref = Path(repo or '.').resolve(), arg
    if not repo and os.path.isdir(arg) and Path(git(arg, 'rev-parse', '--show-toplevel').decode().strip()) == Path(arg).resolve():
        given, ref = Path(arg).resolve(), 'HEAD'
    given = Path(git(given, 'rev-parse', '--show-toplevel').decode().strip())
    commit = git(given, 'rev-parse', '--verify', ref + '^{commit}').decode().strip()
    tree = git(given, 'rev-parse', commit + '^{tree}').decode().strip()
    return given, commit, tree


def refuse_repo(given):
    """A repository with replace refs or a shallow file is refused: what it shows is not what its commits hold."""
    refs = git(given, 'for-each-ref', '--format=%(refname)', 'refs/replace/').decode().split()
    if refs:
        raise L.Custody('repository refused: it has replace refs: %s' % refs[:5])
    shallow = git(given, 'rev-parse', '--path-format=absolute', '--git-path', 'shallow').decode().strip()
    if os.path.lexists(shallow):
        raise L.Custody('repository refused: it has a shallow file: %s' % shallow)


def hashes_at(given, commit):
    """The answer for gc_pins.evaluate: each path's tree or blob hash at the commit, None when the commit has no such path."""
    def answer(paths):
        lines = git(given, 'cat-file', '--batch-check', data=''.join('%s:%s\n' % (commit, p) for p in paths).encode()).decode().splitlines()
        assert len(lines) == len(paths)
        return {p: None if line.endswith(' missing') else line.split()[0] for p, line in zip(paths, lines)}
    return answer


def run_export(given, commit, tree, R, tool):
    """The export under its own sandbox: its only write root is R/e. The profile is outside that root. Returns the counts; the driver writes the manifest."""
    (R / 'e').mkdir()
    profile = L.seal_file(R / 'export.sb', gc_profiles.export_profile(str(R / 'e')).encode())
    q = subprocess.run([L.SANDBOX, '-f', profile, L.PY, '-B', '-I', tool / 'guarded_check.py', '--export-child', given, commit, tree, R], env=GIT_ENV, capture_output=True, stdin=subprocess.DEVNULL, timeout=L.time_left(600))
    if q.returncode:
        raise L.Custody('export refused or failed: ' + q.stderr.decode('utf-8', 'replace').strip()[-400:])
    out = json.loads(q.stdout)
    L.save(R / 'manifest.json', out['manifest'])
    return dict(out['counts'], manifest_sha256=L.sha(R / 'manifest.json'))


def export(given, commit, tree, R):
    """Exactly the tracked files of the commit, by blob. File and folder modes never gain a bit over git's and are narrowed by what the given tree has; its empty folders come along. No .serena, .impeccable or target.
    A name, a kind or a link that could write or read outside the export is refused before anything is written for it."""
    e = R / 'e'
    os.umask(0o022)
    e.mkdir(exist_ok=True)
    real = os.path.realpath(e)
    seen = {}
    listed = git(given, 'ls-tree', '-r', '-z', '--full-tree', commit).split(b'\0')
    rows = []
    q = subprocess.Popen([L.GIT, '-C', str(given), 'cat-file', '--batch'], env=GIT_ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    restricted = 0
    try:
        for entry in listed:
            if not entry:
                continue
            meta, path = entry.split(b'\t', 1)
            mode, kind, blob = meta.decode().split()
            path = path.decode()
            assert kind == 'blob' and mode in GIT_MODES, 'not a regular file or link, cannot be exported: ' + path
            assert path.split('/')[0] not in SKIP_EMPTY, 'tracked file in an excluded folder: ' + path
            L.check_tree_name(path, seen)
            q.stdin.write(blob.encode() + b'\n')
            q.stdin.flush()
            head = q.stdout.readline().split()
            assert head[0].decode() == blob and head[1] == b'blob'
            size = int(head[2])
            data = q.stdout.read(size)
            q.stdout.read(1)
            f = e / path
            f.parent.mkdir(parents=True, exist_ok=True)
            if not (os.path.realpath(f.parent) + '/').startswith(real + '/'):
                raise L.Custody('refused tree name: the parent of %r leaves the export' % path)
            if mode == '120000':
                target = data.decode()
                if target.startswith('/') or os.path.normpath(os.path.join(os.path.dirname(path), target)).split('/')[0] == '..':
                    raise L.Custody('refused link: %r points outside the export' % path)
                os.symlink(data, f)
                rows.append(dict(path=path, kind='symlink', mode=stat.S_IMODE(os.lstat(f).st_mode), sha256=hashlib.sha256(data).hexdigest()))
                continue
            want = int(mode, 8) & 0o777
            try:
                disk = given / path
                if stat.S_ISREG(os.lstat(disk).st_mode):
                    narrowed = want & stat.S_IMODE(os.lstat(disk).st_mode)
                    restricted += narrowed != want
                    want = narrowed
            except FileNotFoundError:
                pass
            fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as out:
                out.write(data)
            os.chmod(f, want)
            rows.append(dict(path=path, kind='file', mode=want, sha256=hashlib.sha256(data).hexdigest()))
    finally:
        q.stdin.close()
        q.stdout.close()
        q.wait(timeout=30)
    # A link's text can stay inside while its chain walks out. Now every name exists, each link is resolved as the kernel would.
    for x in rows:
        if x['kind'] == 'symlink' and not (os.path.realpath(e / x['path']) + '/').startswith(real + '/'):
            raise L.Custody('refused link: %r resolves outside the export' % x['path'])
    # Empty folders of the given tree.
    empties = []
    for d, ns, fs in os.walk(given):
        rel = os.path.relpath(d, given)
        ns[:] = [n for n in ns if not (n in SKIP_EMPTY and rel == '.') and not (rel == 'fuzz' and n == 'target') and not os.path.islink(os.path.join(d, n))]
        if rel != '.' and not ns and not fs and rel.split('/')[0] not in SKIP_EMPTY:
            empties.append(rel)
            (e / rel).mkdir(parents=True, exist_ok=True)
    # Folder modes last, deepest first.
    dirs = []
    for d, ns, _ in os.walk(e, topdown=False):
        rel = os.path.relpath(d, e)
        if rel == '.':
            continue
        want = 0o755
        with contextlib.suppress(OSError):
            want &= stat.S_IMODE(os.lstat(given / rel).st_mode)
        os.chmod(d, want)
        dirs.append(dict(path=rel, kind='dir', mode=want, sha256=None))
    os.chmod(e, 0o700)
    return dict(commit=commit, tree=tree, given=str(given), rows=sorted(rows + dirs, key=lambda x: x['path'])), dict(tracked=len(rows), restricted_modes=restricted, empty_folders=len(empties), folders=len(dirs))


compare_copy = L.compare_copy


def tool_files(folder):
    return sorted(p for q in (Path(folder), Path(folder) / 'tables') if q.is_dir() for p in q.iterdir() if p.is_file() and p.name != '.DS_Store')


def tool_hashes(folder):
    return {os.path.relpath(p, folder): L.sha(p) for p in tool_files(folder)}


def copy_tool(R):
    """R/tool: read only, outside every write root, sealed."""
    t = R / 'tool'
    (t / 'tables').mkdir(mode=0o700, parents=True)
    for p in tool_files(HERE):
        L.seal_file(t / os.path.relpath(p, HERE), L.read_regular(p))
    os.chmod(t / 'tables', 0o500)
    os.chmod(t, 0o500)


def executables(toolchain):
    o = L.OWNER
    rust = o + '/.rustup/toolchains/' + toolchain + '/bin/'
    names = [L.PY, L.SANDBOX, L.NM, '/usr/bin/env', L.GIT, '/usr/bin/jq', '/usr/bin/log', '/bin/ps', '/bin/cp', '/bin/bash', L.XCODE + '/usr/bin/xcodebuild', rust + 'cargo', rust + 'rustc'] + [o + '/.cargo/bin/' + n for n in ('cargo', 'rustc', 'cargo-deny', 'cargo-audit', 'cargo-geiger', 'cargo-fuzz')]
    return {p: L.sha(os.path.realpath(p)) for p in names}


class Run:
    def __init__(self, args, R=None, commit=None):
        self.args, self.R, self.commit = args, R, commit
        self.hold_seconds = 0
        self.hold_ran_out = False
        self.marks = []  # What this run did at the busy mark: run.json and summary.txt.
        self.made, self.mine = None, None  # This run's mark, from its first heavy step to its end (ruling 9).

    def hold(self):
        """Wait while the hold file exists. The wait is idle time: it does not spend the total alarm, so the alarm cannot end it. Only a stop signal or HOLD_MAX does, and neither starts the step."""
        h = self.args.hold
        if not h or not os.path.exists(h):
            return
        assert not self.hold_ran_out, 'hold still there: it already ran out its %d seconds' % HOLD_MAX  # A later step does not wait it out again.
        t0 = time.monotonic()
        L.say('waiting for', h)
        while os.path.exists(h):
            assert not L.stop_signal, 'stopped by a signal during the hold'
            self.hold_ran_out = time.monotonic() - t0 >= HOLD_MAX
            assert not self.hold_ran_out, 'hold still there after %d seconds' % HOLD_MAX
            time.sleep(HOLD_POLL)
        waited = time.monotonic() - t0
        self.hold_seconds += waited
        L.extend_deadline(waited)

    def stale(self, b):
        """Why a mark found at b is a dead run's, or None: then it is someone's hold. Only one JSON line naming a pid can be stale: that pid gone, or now another process by its start time.
        The boot time counts only beside one of those (F4): a live pid with its own start time is a live run, whatever its boot field holds. Words, an empty mark, or anything unreadable is a hold."""
        try:
            st, raw = os.lstat(b), L.read_regular(b)
            mark = json.loads(raw)
            pid, start, boot = mark['pid'], mark['start'], mark['boot']
            if not (raw.endswith(b'\n') and raw.count(b'\n') == 1 and isinstance(pid, int) and pid > 0 and {'commit', 'root'} <= set(mark)):
                return None
            now = L.start_time(pid)
            why = ('its pid %d is gone' % pid if now is None else
                   'its pid %d is now another process: start time %s, the mark holds %s' % (pid, now, start) if now != start else None)
            if why and L.boot_time() != boot:
                why += '; the Mac booted since: boot time %s, the mark holds %s' % (L.boot_time(), boot)
        except (OSError, ValueError, KeyError, TypeError):
            return None
        return why and dict(event='removed as stale', mark=mark, why=why, inode=(st.st_dev, st.st_ino), raw=raw)

    def words(self, b):
        """--busy-from: the mark holds exactly that one line of words, the lead's mark handed to this run. Any other content is a hold."""
        w = self.args.busy_from
        try:
            st, raw = os.lstat(b), L.read_regular(b)
        except OSError:
            return None
        if not w or raw != w.encode() + b'\n':
            return None
        return dict(event='taken over from words', mark=w, why='the mark held exactly the --busy-from line', inode=(st.st_dev, st.st_ino), raw=raw)

    @contextlib.contextmanager
    def locked(self, b):
        """F5: the tool changes a mark only under an exclusive flock on one fixed file beside it, <mark>.lock, made once and never removed. Two runs never act on one reading."""
        fd = os.open(b + '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


    def create(self, b, data):
        """Under the lock: the mark made by exclusive create, only while the path is free. Returns its stat, or None."""
        try:
            fd = os.open(b, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            return None
        try:
            os.write(fd, data)
            return os.fstat(fd)
        finally:
            os.close(fd)

    def put(self, b, data, found):
        """Under the lock: data goes in at b by swapping names with a new file beside it (renamex_np RENAME_SWAP), so a mark exists at every instant.
        What came out must be the file read as found, by inode and bytes: then returns (the new mark's stat, the name that now holds what came out).
        Otherwise the swap is undone and None returned; nothing else is touched, so no run's mark is ever removed by a reading that went stale (F5).
        F-863: when the mark went between the read and the swap, nothing came out: the new file goes, the event is recorded and GONE returned.
        A .new file stays only as README rule 13 says: the driver killed between making it and the swap, or another writer changing the mark between the two swaps."""
        tmp = '%s.%s.new' % (b, Path(self.R).name)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, data)
            made = os.fstat(fd)
        finally:
            os.close(fd)
        try:
            L.swap(tmp, b)
        except FileNotFoundError:
            os.unlink(tmp)
            self.marks.append(dict(event='gone between reading and taking: nothing swapped, the new file removed', why=found['why'], at=time.time()))
            return GONE
        st = os.lstat(tmp)
        if (st.st_dev, st.st_ino) == found['inode'] and L.read_regular(tmp) == found['raw']:
            return made, tmp
        try:
            L.swap(tmp, b)
        except FileNotFoundError:  # The new mark went from b too: what came out goes back only onto a free name, never over another file.
            try:
                os.link(tmp, b)
                os.unlink(tmp)
            except FileExistsError:
                pass
            self.marks.append(dict(event='changed between reading and taking, then gone: put back if the name was free', why=found['why'], at=time.time()))
            return None
        st = os.lstat(tmp)
        if (st.st_dev, st.st_ino) == (made.st_dev, made.st_ino):
            os.unlink(tmp)  # The new file, back beside the mark.
        self.marks.append(dict(event='changed between reading and taking: put back as it was', why=found['why'], at=time.time()))
        return None

    def take(self, b, mine):
        """One try, under the lock: made exclusively when the path is free, or swapped in for a dead run's line or the --busy-from words, which move into this root. Returns this run's mark's stat, or None for a hold.
        F-863: when what it would replace went before the swap, the mark is made by exclusive create under the same lock."""
        with self.locked(b):
            made = self.create(b, mine)
            if made:
                return made
            found = self.stale(b) or self.words(b)
            got = found and self.put(b, mine, found)
            if got is GONE:
                made = self.create(b, mine)
                self.marks.append(dict(event='made after the mark it would replace was gone' if made else 'the path was taken again: a hold', why=found['why'], mark=found['mark'], at=time.time()))
                return made
            if not got:
                return None
            dest = Path(self.R, 'busy-mark-%d-%s.txt' % (len(self.marks), 'stale' if found['event'] == 'removed as stale' else 'words'))
            os.rename(got[1], dest)
            self.marks.append(dict(event=found['event'], why=found['why'], mark=found['mark'], moved_to=str(dest), at=time.time()))
            L.say('busy mark', found['event'] + ':', found['why'])
            return got[0]

    def leave(self, b, mine, made, words):
        """On every way out, under the lock, and only while the mark is still this run's by inode and bytes: swapped for the words when given, else removed. Not this run's: left alone and recorded.
        F-863: this run's mark gone on the way out: the words are made by exclusive create only while the path is free, and recorded."""
        data = words and words.encode() + b'\n'
        with self.locked(b):
            gone = False
            try:
                st = os.lstat(b)
                ours = (st.st_dev, st.st_ino) == (made.st_dev, made.st_ino) and L.read_regular(b) == mine
            except FileNotFoundError:
                ours, gone = False, True
            except OSError:
                ours = False
            if not ours:
                if gone and data:
                    got = self.create(b, data)
                    self.marks.append(dict(event='this run\'s mark was gone on the way out: ' + ('--busy-to words made' if got else 'the path was taken again, left alone'), mark=words if got else None, at=time.time()))
                else:
                    self.marks.append(dict(event='gone on the way out' if gone else 'not this run\'s on the way out: left alone', at=time.time()))
                return
            if not data:
                os.unlink(b)
                self.marks.append(dict(event='removed on the way out', why='no --busy-to' if not self.args.busy_to else 'stopped or not PASS: no --busy-to words', at=time.time()))
                return
            got = self.put(b, data, dict(inode=(made.st_dev, made.st_ino), raw=mine, why='--busy-to'))
            if got is GONE:
                got = self.create(b, data)
                self.marks.append(dict(event='this run\'s mark was gone on the way out: ' + ('--busy-to words made' if got else 'the path was taken again, left alone'), mark=words if got else None, at=time.time()))
            elif got:
                try:
                    os.unlink(got[1])  # This run's own mark, swapped out.
                except OSError as e:
                    self.unlink_failed(b, data, got, e)
                    raise
                self.marks.append(dict(event='left as words', why='--busy-to', mark=words, at=time.time()))

    def unlink_failed(self, b, data, got, e):
        """R4-8 (F-1013), still under the lock: the swapped-out mark could not be removed. The words just placed go, only while the mark holds exactly them by inode and bytes, and the unlink is tried once more.
        Both events are recorded and the caller re-raises, so finish records the mark crash, Overall reads FAIL and no words stay. A .new still left is named in its event, so in summary.txt (README rule 13)."""
        try:
            st = os.lstat(b)
            placed = (st.st_dev, st.st_ino) == (got[0].st_dev, got[0].st_ino) and L.read_regular(b) == data
        except OSError:
            placed = False
        if placed:
            os.unlink(b)
        self.marks.append(dict(event='the swapped-out mark could not be removed: ' + ('the words just placed removed' if placed else 'the mark no longer held exactly the words placed: left alone'), why=repr(e), at=time.time()))
        try:
            os.unlink(got[1])
            self.marks.append(dict(event='the swapped-out mark removed on the second try', at=time.time()))
        except OSError as again:
            self.marks.append(dict(event='the swapped-out mark could not be removed on the second try: %s left' % got[1], why=repr(again), at=time.time()))

    def acquire(self):
        """Ruling (9): the busy mark names this run in one JSON line from before its first heavy step to its end, one mark with no gap. Taken by take() after the hold wait, before the step's first command;
        a hold is waited on, polled every HOLD_POLL s for at most HOLD_MAX s. F-862: the stop signal is read before every take and through the wait, so a stopped run never takes the mark."""
        b = self.args.busy
        if not b or self.made:
            return
        self.mine = (json.dumps(dict(pid=os.getpid(), start=L.start_time(os.getpid()), commit=self.commit, root=str(self.R), boot=L.boot_time()), sort_keys=True) + '\n').encode()
        t0 = time.monotonic()
        while True:
            if L.stop_signal:
                raise Held('stopped by a signal before the busy mark was taken')
            made = self.take(b, self.mine)
            if made:
                break
            if time.monotonic() - t0 >= HOLD_MAX:
                raise Held('busy mark held by another run after %d seconds' % HOLD_MAX)
            for _ in range(HOLD_POLL):
                if L.stop_signal:
                    break
                time.sleep(1)
        self.made = made
        self.marks.append(dict(event='taken', at=time.time()))
        waited = time.monotonic() - t0
        self.hold_seconds += waited
        L.extend_deadline(waited)
        if L.stop_signal:  # The signal came during the take itself: the mark goes at once, with no words.
            self.release(False)
            raise Held('stopped by a signal as the busy mark was taken: removed')

    def release(self, words_allowed):
        """On every way out. The --busy-to words only for a run that was not stopped and, for parts 1 and 2 of the three-part form, reads PASS (ruling 9, R4-1); else the mark is removed."""
        if not self.made:
            return
        made, self.made = self.made, None
        self.leave(self.args.busy, self.mine, made, self.args.busy_to if words_allowed and not L.stop_signal else None)

    def mark_read(self):
        """R4-5 (F-1010): the mark read once as a step begins, after acquire() and before the step's first command: this run's own line by inode and bytes, which inode, and when."""
        if not self.args.busy:
            return None
        try:
            st = os.lstat(self.args.busy)
            ours = bool(self.made) and (st.st_dev, st.st_ino) == (self.made.st_dev, self.made.st_ino) and L.read_regular(self.args.busy) == self.mine
            inode = [st.st_dev, st.st_ino]
        except OSError:
            ours, inode = False, None
        return dict(ours=ours, inode=inode, at=time.time())


class Held(Exception):
    """The busy mark could not be taken: the steps left do not start."""


GONE = 'gone'



def words_line(w):
    """--busy-from and --busy-to: one line of words, never a JSON mark, so no run can read it as a dead run's."""
    if w is not None and (not w.strip() or '\n' in w or '\r' in w or w.lstrip().startswith('{')):
        raise ValueError('not one line of words: %r' % w)
    return w


def file_sha(p):
    return L.sha(p) if p else None


def earlier(path, n, commit, tool, baseline, waivers):
    """R4-1: part n of this commit's run of record, read at path. Five conditions: the same commit in its run.json and summary.json; this very tool copy (the tool's own file hashes);
    steps exactly PARTS[n], requested the same, role 'part n/3'; Overall PASS in summary.json and summary.txt; the same baseline file and the same waiver file (or none both), by the SHA-256 its run.json holds (F-855).
    Each file is read once, so what is hashed is what is judged. Returns (its entry, the conditions it fails, its run.json)."""
    A = Path(path).resolve()
    raw_run, raw_s = L.read_regular(A / 'run.json'), L.read_regular(A / 'summary.json')
    run, s = json.loads(raw_run), json.loads(raw_s)
    text = L.read_regular(A / 'summary.txt').decode('utf-8', 'replace').splitlines()
    bad, want = [], 'part %d/3' % n
    if run.get('commit') != commit or s.get('commit') != commit:
        bad.append('part %d ran commit %s, not %s' % (n, run.get('commit'), commit))
    theirs = run.get('tool_sha256') or {}
    if theirs != tool:
        bad.append('part %d ran another tool copy: %s differ' % (n, sorted(k for k in set(tool) | set(theirs) if tool.get(k) != theirs.get(k))[:10]))
    if run.get('steps') != PARTS[n] or s.get('requested') != PARTS[n] or run.get('role') != want:
        bad.append('the root at %s ran steps %s as %s, not %s as %s' % (A, ','.join(run.get('steps') or []), run.get('role'), ','.join(PARTS[n]), want))
    if s.get('overall') != 'PASS' or not text or not text[0].startswith('Overall PASS'):
        bad.append('part %d reads %s, not PASS' % (n, s.get('overall') if s.get('overall') != 'PASS' else repr(text[0] if text else '')))
    for what, mine in (('baseline', baseline), ('waivers', waivers)):
        if run.get(what + '_sha256', 'none recorded') != file_sha(mine):
            bad.append('part %d ran with another %s file: SHA-256 %s, this part %s' % (n, what, run.get(what + '_sha256', 'none recorded'), file_sha(mine)))
    entry = dict(part=n, root=str(A), overall=text[0] if text else None, total_seconds=s.get('total_seconds'), hold_wait_seconds=s.get('hold_wait_seconds'),
                 lines=[x for x in text if x.startswith(('baseline:', 'waivers:'))], run_sha256=hashlib.sha256(raw_run).hexdigest(), summary_sha256=hashlib.sha256(raw_s).hexdigest())
    return entry, bad, run


def part_of(path, part, commit, tool, baseline, waivers):
    """R4-1 (amends ruling 6 and F-855): part N names part N-1's root, which must hold the five conditions of earlier(). Part 3 also reads part 1 through part 2's run.json:
    part 1's root as part 2 recorded it, its run.json and summary.json by the SHA-256 part 2 recorded, and the five conditions again; a part 1 gone or changed is refused.
    Returns the entries this part records (part 1's, then part 2's), or raises ValueError naming every failed condition."""
    entry, bad, run = earlier(path, part - 1, commit, tool, baseline, waivers)
    entries = [entry]
    if part == 3:
        one = [x for x in (run.get('part_of') or []) if isinstance(x, dict) and x.get('part') == 1]
        if len(one) != 1:
            bad.append('part 2 at %s records no part 1' % entry['root'])
        else:
            try:
                first, bad1, _ = earlier(one[0].get('root'), 1, commit, tool, baseline, waivers)
                bad += bad1
                if (first['run_sha256'], first['summary_sha256']) != (one[0].get('run_sha256'), one[0].get('summary_sha256')):
                    bad.append('part 1 at %s changed since part 2 read it: run.json and summary.json SHA-256 %s and %s, part 2 recorded %s and %s' % (first['root'], first['run_sha256'], first['summary_sha256'], one[0].get('run_sha256'), one[0].get('summary_sha256')))
                entries = [first, entry]
            except (OSError, ValueError, TypeError, AttributeError) as e:
                bad.append('part 1 at %s, as part 2 recorded it, cannot be read: %s' % (one[0].get('root'), e))
    if bad:
        raise ValueError('; '.join(bad))
    return entries


def part_arg(v):
    """--part: exactly 1/3, 2/3 or 3/3 (R4-1); anything else is a usage error, exit 2, before any root."""
    if v not in ('1/3', '2/3', '3/3'):
        raise argparse.ArgumentTypeError('the parts are 1/3, 2/3 and 3/3, not %r' % v)
    return int(v[0])


def role_of(steps, part):
    """R4-1: a run of record is a full run or one of the three parts (--part N/3). Any other --only run is not one. Native's stages and attempts (G1, A1, B1) are not parts."""
    return 'part %d/3' % part if part else 'full' if steps == ORDER else 'other'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('target')
    ap.add_argument('--only')
    ap.add_argument('--part', type=part_arg)
    ap.add_argument('--repo')
    ap.add_argument('--baseline')
    ap.add_argument('--waivers')
    ap.add_argument('--hold')
    ap.add_argument('--busy')
    ap.add_argument('--busy-from', type=words_line)
    ap.add_argument('--busy-to', type=words_line)
    ap.add_argument('--part-of')
    a = ap.parse_args()
    if (a.busy_from or a.busy_to) and not a.busy:
        ap.error('--busy-from and --busy-to need --busy')
    steps = (a.only or ','.join(PARTS[a.part] if a.part else ORDER)).split(',')
    assert steps and set(steps) <= set(ORDER), 'steps are ' + ','.join(ORDER)
    steps = [s for s in ORDER if s in steps]
    # R4-1: the part's own refusals, before any root and before any step.
    if a.part and steps != PARTS[a.part]:
        sys.exit('refused: --part %d/3 runs --only %s, not %s' % (a.part, ','.join(PARTS[a.part]), ','.join(steps)))
    if a.part_of and not a.part:
        sys.exit('refused: --part-of without --part: the two-part form ended with tool round 4: use --part N/3')
    if a.part == 1 and a.part_of:
        sys.exit('refused: part 1/3 names no earlier part, so it takes no --part-of')
    if a.part in (2, 3) and not a.part_of:
        sys.exit('refused: part %d/3 needs --part-of naming the root of part %d/3' % (a.part, a.part - 1))
    os.umask(0o077)
    import gc_summary
    started, wall = time.monotonic(), time.time()
    given, commit, tree = resolve(a.target, a.repo)
    role = role_of(steps, a.part)
    try:  # Before any run time is spent: the summary would refuse the same files at the end.
        if a.part and not a.baseline:
            raise ValueError('%s of a run of record needs --baseline' % role.replace('/', ' of '))
        if a.baseline:
            gc_summary.baseline_tests(a.baseline, gc_summary.NEEDS.get(role, ()), commit)
        if a.waivers:  # R4-2 (F-1007): with or without a baseline, a regular file of the waivers' shape.
            gc_summary.waiver_rows(a.waivers)
    except (OSError, ValueError) as e:
        sys.exit('refused: the baseline %s or its waivers %s: %s' % (a.baseline, a.waivers, e))
    part = None
    if a.part_of:  # R4-1: before the root and before any step.
        try:
            part = part_of(a.part_of, a.part, commit, tool_hashes(HERE), a.baseline, a.waivers)
        except (OSError, ValueError, KeyError, IndexError, AttributeError, TypeError) as e:
            sys.exit('refused: --part-of %s: %s' % (a.part_of, e))
    R = Path(subprocess.run(['/usr/bin/mktemp', '-d', '/private/tmp/larsal-gc-%s-XXXX' % commit[:7]], env=L.SMALL_ENV, capture_output=True, check=True).stdout.decode().strip())
    # Ruling (2), F-854: from here every way out writes run.json and the summary and ends FAIL (or NEEDS_REVIEW), never 0 or 4.
    run = Run(a, R, commit)
    row = dict(commit=commit, tree=tree, given=str(given), steps=steps, role=role, argv=sys.argv, baseline=a.baseline, waivers=a.waivers, started=wall, part_of=part)
    crash = None
    try:  # R4-2 (F-1007): the files are hashed inside, so a baseline gone since the check ends as a crash with its text, not as an exception past the root.
        os.chmod(R, 0o700)
        GIT_ENV['xcrun_db'] = row['xcrun_tripwire'] = L.set_tripwire(R)
        row.update(baseline_sha256=file_sha(a.baseline), waivers_sha256=file_sha(a.waivers))
        steps_and_end(a, R, run, row, steps, started, wall, given, commit, tree)
    except Exception:
        crash = traceback.format_exc(limit=6)
        L.say('driver crashed after the root:', crash)
    return finish(R, run, row, role, crash)


def save_row(R, row):
    """run.json is written again on the way out, with the busy marks, so it is replaced, not made exclusively. Only the driver writes the root's top folder."""
    Path(R, 'run.json').write_text(json.dumps(row, indent=1, sort_keys=True, default=str) + '\n')


def finish(R, run, row, role, crash):
    """The way out of every run that made a root. The mark goes last, after the summary: its words only for a run that was not stopped and, for parts 1 and 2 of the three-part form, reads PASS (R4-1)."""
    import gc_summary
    end = row.setdefault('end', {})
    if crash:
        end['driver_crash'] = crash
    s = None
    try:
        row['busy_marks'] = run.marks
        save_row(R, row)
        s = gc_summary.write(R)
    except Exception:
        end['summary_crash'] = traceback.format_exc(limit=6)
    end['developer_tools_after'] = L.developer_tools()  # R4-10 (F-1015): after the summary; the summary written below prints a change as information.
    try:
        run.release(bool(s) and s['overall'] == 'PASS' if role in ('part 1/3', 'part 2/3') else bool(s) or not crash)
    except Exception:
        end['mark_crash'] = traceback.format_exc(limit=6)
    try:
        row['busy_marks'] = run.marks
        save_row(R, row)
        s = gc_summary.write(R)
    except Exception:
        end['summary_crash'] = traceback.format_exc(limit=6)
        s = fallback(R, row)
    print(gc_summary.plain(s) if 'steps' in s else L.read_regular(R / 'summary.txt').decode(), flush=True)
    return gc_summary.exit_code(s)


def fallback(R, row):
    """When the summary itself cannot be written: a minimal one, Overall FAIL, with each crash as text."""
    reasons = ['%s: %s' % (k.replace('_', ' '), row['end'][k].strip().splitlines()[-1]) for k in ('driver_crash', 'summary_crash', 'mark_crash') if row['end'].get(k)]
    s = dict(overall='FAIL', partial=row.get('steps') != ORDER, requested=row.get('steps'), commit=row.get('commit'), root=str(R), failures=reasons or ['the summary could not be written'], role=row.get('role'))
    for n, data in (('summary.json', json.dumps(s, indent=1, sort_keys=True) + '\n'), ('summary.txt', 'Overall FAIL, commit %s, root %s\n' % (row.get('commit'), R) + ''.join('  %s\n' % x for x in s['failures']))):
        with contextlib.suppress(OSError):
            Path(R, n).write_text(data)
    with contextlib.suppress(OSError):
        save_row(R, row)
    return s


def steps_and_end(a, R, run, row, steps, started, wall, given, commit, tree):
    assert len(str(R / 's')) <= 37, 'W-15: source root too long: ' + str(R / 's')
    L.start_clock()
    tool_before = tool_hashes(HERE)
    row['tool_sha256'] = tool_before
    copy_tool(R)
    (R / 'results').mkdir(mode=0o700)
    assert tool_hashes(R / 'tool') == tool_before
    ctx = dict(R=R, tool=R / 'tool', T=L.user_temp(), hold=run.hold)
    row['T'] = ctx['T']
    L.say('root', R, 'commit', commit, 'steps', ','.join(steps))
    row['developer_tools_before'] = L.developer_tools()  # R4-10 (F-1015): information only.
    # 1. Source.
    source_row = dict(step='source', reasons=[])
    route_red, diag_before = [], None
    try:
        refuse_repo(given)
        row['grants'] = gc_pins.evaluate(R / 'tool', hashes_at(given, commit))
        ctx['withheld'] = dict(row['grants']['withheld'])
        L.say('grants: %d rows, %d withheld' % (row['grants']['rows'], len(ctx['withheld'])))
        source_row['counts'] = run_export(given, commit, tree, R, R / 'tool')
        L.say('tool against the commit:', gc_pins.tool_drift(L.load(R / 'manifest.json')['rows'], tool_before) or 'equal')
        toolchain = L.rust_toolchain(R / 'e')
        row['executables_before'] = executables(toolchain)
        route_red = gc_pins.route_failures(R / 'e', R / 'tool')
        row['sentinels_before'] = L.sentinels()
        diag_before = L.diag_names()
    except Exception as e:
        source_row['reasons'].append(str(e) if isinstance(e, L.Custody) else traceback.format_exc(limit=3))
    L.save(R / 'results/source.json', source_row)
    L.say('source', source_row.get('counts'), source_row['reasons'], route_red)
    L.save(R / 'run-start.json', row)
    ready = not source_row['reasons']
    # 2 to 6. Each step in order; a failure stops nothing unless safety requires it.
    import gc_static, gc_rust, gc_native
    runners = dict(static=gc_static.run_static, rust=gc_rust.run, native=gc_native.run, docs=gc_static.run_docs, fuzz=gc_static.run_fuzz)
    safety = None if ready else 'the source export failed'
    safety = safety or (route_red[0] if route_red else None)
    for s in steps:
        why = safety or L.stopping()
        result = dict(step=s, reasons=[], safety=None)
        mark_read = None
        if why:
            result['reasons'].append('not run: ' + str(why))
        else:
            t0 = time.monotonic()
            try:
                run.hold()
                run.acquire()  # Ruling (9): after the hold wait, before the first heavy command; kept to the end.
                mark_read = run.mark_read()  # R4-5 (F-1010): the step's own read of the mark, judged after the run.
                L.check_sealed()
                os.umask(0o022 if s == 'native' else 0o077)
                result = runners[s](ctx)
                if L.stopping():
                    result['reasons'].append('stopped by ' + L.stopping())
                changed, ctime = L.sentinel_changes(row['sentinels_before'], L.sentinels())
                result['sentinels_ctime_only'] = ctime
                if changed:
                    result['safety'] = '; '.join('owner sentinel changed: ' + p for p in changed)
                left = L.images_under(R)
                if left:
                    result['safety'] = 'process left under the root: %s' % left
            except L.Custody as e:
                result['reasons'].append('custody: %s' % e)
                result['safety'] = 'custody: %s' % e
            except Held as e:
                result['reasons'].append('busy mark: %s' % e)
                result['safety'] = 'busy mark: %s' % e
            except Exception:
                result['reasons'].append('step crashed: ' + traceback.format_exc(limit=4))
            result['step_seconds'] = round(time.monotonic() - t0, 1)
            os.umask(0o077)
        if isinstance(result.get('safety'), (list, tuple)):  # F-854: a safety reason is one line of text, whatever a step hands back.
            result['safety'] = '; '.join(str(x) for x in result['safety'])
        if mark_read is not None:
            result['busy_mark_read'] = mark_read
        L.save(R / 'results' / (s + '.json'), result)
        safety = safety or result.get('safety')
        L.say(s, 'done,', len(result['reasons']), 'reasons', result.get('step_seconds'))
    # 7. Summary. Custody first: tool, executables, source copies.
    custody_changed = [n for now in (tool_hashes(HERE), tool_hashes(R / 'tool')) for n in set(now) | set(tool_before) if now.get(n) != tool_before.get(n)]
    custody_changed += [p for p, h in row.get('executables_before', {}).items() if L.sha(os.path.realpath(p)) != h]
    source_changed = []
    if ready:
        bad, new = compare_copy(R / 'e', R)
        source_changed += ['export ' + x for x in bad + new]
        if (R / 'g/source').is_dir():
            bad, new = compare_copy(R / 'g/source', R, ignore=('fuzz/target', 'fuzz/artifacts', 'target'))
            source_changed += ['static copy ' + x for x in bad + new]
        native_new = []
        if (R / 's').is_dir():
            bad, native_new = compare_copy(R / 's', R, ignore=('target',))
            source_changed += ['native copy ' + x for x in bad]
    else:
        native_new = []
    try:
        new_reports = sorted(L.diag_names() - diag_before)
        after = L.sentinels()
        changed, ctime = L.sentinel_changes(row['sentinels_before'], after)
    except (OSError, KeyError, TypeError) as e:  # A gate that cannot read its data fails.
        new_reports, after, changed, ctime = [], None, ['the crash folder or a sentinel could not be read: %r' % e], []
    try:
        L.check_sealed()
    except L.Custody as e:
        custody_changed.append(str(e))
    row['end'] = dict(custody_changed=custody_changed, source_changed=source_changed, native_copy_new_names=native_new, sentinels_after=after, sentinels_changed=changed, sentinels_ctime_only=ctime, left_under_root=L.images_under(R), alarm=L.stopping(), diagnostic_reports_new=new_reports, total_seconds=round(time.monotonic() - started - run.hold_seconds, 1), wall_seconds=round(time.time() - wall, 1), hold_wait_seconds=round(run.hold_seconds, 1), custody=dict(tool_files=len(tool_before), executables=len(row.get('executables_before', {})), changed=len(custody_changed)))


if __name__ == '__main__':
    if sys.argv[1:2] == ['--export-child']:  # Runs only under the export profile: see run_export.
        manifest, counts = export(Path(sys.argv[2]), sys.argv[3], sys.argv[4], Path(sys.argv[5]))
        print(json.dumps(dict(manifest=manifest, counts=counts)))
        sys.exit(0)
    sys.exit(main())
