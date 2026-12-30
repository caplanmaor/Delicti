/**
 * A Python module that is put next to every script which imports it. It runs a real server, plays sessions against it, and
 * watches for what goes wrong: a crash, an end, silence, and memory, files, disk or processor time that only ever grow.
 * It goes on past what it found, shortens each hit, and tries it again on the code as it is.
 * It finds and shows. What counts is decided by Delicti, which plays each hit again in clean containers.
 */
export const LIVE_FILE = 'delicti_live.py';
export const LIVE_MARK = 'DELICTI-LIVE';
/** What each kind of hit prints when it is played again. The control run plays only ordinary clients and must not print it. */
export const LIVE_SHOWN: Record<string, { says: string; title: string }> = {
  hang: { says: `${LIVE_MARK} shown: an ordinary client gets no answer any more`, title: 'stops answering ordinary clients' },
  ended: { says: `${LIVE_MARK} shown: the server ended by itself`, title: 'makes the server end' },
  memory: { says: `${LIVE_MARK} shown: memory grows and is not given back`, title: 'takes memory without a limit' },
  files: { says: `${LIVE_MARK} shown: open files or threads grow and are not given back`, title: 'takes open files or threads without a limit' },
  disk: { says: `${LIVE_MARK} shown: the disk fills up`, title: 'fills the disk without a limit' },
  busy: { says: `${LIVE_MARK} shown: the processor stays busy after everybody has left`, title: 'keeps the processor busy' },
};

export const LIVE = String.raw`"""Delicti: test a running server. Functions for scripts: Server, fuzz, limits, vary, mutate."""
import base64, json, os, random, re, shutil, signal, subprocess, sys, time

MARK = 'DELICTI-LIVE'
OUT = '/tmp/out'
CONTROL = os.environ.get('DELICTI_CONTROL') == '1'
REPLAY = os.environ.get('DELICTI_REPLAY')
HZ = os.sysconf('SC_CLK_TCK')
SAYS = {
    'hang': 'an ordinary client gets no answer any more', 'ended': 'the server ended by itself',
    'memory': 'memory grows and is not given back', 'files': 'open files or threads grow and are not given back',
    'disk': 'the disk fills up', 'busy': 'the processor stays busy after everybody has left',
}
REPORT = re.compile(r'^==\d+==\s*ERROR: \w+: |runtime error: ', re.M)


class _Late(BaseException):
    pass


def _within(seconds, fn, *args):
    """Runs fn and gives up after so many seconds. Returns (True, result) or (False, None)."""
    def ring(*_):
        raise _Late()
    old = signal.signal(signal.SIGALRM, ring)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        return True, fn(*args)
    except _Late:
        return False, None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def _say(text):
    print(text, file=sys.stderr, flush=True)


def _enc(x):
    if isinstance(x, (bytes, bytearray)):
        return {'$b': base64.b64encode(bytes(x)).decode()}
    if isinstance(x, (list, tuple)):
        return [_enc(i) for i in x]
    if isinstance(x, dict):
        return {str(k): _enc(v) for k, v in x.items()}
    return x


def _dec(x):
    if isinstance(x, list):
        return [_dec(i) for i in x]
    if isinstance(x, dict):
        return base64.b64decode(x['$b']) if list(x) == ['$b'] else {k: _dec(v) for k, v in x.items()}
    return x


def _bound(port):
    """Whether something listens on this port, TCP or UDP. Read from the system, so nobody connects just to see."""
    for name, state in (('tcp', '0A'), ('tcp6', '0A'), ('udp', None), ('udp6', None)):
        try:
            rows = open('/proc/net/' + name).read().split('\n')[1:]
        except OSError:
            continue
        for r in rows:
            f = r.split()
            if len(f) > 3 and int(f[1].rsplit(':', 1)[1], 16) == port and (state is None or f[3] == state):
                return True
    return False


class Server:
    """A server that can be started again and again.
    cmd    the program with its arguments, as a list. Keep it in the foreground: most have an option for that.
    ready  a port number, words in its log, or a function that returns True once it can be used.
    setup  a function that runs before every start, such as one that writes the settings and removes old state.
    then   a function that runs once it is ready, such as one that sets it up with its own admin program."""

    def __init__(self, cmd, ready=None, env=None, cwd=None, setup=None, wait=30, then=None):
        self.cmd, self.ready, self.env, self.cwd, self.setup, self.wait, self.then = cmd, ready, env or {}, cwd, setup, wait, then
        self.p, self.path, self.starts = None, None, 0

    def like(self, cmd):
        return Server(cmd, self.ready, self.env, self.cwd, self.setup, self.wait, self.then)

    def start(self):
        for attempt in range(8):
            self.stop()
            if self.setup:
                self.setup()
            self.starts += 1
            self.path = '/tmp/live-%d.log' % os.getpid()
            with open(self.path, 'wb') as log:
                self.p = subprocess.Popen(self.cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=self.cwd, env={**os.environ, **self.env}, start_new_session=True)
            until = time.time() + self.wait
            while time.time() < until:
                if self._is_ready():
                    if self.then:
                        self.then()
                    return self
                # Now and then the sanitizer trips over a random memory layout before the program even begins. Another start helps.
                if self.p.poll() is not None or self.log().count('DEADLYSIGNAL') > 3:
                    break
                time.sleep(0.02)
            if self.log().count('DEADLYSIGNAL') > 3 and not REPORT.search(self.log()):
                continue
            break
        code, text = self.p.poll(), self.log()[-3000:]
        self.stop()
        if code == 0 and self.ready is not None:
            text += '\n(It ended with exit code 0 right away. If it went to the background, use its option to stay in the foreground.)'
        raise SystemExit('%s The server did not get ready: %s\n%s' % (MARK, ' '.join(map(str, self.cmd)), text or '(it printed nothing)'))

    def _is_ready(self):
        if self.p.poll() is not None:
            return False
        if self.ready is None:
            time.sleep(0.5)
            return self.p.poll() is None
        if isinstance(self.ready, int):
            return _bound(self.ready)
        if isinstance(self.ready, str):
            return self.ready in self.log()
        try:
            return bool(self.ready())
        except Exception:
            return False

    def log(self):
        try:
            with open(self.path, 'rb') as f:
                size = os.fstat(f.fileno()).st_size
                if size <= 4000000:
                    return f.read().decode('utf8', 'replace')
                head = f.read(2000000)
                f.seek(size - 2000000)
                return (head + f.read()).decode('utf8', 'replace')
        except (OSError, TypeError):
            return ''

    def alive(self):
        return self.p is not None and self.p.poll() is None

    def _all(self):
        out = []
        for d in os.listdir('/proc'):
            if not d.isdigit():
                continue
            try:
                s = open('/proc/%s/stat' % d).read()
            except OSError:
                continue
            f = s[s.rindex(')') + 2:].split()
            if self.p and int(f[3]) == self.p.pid and f[0] != 'Z':
                out.append((int(d), (int(f[11]) + int(f[12])) / HZ, int(f[17]), int(f[21])))
        return out

    def usage(self):
        """What it holds now: memory in MB, open files, threads, disk under /tmp in MB, and processor seconds so far."""
        all_, files = self._all(), 0
        for pid, *_ in all_:
            try:
                files += len(os.listdir('/proc/%d/fd' % pid))
            except OSError:
                pass
        page = os.sysconf('SC_PAGE_SIZE') / 1e6
        return {'mb': round(sum(x[3] for x in all_) * page, 1), 'files': files, 'threads': sum(x[2] for x in all_), 'disk': round(shutil.disk_usage('/tmp').used / 1e6, 1), 'cpu': round(sum(x[1] for x in all_), 2)}

    def report(self):
        """The crash report in its log, waiting until it is written out. None when there is none."""
        text = self.log()
        m = REPORT.search(text)
        if not m:
            return None
        until, size = time.time() + 20, -1
        while time.time() < until and self.alive() and 'ABORTING' not in text[m.start():]:
            time.sleep(0.3)
            text = self.log()
            if len(text) == size:
                break
            size = len(text)
        return text[m.start():][:30000]

    def stop(self):
        if not self.p:
            return
        for pid, *_ in self._all():
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        self.p = None


# ---------------------------------------------------------------- Making sessions

ODD = [0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 100, 127, 128, 255, 256, 257, 511, 512, 1023, 1024, 4095, 4096, 8192, 32767, 32768, 65535, 65536, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff]


def mutate(rng, data):
    """A changed copy of some bytes: numbers at their limits, flipped bits, parts cut, repeated or moved."""
    b = bytearray(data)
    for _ in range(rng.choice([1, 1, 1, 2, 3, 6])):
        k, n = rng.randrange(10), len(b)
        i = rng.randrange(n) if n else 0
        if not n or k == 0:
            b[i:i] = bytes(rng.randrange(256) for _ in range(rng.choice([1, 2, 4, 16, 300])))
        elif k == 1:
            b[i] ^= 1 << rng.randrange(8)
        elif k == 2:
            b[i] = rng.choice([0, 1, 0x7f, 0x80, 0xff, 0x0a, 0x20, rng.randrange(256)])
        elif k == 3:
            w = rng.choice([2, 4, 8])
            b[i:i + w] = (rng.choice(ODD) & ((1 << (8 * w)) - 1)).to_bytes(w, rng.choice(['big', 'little']))
        elif k == 4:
            del b[i:i + rng.choice([1, 2, 4, 16, n])]
        elif k == 5:
            j = min(n, i + rng.choice([1, 4, 16, 64]))
            b[j:j] = b[i:j] * rng.choice([1, 2, 20, 200])
        elif k == 6:
            # A number written as text, such as a length in a header.
            found = list(re.finditer(rb'-?\d+', bytes(b)))
            if found:
                m = rng.choice(found)
                b[m.start():m.end()] = str(rng.choice(ODD + [-1, -2147483648, 99999999999999999999])).encode()
        elif k >= 8:
            # Far longer than anybody expects, without a line or a field ending early.
            b[i:i] = bytes([rng.choice(b'Aa0 /%')]) * rng.choice([20, 40, 100, 300, 1100, 5000])
        else:
            j = rng.randrange(n)
            b[i], b[j] = b[j], b[i]
    return bytes(b)


def vary(rng, steps, data=None):
    """A changed copy of a good session: steps left out, sent twice, in another order, or with changed content.
    data   how to change one step. Without it, bytes are changed as mutate does, also inside lists and dicts."""
    s = [i for i in steps]
    for _ in range(rng.choice([1, 1, 2, 3])):
        k = rng.randrange(8)
        i = rng.randrange(len(s)) if s else 0
        if not s:
            s = [x for x in steps]
        elif k == 0 and len(s) > 1:
            del s[i]
        elif k == 1:
            s.insert(rng.randrange(len(s) + 1), s[i])
        elif k == 2:
            j = rng.randrange(len(s))
            s[i], s[j] = s[j], s[i]
        elif k == 3:
            s = s[:i + 1] + s[rng.randrange(len(s)):]
        else:
            s[i] = data(rng, s[i]) if data else _change(rng, s[i])
    return s[:200]


def _change(rng, x):
    if isinstance(x, (bytes, bytearray)):
        return mutate(rng, x)
    if isinstance(x, str):
        return mutate(rng, x.encode()).decode('utf8', 'replace')
    if isinstance(x, bool):
        return not x
    if isinstance(x, int):
        return rng.choice(ODD + [-1, x + 1, x - 1])
    if isinstance(x, (list, tuple)) and x:
        i = rng.randrange(len(x))
        return [_change(rng, v) if n == i else v for n, v in enumerate(x)]
    if isinstance(x, dict) and x:
        y, k = dict(x), rng.choice(list(x))
        if rng.random() < 0.3:
            del y[k]
        else:
            y[k] = _change(rng, y[k])
        return y
    return x


# ---------------------------------------------------------------- Looking for trouble

def _key(report):
    kind = re.search(r'ERROR: \w+: ([\w-]+)', report) or re.search(r'runtime error: ([a-z ]+)', report)
    where = [m.group(1) for m in re.finditer(r'^\s*#\d+ 0x[0-9a-f]+ in (\S+) /src/', report.split('\n\n')[0], re.M)][:3]
    return '|'.join([kind.group(1) if kind else 'crash'] + where)


class _Fuzz:
    def __init__(self, server, make, play, open, honest, real, max_mb, wait):
        self.server, self.make, self.play, self.open, self.honest, self.max_mb, self.wait = server, make, play, open, honest, max_mb, wait
        self.real = server.like(real) if isinstance(real, (list, tuple)) else real
        self.answers, self.steps, self.base, self.done = {}, 0, None, set()

    def fresh(self, server):
        server.start()
        if self.honest:
            for _ in range(3):
                if not self._ask():
                    raise SystemExit('%s The honest check fails on a server that nobody attacked, so it says nothing. Its log:\n%s' % (MARK, server.log()[-3000:]))
        self.base = server.usage()

    def _ask(self):
        try:
            done, answer = _within(self.wait, self.honest)
            return done and answer is not False
        except Exception as e:
            self.why = repr(e)
            return False

    def session(self, steps, count=True):
        conn, self.silent = None, False

        def go():
            nonlocal conn
            conn = self.open() if self.open else None
            for s in steps:
                said = self.play(conn, s)
                if count:
                    self.steps += 1
                    self._tally(said)
        try:
            done, _ = _within(30, go)
            self.silent = not done
            if not done and count:
                self._tally('(took over 30 seconds)')
        except Exception as e:
            # The server hung up or answered nonsense. That is no news by itself.
            self.silent = isinstance(e, TimeoutError)
            if count:
                self._tally('(%s)' % type(e).__name__)
        finally:
            try:
                if conn is not None and hasattr(conn, 'close'):
                    conn.close()
            except Exception:
                pass

    def _tally(self, said):
        k = str(said)[:60] if said is not None else '(nothing returned)'
        if k in self.answers or len(self.answers) < 200:
            self.answers[k] = self.answers.get(k, 0) + 1

    def look(self, server, deep, quick=False):
        """What is wrong with the server now: (kind, key, text), or None."""
        r = server.report()
        if r:
            return 'crash', _key(r), r
        if not server.alive():
            code = server.p.returncode
            last = server.log()[-2000:]
            return ('crash', 'signal %d' % -code, last) if code < 0 or code > 128 else ('ended', 'exit code %d' % code, last)
        if not deep:
            return None
        for again in range(2):
            u, b, what = server.usage(), self.base, None
            if u['mb'] - b['mb'] > self.max_mb:
                what = 'memory'
            elif u['disk'] - b['disk'] > 60:
                what = 'disk'
            elif u['files'] - b['files'] > 300 or u['threads'] - b['threads'] > 100:
                what = 'files'
            if not what:
                break
            if again:
                return what, what, 'before: %s\nafter:  %s' % (json.dumps(b), json.dumps(u))
            time.sleep(2)
        if self.honest and not self._ask():
            time.sleep(0.2 if quick else 1)
            if quick or not self._ask():
                return self.look(server, False) or ('hang', 'hang', 'An ordinary client got no good answer twice, %s seconds each.\n%s' % (self.wait, server.log()[-2000:]))
        t, c = time.time(), server.usage()['cpu']
        time.sleep(0.15)
        if server.usage()['cpu'] - c > 0.1:
            time.sleep(3)
            spent = (server.usage()['cpu'] - c) / (time.time() - t)
            if spent > 0.8:
                return self.look(server, False) or ('busy', 'busy', 'Nobody is connected, and it uses %d%% of a processor.' % (spent * 100))
        return self.look(server, False)

    def again(self, server, trace, quick=False):
        """Plays sessions against a fresh server and says what went wrong."""
        try:
            self.fresh(server)
            for steps in trace:
                self.session(steps, False)
                if not server.alive():
                    break
            for _ in range(10):
                w = self.look(server, False)
                if w:
                    return w
                time.sleep(0.05)
            return self.look(server, True, quick)
        finally:
            server.stop()

    def shorten(self, trace, want, until):
        def holds(t):
            w = self.again(self.server, t, True)
            return bool(w) and w[:2] == want

        def drop(items, test):
            n = max(1, len(items) // 2)
            while time.time() < until:
                i = 0
                while i < len(items) and time.time() < until:
                    less = items[:i] + items[i + n:]
                    if less and test(less):
                        items = less
                    else:
                        i += n
                if n == 1:
                    break
                n //= 2
            return items
        trace = drop(trace, holds)
        for k in range(len(trace)):
            trace[k] = drop(trace[k], lambda s, k=k: holds(trace[:k] + [s] + trace[k + 1:]))
        return trace


def fuzz(server, make, play, open=None, honest=None, real=None, seconds=None, max_mb=300, wait=5, seed=None):
    """Plays session after session against a running server and keeps what goes wrong.
    make(rng)         returns one session: a list of steps made of bytes, text, numbers, lists and dicts. Use only rng for chance.
    open()            returns a connection, or whatever play needs. It is closed after each session when it has close().
    play(conn, step)  sends one step and returns a short word for the answer, such as its status. That is counted, and shows
                      whether the sessions get anywhere.
    honest()          does what an ordinary client does, on a connection of its own, and returns False or raises when that fails.
                      Without it, nobody notices a server that no longer answers.
    real              the command of the program built from the code as it is, when server runs a copy with known bugs corrected.
    """
    f = _Fuzz(server, make, play, open, honest, real, max_mb, wait)
    os.makedirs(OUT, exist_ok=True)
    if REPLAY:
        return _replay(f)
    seconds = seconds or float(os.environ.get('DELICTI_SECONDS') or 50)
    began, seen, hits, played, told = time.time(), {}, 0, 0, 0
    until, rng = began + seconds, random.Random(seed if seed is not None else int.from_bytes(os.urandom(4), 'big'))
    stop = lambda: time.time() > until or os.path.exists('/tmp/live-stop')

    def tell():
        top = sorted(f.answers.items(), key=lambda x: -x[1])
        _say(MARK + ' ' + json.dumps({'sessions': played, 'steps': f.steps, 'seconds': round(time.time() - began), 'starts': server.starts, 'hits': hits, 'kinds': len(f.answers), 'answers': dict(top[:12]), 'seen': dict(sorted(seen.items(), key=lambda x: -x[1])[:12])}))
    while not stop():
        f.fresh(server)
        history = []
        while not stop() and len(history) < 300:
            steps = _dec(json.loads(json.dumps(_enc(make(rng)))))
            history.append(steps)
            f.session(steps)
            played += 1
            if time.time() - told > 5:
                told = time.time()
                tell()
            # Silence may be the server's end. Seen at once, one session is to blame and not the ten after it.
            w = f.look(server, f.silent or len(history) % 10 == 0, 'hang' in f.done)
            if not w:
                continue
            kind, key, text = w
            seen[key] = seen.get(key, 0) + 1
            # One that never came out again is worth another look the next few times.
            if seen[key] > 3 or (seen[key] > 1 and key in f.done):
                break
            server.stop()
            found = None
            for part in (history[-1:], history[-10:], history):
                got = f.again(server, part)
                if got and got[0] == kind:
                    found, (kind, key, text) = [list(s) for s in part], got
                    break
            if not found:
                _say('%s It happened once and not again, so it is not kept: %s\n%s' % (MARK, key, text[:1500]))
                break
            f.done.add(key)
            seen.setdefault(key, 1)
            found = f.shorten(found, (kind, key), time.time() + min(40, max(8, seconds / 6)))
            hits += 1
            hit = {'kind': kind, 'key': key, 'sessions': _enc(found), 'text': text[:6000]}
            if f.real:
                on = f.again(f.real, found)
                hit['real'] = on[1] if on else None
            if hits <= 12:
                with __builtins_open('%s/live-%d.json' % (OUT, hits), 'w') as o:
                    json.dump(hit, o)
            _say('%s Hit %d, %s: %s%s\n%s\n%s' % (MARK, hits, kind, key, '' if not f.real else ', also in the code as it is' if hit['real'] else ', but not in the code as it is', '\n'.join('  session %d: %s' % (n + 1, repr(s)[:600]) for n, s in enumerate(found[:5])), text[:2500]))
            break
        server.stop()
    tell()
    return hits


def _replay(f):
    with __builtins_open(REPLAY) as o:
        hit = json.load(o)
    trace, server = _dec(hit['sessions']), f.real or f.server
    if CONTROL:
        f.fresh(server)
        for _ in trace:
            if f.honest:
                f._ask()
        w = f.look(server, True)
        server.stop()
        print('%s Only ordinary clients: %s' % (MARK, 'nothing went wrong' if not w else ''))
    else:
        w = f.again(server, trace)
    if not w:
        if not CONTROL:
            print('%s nothing went wrong' % MARK)
        sys.exit(0)
    kind, key, text = w
    if kind == 'crash':
        print(text)
        sys.stdout.flush()
        m = re.match(r'signal (\d+)$', key)
        os._exit(77 if not m else 128 + int(m.group(1)) if int(m.group(1)) < 128 else int(m.group(1)))
    print('%s shown: %s\n%s' % (MARK, SAYS[kind], text))
    sys.exit(0)


# ---------------------------------------------------------------- Is there a limit?

def limits(server, attack, ordinary=None, times=200, honest=None, wait=5):
    """Does something small make the server hold more and more? Plays attack(i) many times against a fresh server, and
    ordinary(i) as many times against another, and compares what is still held when all of them have left.
    Without ordinary, it compares with a server that nobody talks to: use that when ordinary use may leak as well, since a leak
    that everybody causes is a problem too. Prints NO LIMIT with what grew. With DELICTI_CONTROL=1 only the ordinary part runs, so
    script --shows "NO LIMIT" records it. Use a normal build (see plain) or the numbers are those of the memory checker."""
    opts = os.environ.get('ASAN_OPTIONS', '')
    server.env = {**server.env, 'ASAN_OPTIONS': server.env.get('ASAN_OPTIONS', opts) + ':quarantine_size_mb=1:thread_local_quarantine_size_kb=16'}

    def run(fn, name):
        server.start()
        try:
            before, t, failed = server.usage(), time.time(), 0
            for i in range(times if fn else 0):
                try:
                    done, _ = _within(30, fn, i)
                    failed += not done
                except Exception:
                    failed += 1
                if not server.alive():
                    break
            spent = time.time() - t
            time.sleep(2 if fn else 3)
            r, up = server.report(), server.alive()
            after = server.usage()
            d = {k: round(after[k] - before[k], 1) for k in before}
            answers = None
            if honest and up:
                t = time.time()
                try:
                    done, ok = _within(wait, honest)
                    answers = round(time.time() - t, 2) if done and ok is not False else 'no'
                except Exception:
                    answers = 'no'
            print('%-9s %4d times in %.1f s: memory %+.1f MB, open files %+d, threads %+d, disk %+.1f MB, processor %.2f s%s%s%s' % (name, times if fn else 0, spent, d['mb'], d['files'], d['threads'], d['disk'], d['cpu'], '' if answers is None else ', an ordinary client is answered in %s s' % answers if answers != 'no' else ', AN ORDINARY CLIENT GETS NO ANSWER', ', %d failed' % failed if failed else '', '' if up else ', THE SERVER ENDED'))
            if r or not up:
                print((r or server.log())[-4000:])
            return {**d, 'up': up, 'answers': answers}
        finally:
            server.stop()
    base = run(ordinary, 'ordinary' if ordinary else 'idle')
    if CONTROL:
        return None
    got = run(attack, 'attack')
    grew = [(k, w) for k, least, w in (('mb', 20, 'MB of memory'), ('files', 50, 'open files'), ('threads', 30, 'threads'), ('disk', 20, 'MB of disk'), ('cpu', 5, 'processor seconds')) if got[k] > least and got[k] > 3 * max(base[k], least / 10)]
    for k, w in grew:
        print('NO LIMIT: %d times left %s %s behind, against %s' % (times, got[k], w, base[k]))
    if base['up'] and base['answers'] != 'no' and (not got['up'] or got['answers'] == 'no'):
        print('NO LIMIT: after %d times %s' % (times, 'an ordinary client gets no answer' if got['up'] else 'the server is gone'))
        grew.append(('up', ''))
    if not grew:
        print('No difference that says anything.%s' % (' Both grew: leave out ordinary to compare with a server that nobody talks to.' if ordinary and got['mb'] > 20 else ' Try more times, or more at once.'))
    return grew
`.replaceAll('__builtins_open', '_open').replace("MARK = 'DELICTI-LIVE'", "_open = open\nMARK = 'DELICTI-LIVE'");

export const LIVE_EXAMPLE = String.raw`# Fuzz a running server: live fuzz.py --minutes 10
import socket
import delicti_live as live

PORT = 7000
FIXED = ['/src-fixed/server', '-f']    # a copy with the known bugs corrected, so that the search gets past them
REAL = ['/src/server', '-f']           # the code as it is: every hit is played again on it. Start with this one alone.

def connect():
    s = socket.create_connection(('127.0.0.1', PORT), 3); s.settimeout(1); return s

# One good session, step by step. Record it from a real client, or write it from the specification.
GOOD = [b'LOGIN guest\n', b'PUT note 5\nhello', b'GET note\n', b'QUIT\n']

def make(rng):
    return live.vary(rng, GOOD) if rng.random() < 0.9 else [rng.choice(GOOD) for _ in range(rng.randrange(1, 30))]

def play(conn, step):
    conn.sendall(step)
    return conn.recv(4096)[:3]         # a short word for the answer. All the same means that it gets nowhere.

def honest():
    s = connect(); s.sendall(b'LOGIN guest\n'); return s.recv(100).startswith(b'OK')

live.fuzz(live.Server(REAL, ready=PORT), make, play, open=connect, honest=honest)
# With a corrected copy: live.fuzz(live.Server(FIXED, ready=PORT), make, play, open=connect, honest=honest, real=REAL)
`;
