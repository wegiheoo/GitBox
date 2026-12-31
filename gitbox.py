"""GitBox: локальный мини-GitHub. Только стандартная библиотека Python."""
import io, struct, zipfile, math, hashlib, html, json, os, re, secrets, shutil, subprocess, textwrap, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = ''
URL = None
TOKEN = secrets.token_hex(16)
LOCK = threading.Lock()
SHELL = '/system/bin/sh' if os.path.exists('/system/bin/sh') else 'sh'
WORKFLOW = 'name: build\non: commit\njobs:\n  build:\n    steps:\n      - name: Список файлов\n        run: ls -R\n'


def E(s):
    return html.escape(str(s))


def inside(base, rel):
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, rel))
    if path != base and not path.startswith(base + os.sep):
        raise ValueError('Недопустимый путь')
    return path


def repo_dir(name):
    if not re.fullmatch(r'\w[\w.-]*', name or ''):
        raise ValueError('Имя: буквы, цифры, - _ .')
    return inside(os.path.join(ROOT, 'repos'), name)


def parse_steps(text):
    """Берёт шаги run: (в одну строку или блоком | и >)."""
    lines, steps, name, i = text.splitlines(), [], None, 0
    while i < len(lines):
        title = re.match(r'\s*- name:\s*(.*)', lines[i])
        if title:
            name = title[1].strip('"\' ')
        run = re.match(r'(\s*(?:- )?)run:\s*(.*)', lines[i])
        if run:
            indent, cmd = len(run[1]), run[2].strip()
            if cmd[:1] in ('|', '>'):
                folded, block = cmd[0] == '>', []
                while i + 1 < len(lines) and (not lines[i + 1].strip() or
                        len(lines[i + 1]) - len(lines[i + 1].lstrip()) > indent):
                    i += 1
                    block.append(lines[i])
                cmd = textwrap.dedent('\n'.join(block)).strip()
                if folded:
                    cmd = ' '.join(cmd.split('\n'))
            steps.append((name or cmd.split('\n')[0], cmd))
            name = None
        i += 1
    return steps


def workflows(base):
    for folder in ('.gitbox/workflows', '.github/workflows'):
        path = inside(base, folder)
        if os.path.isdir(path):
            found = sorted(f for f in os.listdir(path) if f.endswith(('.yml', '.yaml')))
            if found:
                return [os.path.join(path, f) for f in found]
    return []


def commit(repo, message):
    base = repo_dir(repo)
    objects = os.path.join(ROOT, 'objects')
    os.makedirs(objects, exist_ok=True)
    files = {}
    for folder, _, names in os.walk(base):
        for n in names:
            src = os.path.join(folder, n)
            if os.path.islink(src):
                continue
            digest = hashlib.sha256()
            with open(src, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    digest.update(chunk)
            h = digest.hexdigest()
            files[os.path.relpath(src, base)] = h
            if not os.path.exists(os.path.join(objects, h)):
                shutil.copyfile(src, os.path.join(objects, h))
    cid = str(int(time.time() * 1000))
    work = os.path.join(ROOT, 'work', cid)
    shutil.copytree(base, work, symlinks=True)
    steps, ok = [], True
    try:
        for wf in workflows(work):
            with open(wf, encoding='utf-8', errors='replace') as f:
                parsed = parse_steps(f.read())
            for name, cmd in parsed:
                if not ok:
                    break
                started = time.time()
                try:
                    if cmd == 'gitbox html-apk':
                        steps.append(dict(name=name, ok=True, log=build_release(work, repo),
                                          sec=round(time.time() - started, 1)))
                        continue
                    p = subprocess.run([SHELL, '-c', cmd], cwd=work, timeout=120,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    ok, log = p.returncode == 0, p.stdout.decode(errors='replace')
                except (ValueError, OSError, zipfile.BadZipFile) as ex:
                    ok, log = False, str(ex)
                except subprocess.TimeoutExpired:
                    ok, log = False, 'Превышено время: 120 с'
                steps.append(dict(name=name, ok=ok, log=log[-20000:],
                                  sec=round(time.time() - started, 1)))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    runs = os.path.join(ROOT, 'runs', repo)
    os.makedirs(runs, exist_ok=True)
    with open(os.path.join(runs, cid + '.json'), 'w', encoding='utf-8') as f:
        json.dump(dict(id=cid, message=message, time=time.strftime('%d.%m.%Y %H:%M'),
                       ok=ok, files=files, steps=steps), f, ensure_ascii=False)


def lp(b):
    return struct.pack('<I', len(b)) + b


def der(tag, body):
    n, k = len(body), (len(body).bit_length() + 7) // 8
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([128 + k]) + n.to_bytes(k, 'big')) + body


def num(n):
    return der(2, n.to_bytes(n.bit_length() // 8 + 1, 'big'))


def prime():
    small = math.prod(p for p in range(3, 2000, 2) if all(p % d for d in range(3, int(p ** .5) + 1, 2)))
    while True:
        p = secrets.randbits(1024) | 3 << 1022 | 1
        if math.gcd(p, small) == 1 and (p - 1) % 65537 and pow(2, p - 1, p) == 1 and pow(3, p - 1, p) == 1:
            return p


def rsa(n, d, data):
    info = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(data).digest()
    block = b'\0\1' + b'\xff' * (253 - len(info)) + b'\0' + info
    return pow(int.from_bytes(block, 'big'), d, n).to_bytes(256, 'big')


def load_key():
    path = os.path.join(ROOT, 'keys', 'key.json')
    if not os.path.exists(path):
        p, q = prime(), prime()
        n, d = p * q, pow(65537, -1, (p - 1) * (q - 1))
        alg = bytes.fromhex('300d06092a864886f70d01010b0500')
        name = der(0x30, der(0x31, der(0x30, bytes.fromhex('0603550403') + der(12, b'GitBox'))))
        dates = der(0x30, der(0x17, b'200101000000Z') + der(0x17, b'491231235959Z'))
        spki = der(0x30, bytes.fromhex('300d06092a864886f70d0101010500') + der(3, b'\0' + der(0x30, num(n) + num(65537))))
        tbs = der(0x30, num(1) + alg + name + dates + name + spki)
        cert = der(0x30, tbs + alg + der(3, b'\0' + rsa(n, d, tbs)))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f:
            json.dump(dict(n=n, d=d, spki=spki.hex(), cert=cert.hex()), f)
    with open(path) as f:
        return json.load(f)


def sign_apk(data):
    key = load_key()
    end = len(data) - 22
    cd = struct.unpack_from('<I', data, end + 16)[0]
    parts = data[:cd], data[cd:end], data[end:]
    chunks = [hashlib.sha256(b'\xa5' + lp(p[i:i + 1048576])).digest()
              for p in parts for i in range(0, len(p), 1048576)]
    top = hashlib.sha256(b'\x5a' + struct.pack('<I', len(chunks)) + b''.join(chunks)).digest()
    alg = struct.pack('<I', 0x103)
    signed = lp(lp(alg + lp(top))) + lp(lp(bytes.fromhex(key['cert']))) + lp(b'')
    signer = lp(signed) + lp(lp(alg + lp(rsa(key['n'], key['d'], signed)))) + lp(bytes.fromhex(key['spki']))
    value = lp(lp(signer))
    pair = struct.pack('<QI', len(value) + 4, 0x7109871a) + value
    size = struct.pack('<Q', len(pair) + 24)
    block = size + pair + size + b'APK Sig Block 42'
    tail = data[end:end + 16] + struct.pack('<I', cd + len(block)) + data[end + 20:]
    return parts[0] + block + parts[1] + tail


def patch_manifest(x, repl):
    size, count, _, flags, start = struct.unpack_from('<5I', x, 12)
    if flags & 256:
        raise ValueError('Неожиданный формат манифеста шаблона')
    body, table = b'', []
    for off in struct.unpack_from(f'<{count}I', x, 36):
        p = 8 + start + off
        s = x[p + 2:p + 2 + 2 * struct.unpack_from('<H', x, p)[0]].decode('utf-16le')
        u = repl.get(s, s).encode('utf-16le')
        table.append(len(body))
        body += struct.pack('<H', len(u) // 2) + u + b'\0\0'
    body += b'\0' * (-len(body) % 4)
    pool = struct.pack('<HHIIIIII', 1, 28, 28 + 4 * count + len(body), count, 0, 0, 28 + 4 * count, 0)
    pool += struct.pack(f'<{count}I', *table) + body
    rest = x[8 + size:]
    return struct.pack('<HHI', 3, 8, 8 + len(pool) + len(rest)) + pool + rest


def read(path):
    with open(path, 'rb') as f:
        return f.read()


def build_release(work, repo):
    cfg = json.loads(read(os.path.join(work, '.gitbox', 'html.json')))
    files = {}
    for folder, dirs, names in os.walk(work):
        dirs[:] = [d for d in dirs if d not in ('.gitbox', '.github', '.git')]
        for n in names:
            path = os.path.join(folder, n)
            if not os.path.islink(path):
                files[os.path.relpath(path, work)] = path
    pages = sorted((r for r in files if os.path.basename(r) == 'index.html'), key=lambda r: r.count('/'))
    htmls = [r for r in files if r.endswith(('.html', '.htm'))]
    if not pages and len(htmls) != 1:
        raise ValueError('Нужен index.html (или ровно один HTML-файл)')
    top = os.path.dirname(pages[0] if pages else htmls[0])
    www = {os.path.relpath(r, top or '.'): p for r, p in files.items() if not top or r.startswith(top + '/')}
    if not pages:
        www['index.html'] = files[htmls[0]]
    icon = os.path.join(work, 'icon.png')
    entries = []
    with zipfile.ZipFile(os.path.join(os.path.dirname(ROOT), 'tpl.apk')) as src:
        for i in src.infolist():
            data = src.read(i)
            if i.filename == 'AndroidManifest.xml':
                data = patch_manifest(data, {'gb.tpl.pkg': cfg['package'], 'GBLABEL': cfg['name'], 'GBVER': cfg['version']})
                data = data.replace(struct.pack('<HBBI', 8, 0, 16, 7777), struct.pack('<HBBI', 8, 0, 16, int(time.time())))
            elif i.filename.endswith('.png') and os.path.isfile(icon):
                data = read(icon)
            entries.append((i.filename, data, i.compress_type))
    entries.append(('assets/config.json', json.dumps(cfg).encode(), zipfile.ZIP_DEFLATED))
    entries += [('assets/www/' + r, read(p), zipfile.ZIP_DEFLATED) for r, p in www.items()]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as out:
        for name, data, method in entries:
            z = zipfile.ZipInfo(name)
            z.compress_type = method
            if method == zipfile.ZIP_STORED:
                z.extra = b'\0' * (-(out.fp.tell() + 30 + len(name.encode())) % 4)
            out.writestr(z, data)
    folder = inside(os.path.join(ROOT, 'releases', repo), cfg['version'])
    os.makedirs(folder, exist_ok=True)
    apk = sign_apk(buf.getvalue())
    with open(os.path.join(folder, 'app.apk'), 'wb') as f:
        f.write(apk)
    return f'Готов APK: {cfg["name"]} {cfg["version"]}, {len(apk)} байт'


def cache_dirs():
    return [os.path.join(ROOT, 'work'), os.path.join(ROOT, '..', '..', 'cache')]


def releases(repo):
    repo_dir(repo)
    folder = os.path.join(ROOT, 'releases', repo)
    body = ''
    for tag in sorted(os.listdir(folder) if os.path.isdir(folder) else [], reverse=True):
        apk = os.path.join(folder, tag, 'app.apk')
        if os.path.isfile(apk):
            body += (f'<div class="c"><b>{E(tag)}</b> <span class="m">{os.path.getsize(apk)} байт</span>'
                     f'<a class="r" href="{E("gb://install?" + urlencode(dict(f=apk)))}">Установить</a>'
                     f'<a class="r" href="{E("gb://save?" + urlencode(dict(f=apk)))}">Скачать APK</a>'
                     + danger('/delrel', 'Удалить релиз', r=repo, p=tag) + '</div>')
    used = sum(os.path.getsize(os.path.join(a, n)) for d in cache_dirs() for a, _, ns in os.walk(d) for n in ns)
    return page(repo, (body or '<p class="m">Релизов пока нет</p>') + form('/clear', '', f'Очистить кэш ({used} байт)', r=repo))


def html_form(repo):
    repo_dir(repo)
    fields = ('<input name="name" placeholder="Название приложения" required>'
              '<input name="package" placeholder="Пакет, например com.me.app" required>'
              '<input name="version" value="1.0" required>'
              '<select name="orientation"><option value="auto">Любая ориентация</option>'
              '<option value="portrait">Портрет</option><option value="landscape">Альбом</option></select>')
    for key, label in (('full', 'Полный экран'), ('js', 'JavaScript'), ('net', 'Сеть')):
        fields += f'<label class="r"><input type="checkbox" name="{key}" style="width:auto" {"checked" if key == "js" else ""}> {label}</label>'
    return page(repo, '<p class="m">Сначала добавьте в Code файлы или ZIP с index.html. Свой значок: icon.png в корне.</p>'
                + form('/html', fields, 'Собрать APK', r=repo))


CSS = """*{box-sizing:border-box}body{margin:0;background:#000;color:#fff;font:15px sans-serif}
a{color:#fff;text-decoration:none}header,nav{display:flex;gap:12px;padding:12px;border-bottom:1px solid #1f1f1f;align-items:center}
nav a{padding:4px 10px}main{padding:12px}.c{background:#0a0a0a;border:1px solid #1f1f1f;border-radius:6px;padding:12px;margin-bottom:10px}
.r{display:block;padding:10px 0;border-bottom:1px solid #1f1f1f}.m{color:#8a8a8a}
select,input,textarea,button{width:100%;margin-top:8px;padding:10px;background:#000;color:#fff;border:1px solid #1f1f1f;border-radius:6px}
textarea{height:60vh;font:13px monospace;white-space:pre;overflow:auto}button{background:#2ea043;font-weight:bold}
.d{background:#0a0a0a;color:#f85149}pre{overflow:auto;max-height:300px}"""

JS = """async function up(el,r,p){for(const f of el.files){const q=new URLSearchParams({r:r,p:p,n:f.name});
const x=await fetch('/up?'+q,{method:'POST',body:f});if(!x.ok)alert('Не загружен: '+f.name)}location.reload()}"""


def form(action, fields, button, extra='', **hidden):
    h = ''.join(f'<input type="hidden" name="{k}" value="{E(v)}">' for k, v in hidden.items())
    return f'<form method="post" action="{action}" {extra}>{h}{fields}<button>{button}</button></form>'


def danger(action, label, **hidden):
    return form(action, '', label, 'class="x" onsubmit="return confirm(\'Удалить?\')"',
                **hidden).replace('<button>', '<button class="d">')


def link(path, **q):
    return E(path + '?' + urlencode(q))


def page(repo, body):
    tabs = ''
    if repo:
        tabs = f'<nav><a href="{link("/code", r=repo)}">Code</a><a href="{link("/runs", r=repo)}">Workflows</a><a href="{link("/releases", r=repo)}">Releases</a><a href="{link("/html", r=repo)}">HTML to APK</a></nav>'
    return (f'<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            f'<style>{CSS}</style><script>{JS}</script><header><a href="/">☰</a><b>GitBox</b>'
            f'<span class="m">{E(repo)}</span><a href="/" style="margin-left:auto">＋</a></header>{tabs}<main>{body}</main>')


def home():
    names = sorted(os.listdir(os.path.join(ROOT, 'repos')))
    rows = ''.join(f'<a class="r" href="{link("/code", r=n)}">📦 {E(n)}</a>' for n in names)
    field = '<input name="name" placeholder="Новый репозиторий" required>'
    return page('', f'<div class="c">{rows or "Создайте первый репозиторий"}</div>' + form('/new', field, 'Создать'))


def code(repo, rel):
    base = repo_dir(repo)
    path = inside(base, rel)
    up = f'<a class="r" href="{link("/code", r=repo, p=os.path.dirname(rel))}">⬅ ..</a>' if rel else ''
    if os.path.isfile(path):
        try:
            if os.path.getsize(path) > 1_000_000:
                raise ValueError
            with open(path, encoding='utf-8', newline='') as f:
                text = f.read()
            editor = form('/save', f'<textarea name="text">\n{E(text)}</textarea>', 'Сохранить', r=repo, p=rel)
        except (UnicodeDecodeError, ValueError):
            editor = '<p class="m">Бинарный или слишком большой файл</p>'
        return page(repo, up + f'<p>{E(rel)}</p>' + editor + danger('/del', 'Удалить файл', r=repo, p=rel))
    rows = ''
    names = sorted(os.listdir(path), key=lambda n: (not os.path.isdir(os.path.join(path, n)),
                                                  not n.startswith('.'), n.lower()))
    for n in names:
        icon = '📁' if os.path.isdir(os.path.join(path, n)) else '📄'
        rows += f'<a class="r" href="{link("/code", r=repo, p=os.path.join(rel, n))}">{icon} {E(n)}</a>'
    args = E(json.dumps(repo) + ',' + json.dumps(rel))
    body = (f'<div class="c">{up}{rows or "<p class=m>Пусто</p>"}</div>'
            + form('/mk', '<input name="n" placeholder="новый файл или папка/файл" required>', 'Создать файл', r=repo, p=rel)
            + f'<div class="c">Добавить файлы<input type="file" multiple onchange="up(this,{args})"></div>'
            + form('/wf', '', 'Создать workflow', r=repo)
            + form('/commit', '<input name="msg" placeholder="Сообщение коммита" required>', 'Commit changes', r=repo))
    if rel:
        body += danger('/del', 'Удалить папку', r=repo, p=rel)
    else:
        body += danger('/delrepo', 'Удалить репозиторий', r=repo)
    return page(repo, body)


def runs(repo):
    repo_dir(repo)
    folder = os.path.join(ROOT, 'runs', repo)
    body = ''
    for n in sorted(os.listdir(folder) if os.path.isdir(folder) else [], reverse=True):
        with open(os.path.join(folder, n), encoding='utf-8') as f:
            run = json.load(f)
        steps = ''.join(f'<details><summary>{"✅" if s["ok"] else "❌"} {E(s["name"])} ({s["sec"]} с)</summary>'
                        f'<pre>{E(s["log"])}</pre></details>' for s in run['steps'])
        body += (f'<div class="c">{"✅" if run["ok"] else "❌"} <b>{E(run["message"])}</b>'
                 f'<p class="m">#{run["id"]}, {run["time"]}, файлов: {len(run["files"])}</p>'
                 f'{steps or "<p class=m>Нет шагов workflow</p>"}</div>')
    return page(repo, body or '<p class="m">Запусков пока нет. Сделайте коммит.</p>')


def action(path, f):
    """Выполняет POST и возвращает адрес для перехода."""
    if path == '/new':
        os.makedirs(repo_dir(f['name'].strip()))
        return '/code?' + urlencode(dict(r=f['name'].strip()))
    repo, rel = f['r'], f.get('p', '')
    base = repo_dir(repo)
    if not os.path.isdir(base):
        raise ValueError('Репозиторий не найден')
    if path == '/mk':
        rel = os.path.join(rel, f['n'].strip())
        target = inside(base, rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        open(target, 'a').close()
    elif path == '/save':
        with open(inside(base, rel), 'w', encoding='utf-8', newline='') as out:
            out.write(f['text'].replace('\r\n', '\n'))
    elif path == '/del':
        target = inside(base, rel)
        if target == base:
            raise ValueError('Нечего удалять')
        shutil.rmtree(target) if os.path.isdir(target) else os.remove(target)
        rel = os.path.dirname(rel)
    elif path == '/delrepo':
        shutil.rmtree(base)
        shutil.rmtree(os.path.join(ROOT, 'releases', repo), ignore_errors=True)
        shutil.rmtree(os.path.join(ROOT, 'runs', repo), ignore_errors=True)
        return '/'
    elif path == '/wf':
        rel = '.gitbox/workflows/build.yml'
        target = inside(base, rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if not os.path.exists(target):
            with open(target, 'w', encoding='utf-8') as out:
                out.write(WORKFLOW)
    elif path == '/html':
        if not re.fullmatch(r'[a-zA-Z]\w*(\.[a-zA-Z]\w*)+', f['package'], re.ASCII):
            raise ValueError('Пакет должен быть вида com.me.app')
        if not re.fullmatch(r'\w[\w.-]*', f['version']):
            raise ValueError('Версия: буквы, цифры, точки')
        cfg = {k: f[k] for k in ('name', 'package', 'version', 'orientation')}
        cfg.update({k: k in f for k in ('full', 'js', 'net')})
        os.makedirs(inside(base, '.gitbox/workflows'), exist_ok=True)
        with open(inside(base, '.gitbox/html.json'), 'w', encoding='utf-8') as out:
            json.dump(cfg, out)
        with open(inside(base, '.gitbox/workflows/html-apk.yml'), 'w', encoding='utf-8') as out:
            out.write('steps:\n  - name: HTML to APK\n    run: gitbox html-apk\n')
        with LOCK:
            commit(repo, 'HTML to APK ' + f['version'])
        return '/runs?' + urlencode(dict(r=repo))
    elif path == '/delrel':
        shutil.rmtree(inside(os.path.join(ROOT, 'releases', repo), f['p']))
        return '/releases?' + urlencode(dict(r=repo))
    elif path == '/clear':
        for d in cache_dirs():
            shutil.rmtree(d, ignore_errors=True)
        return '/releases?' + urlencode(dict(r=repo))
    elif path == '/commit':
        with LOCK:
            commit(repo, f['msg'])
        return '/runs?' + urlencode(dict(r=repo))
    else:
        raise ValueError('Неизвестное действие')
    return '/code?' + urlencode(dict(r=repo, p=rel))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body='', **headers):
        data = body.encode('utf-8', 'replace')
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        for k, v in headers.items():
            self.send_header(k.replace('_', '-'), v)
        self.end_headers()
        self.wfile.write(data)

    def authorized(self):
        return f't={TOKEN}' in self.headers.get('Cookie', '')

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if q.get('t') == TOKEN:
            return self.send(303, Location='/', Set_Cookie=f't={TOKEN}; HttpOnly; SameSite=Strict')
        if not self.authorized():
            return self.send(403, 'Нет доступа')
        try:
            if url.path == '/code':
                return self.send(200, code(q['r'], q.get('p', '')))
            if url.path == '/releases':
                return self.send(200, releases(q['r']))
            if url.path == '/html':
                return self.send(200, html_form(q['r']))
            if url.path == '/runs':
                return self.send(200, runs(q['r']))
            self.send(200, home())
        except Exception as ex:
            self.send(400, page('', E(ex)))

    def do_POST(self):
        if not self.authorized():
            return self.send(403, 'Нет доступа')
        url = urlsplit(self.path)
        size = int(self.headers.get('Content-Length', 0))
        try:
            if url.path == '/up':
                q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
                target = inside(repo_dir(q['r']), os.path.join(q['p'], os.path.basename(q['n'])))
                with open(target, 'wb') as out:
                    while size > 0:
                        chunk = self.rfile.read(min(size, 65536))
                        if not chunk:
                            raise ValueError('Загрузка прервана')
                        out.write(chunk)
                        size -= len(chunk)
                if target.lower().endswith('.zip'):
                    with zipfile.ZipFile(target) as z:
                        for n in z.namelist():
                            if not n.endswith('/'):
                                dst = inside(os.path.dirname(target), n)
                                os.makedirs(os.path.dirname(dst), exist_ok=True)
                                with open(dst, 'wb') as out:
                                    out.write(z.read(n))
                    os.remove(target)
                return self.send(200)
            data = parse_qs(self.rfile.read(size).decode(), keep_blank_values=True)
            self.send(303, Location=action(url.path, {k: v[0] for k, v in data.items()}))
        except Exception as ex:
            self.send(400, page('', E(ex)))


def start(files_dir):
    global ROOT, URL
    if URL is None:
        ROOT = os.path.realpath(os.path.join(files_dir, 'gitbox'))
        os.makedirs(os.path.join(ROOT, 'repos'), exist_ok=True)
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        URL = f'http://127.0.0.1:{server.server_port}/?t={TOKEN}'
    return URL


if __name__ == '__main__':
    print(start('.'))
    threading.Event().wait()
