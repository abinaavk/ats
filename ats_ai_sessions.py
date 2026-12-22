"""Claude Code, Codex and Antigravity (agy) sessions on this host, for the Monitor's AI Sessions tab.

Read-only, standard library only, Linux /proc for processes. The Monitor imports this module for the server it runs on
and asks every Global for the same data with the signed `ai.sessions` / `ai.session` requests (ats_remote.py), so each
server reads its own files and only summaries cross the network.

Every tool keeps each session as a JSON Lines file:

* Claude Code: <config>/projects/<folder with every non-alphanumeric character turned into "-">/<session id>.jsonl,
  where <config> is ~/.claude or $CLAUDE_CONFIG_DIR. Sub-agent transcripts (agent-*.jsonl) are left out.
* Codex: <home>/sessions/YYYY/MM/DD/rollout-<time>-<session id>.jsonl (and archived_sessions/), where <home> is ~/.codex
  or $CODEX_HOME. Both the current format (session_meta / response_item / event_msg records) and the older one (a bare
  meta object followed by bare items) are read.
* Antigravity CLI (agy, Google): ~/.gemini/antigravity-cli/brain/<conversation id>/.system_generated/logs/transcript.jsonl
  (transcript_full.jsonl when that is the only one), step records with source / type / content. The working folder is
  not in the transcript: it comes from the prompt index ~/.gemini/antigravity-cli/history.jsonl ({workspace,
  conversationId}). A running agy holds presence/<conversation id>.lock open, which ties the process to its file.
  agy's own conversation store (conversations/*.db) is left alone.

Token use: Claude Code writes `usage` on assistant records (one API reply can span several records with the same message
id; each reply is counted once). Codex writes cumulative `token_count` events. agy writes input_tokens / cache_read_tokens / output_tokens on its
replies when it records them at all. All are read incrementally, so a growing
session costs only its new bytes. Daily totals use this host's local date.

Only summaries are listed. A session's messages are read when it is opened, text only: tool calls show their name, tool
output, thinking and pictures are never returned, every text is cut short, and anything that looks like a key, token or
password is masked. Run as root (the ATS daemon is) to see every login's sessions.
"""
import datetime
import glob
import json
import os
import pwd
import re
import shlex
import socket
import threading
import time

TOOLS = ('claude', 'codex', 'agy')
AGY_DIR = os.path.join('.gemini', 'antigravity-cli')
AGY_FILES = ('transcript.jsonl', 'transcript_full.jsonl')
HEAD_BYTES = 256 * 1024          # enough for the first prompt and the session's metadata
TAIL_BYTES = 512 * 1024          # enough for the last message of almost every session
DETAIL_BYTES = 3 * 1024 * 1024   # read for an opened session
TOKEN_CHUNK = 4 * 1024 * 1024    # token use is read in chunks of this size
TITLE_CHARS = 140
PREVIEW_CHARS = 240
DETAIL_MESSAGES = 40
DETAIL_CHARS = 4000
RUNNING_SECONDS = 30             # written to this recently while its process is alive: working, not waiting
INTERRUPT_WINDOW = 60 * 60       # an ended session written to this before the server started was cut off (a freeze can last 20+ min)
DEFAULT_LIMIT = 200
MAX_LIMIT = 1000
DAYS = 14                        # daily token totals kept for the chart
HISTORY_DAYS = 366               # daily token totals sent for the month and year views
HISTORY_FILES = 5000             # at most this many session files are read for them, newest first

_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{3,79}$')
_CODEX_FILE_ID = re.compile(r'([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jsonl$', re.I)


# ── masking ──────────────────────────────────────────────────────────────
_SECRETS = [
    (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)', re.S), '[private key hidden]'),
    (re.compile(r'\b(sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,})'), '[key hidden]'),
    (re.compile(r'\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})'), '[token hidden]'),
    (re.compile(r'\b(xox[abposr]-[A-Za-z0-9-]{10,})'), '[token hidden]'),
    (re.compile(r'\b(AKIA[0-9A-Z]{16})\b'), '[key hidden]'),
    (re.compile(r'\b(AIza[0-9A-Za-z_-]{30,})'), '[key hidden]'),
    (re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}'), '[token hidden]'),
    (re.compile(r'(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}'), r'\1 [hidden]'),
    (re.compile(r'(https?://)[^/@\s:]+:[^/@\s]+@'), r'\1***@'),
    (re.compile(r'(?i)\b([A-Z0-9_]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[A-Z0-9_]*)(\s*[=:]\s*)'
                r'("[^"\n]{3,}"|\'[^\'\n]{3,}\'|[^\s"\'`,;]{3,})'), r'\1\2[hidden]'),
]


def mask(text):
    if not text:
        return ''
    text = str(text)
    for pattern, replacement in _SECRETS:
        text = pattern.sub(replacement, text)
    return text


def clip(text, limit):
    text = mask(text).strip()
    return text if len(text) <= limit else text[:limit - 1].rstrip() + '…'


def one_line(text, limit):
    return clip(re.sub(r'\s+', ' ', str(text or '')), limit)


def iso(ts):
    if ts is None:
        return None
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def parse_time(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()
    except ValueError:
        return None


def day_of(ts):
    return time.strftime('%Y-%m-%d', time.localtime(ts)) if ts else None


# ── where the files are ─────────────────────────────────────────────────
def _owner(path):
    try:
        return pwd.getpwuid(os.stat(path).st_uid).pw_name
    except Exception:
        return ''


def _homes():
    """home folder -> user name. AI_SESSIONS_HOMES (folders separated by ':') replaces the search of every login's home."""
    homes = {}
    listed = os.environ.get('AI_SESSIONS_HOMES')
    if listed:
        for home in listed.split(os.pathsep):
            if home.strip():
                homes[os.path.realpath(os.path.expanduser(home.strip()))] = _owner(home.strip())
        return homes
    try:
        for entry in pwd.getpwall():
            if (entry.pw_uid == 0 or entry.pw_uid >= 1000) and entry.pw_dir and os.path.isdir(entry.pw_dir):
                homes.setdefault(os.path.realpath(entry.pw_dir), entry.pw_name)
    except Exception:
        pass
    own = os.path.realpath(os.path.expanduser('~'))
    homes.setdefault(own, _owner(own))
    return homes


def roots(extra=()):
    """[(tool, folder, user)] for every Claude Code and Codex folder that exists."""
    found, seen = [], set()

    def add(tool, folder, user):
        folder = os.path.realpath(os.path.expanduser(folder))
        if (tool, folder) not in seen and os.path.isdir(folder):
            seen.add((tool, folder))
            found.append((tool, folder, user or _owner(folder)))

    for home, user in _homes().items():
        add('claude', os.path.join(home, '.claude'), user)
        add('codex', os.path.join(home, '.codex'), user)
        add('agy', os.path.join(home, AGY_DIR), user)
    if os.environ.get('CLAUDE_CONFIG_DIR'):
        add('claude', os.environ['CLAUDE_CONFIG_DIR'], None)
    if os.environ.get('CODEX_HOME'):
        add('codex', os.environ['CODEX_HOME'], None)
    for tool, folder, user in extra:
        add(tool, folder, user)
    return found


def session_files(found_roots):
    """Every session file, newest first: dicts with tool, path, root, user, mtime, size, archived."""
    files = []
    for tool, folder, user in found_roots:
        base = glob.escape(folder)
        if tool == 'claude':
            paths = [(p, False) for p in glob.glob(os.path.join(base, 'projects', '*', '*.jsonl'))
                     if not os.path.basename(p).startswith('agent-')]
        elif tool == 'agy':
            paths = []
            for logs in glob.glob(os.path.join(base, 'brain', '*', '.system_generated', 'logs')):
                found = next((os.path.join(logs, n) for n in AGY_FILES if os.path.isfile(os.path.join(logs, n))), None)
                if found:
                    paths.append((found, False))
        else:
            paths = [(p, False) for p in glob.glob(os.path.join(base, 'sessions', '**', 'rollout-*.jsonl'), recursive=True)]
            paths += [(p, True) for p in glob.glob(os.path.join(base, 'archived_sessions', '**', 'rollout-*.jsonl'), recursive=True)]
        for path, archived in paths:
            try:
                st = os.stat(path)
            except OSError:
                continue
            files.append({'tool': tool, 'path': path, 'root': folder, 'user': user, 'mtime': st.st_mtime,
                          'size': st.st_size, 'archived': archived})
    files.sort(key=lambda f: f['mtime'], reverse=True)
    return files


def file_id(tool, path):
    name = os.path.basename(path)
    if tool == 'claude':
        return name[:-6]
    if tool == 'agy':                       # brain/<id>/.system_generated/logs/transcript.jsonl
        return os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(path))))
    found = _CODEX_FILE_ID.search(name)
    return found.group(1) if found else name[:-6]


def claude_folder_name(cwd):
    return re.sub(r'[^A-Za-z0-9]', '-', cwd or '')


# ── reading a file ──────────────────────────────────────────────────────
def _records(data, drop_first, drop_last):
    lines = data.split(b'\n')
    if drop_first:
        lines = lines[1:]
    if drop_last and lines:
        lines = lines[:-1]
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            out.append(value)
    return out


def read_head(path, limit=HEAD_BYTES):
    with open(path, 'rb') as handle:
        data = handle.read(limit + 1)
    return _records(data[:limit], False, len(data) > limit)


def read_tail(path, size, limit=TAIL_BYTES):
    start = max(0, size - limit)
    with open(path, 'rb') as handle:
        handle.seek(start)
        data = handle.read(limit)
    return _records(data, start > 0, False), start > 0


_COMMAND = re.compile(r'<command-name>\s*([^<]+?)\s*</command-name>(?:.*?<command-args>\s*([^<]*?)\s*</command-args>)?', re.S)
_CLAUDE_NOISE = ('<local-command-stdout>', '<local-command-stderr>', '<local-command-caveat>', '<system-reminder>',
                 'Caveat: The messages below', '<bash-stdout>', '<bash-stderr>', '<user-memory-input>')
_CODEX_NOISE = ('<environment_context>', '<user_instructions>', '# AGENTS.md', '<turn_aborted>', '<user_shell_command>')


def claude_message(record):
    kind = record.get('type')
    if kind not in ('user', 'assistant') or record.get('isMeta') or record.get('isSidechain') or record.get('isCompactSummary'):
        return None
    message = record.get('message') if isinstance(record.get('message'), dict) else {}
    content = message.get('content')
    texts, tools = [], []
    if isinstance(content, str):
        texts.append(content)
    elif isinstance(content, list):
        for block in content:
            if not isinstance(block, dict):
                continue
            if block.get('type') == 'text' and isinstance(block.get('text'), str):
                texts.append(block['text'])
            elif block.get('type') == 'tool_use':
                tools.append(str(block.get('name') or 'tool')[:60])
    text = '\n'.join(t for t in texts if t).strip()
    if kind == 'user' and text:
        command = _COMMAND.search(text)
        if command:
            text = (command.group(1) + (' ' + command.group(2) if command.group(2) else '')).strip()
        elif text.startswith(_CLAUDE_NOISE) or text.startswith('[Request interrupted'):
            return None
    if not text and not tools:
        return None
    return {'role': kind, 'text': text, 'tools': tools, 'at': record.get('timestamp'), 'model': message.get('model')}


def codex_message(record, use_events):
    kind, payload, at = record.get('type'), record.get('payload'), record.get('timestamp')
    if kind == 'event_msg' and isinstance(payload, dict):
        if not use_events:
            return None
        if payload.get('type') == 'user_message':
            role = 'user'
        elif payload.get('type') == 'agent_message':
            role = 'assistant'
        else:
            return None
        text = str(payload.get('message') or '').strip()
        if role == 'user' and text.startswith(_CODEX_NOISE):
            return None
        return {'role': role, 'text': text, 'tools': [], 'at': at} if text else None
    item = payload if kind == 'response_item' and isinstance(payload, dict) else (record if kind in (
        'message', 'function_call', 'local_shell_call', 'custom_tool_call') else None)
    if item is None:
        return None
    item_type = item.get('type')
    if item_type in ('function_call', 'local_shell_call', 'custom_tool_call'):
        name = item.get('name') or ('shell' if item_type == 'local_shell_call' else 'tool')
        return {'role': 'assistant', 'text': '', 'tools': [str(name)[:60]], 'at': at}
    if item_type != 'message' or use_events:
        return None
    role = item.get('role')
    if role not in ('user', 'assistant'):
        return None
    texts = [part.get('text') for part in item.get('content') or []
             if isinstance(part, dict) and part.get('type') in ('input_text', 'output_text', 'text') and isinstance(part.get('text'), str)]
    text = '\n'.join(texts).strip()
    if not text or (role == 'user' and text.startswith(_CODEX_NOISE)):
        return None
    return {'role': role, 'text': text, 'tools': [], 'at': at}


def codex_uses_events(records):
    return any(r.get('type') == 'event_msg' and isinstance(r.get('payload'), dict)
               and r['payload'].get('type') in ('user_message', 'agent_message') for r in records)


_AGY_REQUEST = re.compile(r'<USER_REQUEST>\s*(.*?)\s*(?:</USER_REQUEST>|$)', re.S)


def _agy_text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return '\n'.join(t for t in (_agy_text(v) for v in value) if t)
    if isinstance(value, dict):
        return _agy_text(value.get('text') or value.get('content') or '')
    return ''


def agy_message(record):
    kind, source = record.get('type'), record.get('source')
    if kind == 'USER_INPUT' and source in ('USER_EXPLICIT', None):
        text = _agy_text(record.get('content')).strip()
        wrapped = _AGY_REQUEST.search(text)
        if wrapped:
            text = wrapped.group(1)
        text = re.split(r'<ADDITIONAL_METADATA>', text)[0].strip()
        return {'role': 'user', 'text': text, 'tools': [], 'at': record.get('created_at')} if text else None
    if kind == 'PLANNER_RESPONSE' and source in ('MODEL', None):
        text = _agy_text(record.get('content')).strip()
        tools = [str(c.get('name') or 'tool')[:60] for c in record.get('tool_calls') or [] if isinstance(c, dict)]
        if not text and not tools:
            return None
        return {'role': 'assistant', 'text': text, 'tools': tools, 'at': record.get('created_at'), 'model': record.get('model')}
    return None


_agy_index_cache, _agy_index_lock = {}, threading.Lock()
AGY_INDEX_BYTES = 4 * 1024 * 1024


def agy_index(root):
    """conversation id -> {'cwd', 'prompt'} from agy's prompt history (root/history.jsonl), newest entry kept."""
    path = os.path.join(root, 'history.jsonl')
    try:
        st = os.stat(path)
    except OSError:
        return {}
    stamp = (st.st_mtime, st.st_size)
    with _agy_index_lock:
        hit = _agy_index_cache.get(path)
        if hit and hit[0] == stamp:
            return hit[1]
    index = {}
    try:
        records, _ = read_tail(path, st.st_size, AGY_INDEX_BYTES)
    except OSError:
        records = []
    for r in records:
        cid = r.get('conversationId')
        if not isinstance(cid, str) or not cid:
            continue
        item = index.setdefault(cid, {'cwd': None, 'prompt': None})
        if isinstance(r.get('workspace'), str) and r['workspace']:
            item['cwd'] = r['workspace']
        if isinstance(r.get('display'), str) and r['display'].strip() and not item['prompt']:
            item['prompt'] = r['display']
    with _agy_index_lock:
        _agy_index_cache[path] = (stamp, index)
    return index


def messages(tool, records):
    if tool == 'claude':
        found = [claude_message(r) for r in records]
    elif tool == 'agy':
        found = [agy_message(r) for r in records]
    else:
        use_events = codex_uses_events(records)
        found = [codex_message(r, use_events) for r in records]
    return [m for m in found if m]


def _meta(tool, records, meta):
    """Fill meta (cwd, branch, version, model, title, started, id) from records, earlier values kept unless noted."""
    for r in records:
        if tool == 'claude':
            for field, key in (('cwd', 'cwd'), ('branch', 'gitBranch'), ('version', 'version'), ('id', 'sessionId')):
                if r.get(key) and not meta.get(field):
                    meta[field] = str(r[key])
            if r.get('type') in ('user', 'assistant') and not meta.get('started'):
                meta['started'] = r.get('timestamp')
            if r.get('type') == 'summary' and r.get('summary'):
                meta['summary'] = r['summary']                    # the newest summary wins
            for key in ('customTitle', 'aiTitle', 'title'):
                if r.get('type') != 'assistant' and isinstance(r.get(key), str) and r[key].strip():
                    meta['custom_title'] = r[key]
            message = r.get('message')
            if r.get('type') == 'assistant' and isinstance(message, dict) and message.get('model') and message['model'] != '<synthetic>':
                meta['model'] = message['model']                  # the newest model wins
        elif tool == 'agy':
            if r.get('created_at') and not meta.get('started'):
                meta['started'] = r['created_at']
            if isinstance(r.get('model'), str) and r['model']:
                meta['model'] = r['model']
        else:
            payload = r.get('payload') if isinstance(r.get('payload'), dict) else None
            if r.get('type') == 'session_meta' and payload:
                meta.setdefault('id', payload.get('id'))
                meta.setdefault('started', payload.get('timestamp') or r.get('timestamp'))
                if payload.get('cwd') and not meta.get('cwd'):
                    meta['cwd'] = payload['cwd']
                meta.setdefault('version', payload.get('cli_version'))
                git = payload.get('git') if isinstance(payload.get('git'), dict) else {}
                meta.setdefault('branch', git.get('branch'))
            elif r.get('type') == 'turn_context' and payload:
                if payload.get('model'):
                    meta['model'] = payload['model']
                if payload.get('cwd') and not meta.get('cwd'):
                    meta['cwd'] = payload['cwd']
            elif r.get('type') is None and r.get('id') and r.get('timestamp') and not meta.get('id'):   # older Codex: a bare meta line
                meta['id'] = r['id']
                meta.setdefault('started', r['timestamp'])
                git = r.get('git') if isinstance(r.get('git'), dict) else {}
                meta.setdefault('branch', git.get('branch'))
    return meta


# ── token use ───────────────────────────────────────────────────────────
TOKEN_FIELDS = ('input', 'output', 'cache_read', 'cache_write', 'reasoning', 'total')


def _num(value):
    return value if isinstance(value, int) and value >= 0 else 0


# API list prices in US dollars per million tokens: (input, output, cache read, 5-minute cache write). A 1-hour cache write
# costs twice the input price. Used only for an estimate of what a session would cost at API rates (a subscription bills
# differently); a model not listed here is counted as unpriced, never guessed. Longest matching prefix wins.
PRICES = {
    'claude-fable-5-2': (8.0, 40.0, 0.20, 10.0), 'claude-mythos-5-2': (8.0, 40.0, 0.20, 10.0),
    'claude-fable-5-1': (10.0, 50.0, 0.25, 12.5), 'claude-mythos-5-1': (10.0, 50.0, 0.25, 12.5),
    'claude-fable-5': (10.0, 50.0, 1.0, 12.5), 'claude-mythos-5': (10.0, 50.0, 1.0, 12.5),
    'claude-opus-5-5': (4.0, 20.0, 0.20, 5.0), 'claude-opus-5': (5.0, 25.0, 0.50, 6.25),
    'claude-opus-4-8': (5.0, 25.0, 0.50, 6.25), 'claude-opus-4-7': (5.0, 25.0, 0.50, 6.25), 'claude-opus-4-6': (5.0, 25.0, 0.50, 6.25),
    'claude-sonnet-5-5': (2.0, 10.0, 0.10, 2.5), 'claude-sonnet-5': (2.0, 10.0, 0.20, 2.5),
    'claude-sonnet-4-6': (3.0, 15.0, 0.30, 3.75),
    'claude-haiku-5-5': (0.10, 0.50, 0.01, 0.125), 'claude-haiku-4-5': (1.0, 5.0, 0.10, 1.25),
}
_PRICE_KEYS = sorted(PRICES, key=len, reverse=True)
_MODEL_NOISE = re.compile(r'(\[[^\]]*\]|-\d{8}|@\d{8})$')


def model_key(model):
    """The PRICES key for a model id as transcripts write it ('claude-opus-5-5[1m]', 'us.anthropic.claude-…'), or None."""
    if not isinstance(model, str) or not model:
        return None
    name = model.lower().rsplit('.', 1)[-1] if 'anthropic.' in model.lower() else model.lower()
    name = _MODEL_NOISE.sub('', _MODEL_NOISE.sub('', name.strip()))
    return next((k for k in _PRICE_KEYS if name == k or name.startswith(k + '-') or name.startswith(k + '[')), None)


def cost_of(model, counts):
    """Dollars for one reply's token counts at API list prices, or None when the model has no known price."""
    key = model_key(model)
    if not key:
        return None
    inp, out, read, write5 = PRICES[key]
    hour = min(counts.get('cache_write_1h', 0), counts.get('cache_write', 0))
    return (counts.get('input', 0) * inp + counts.get('output', 0) * out + counts.get('cache_read', 0) * read
            + (counts.get('cache_write', 0) - hour) * write5 + hour * inp * 2) / 1e6


def _blank_tokens():
    return {'tokens': dict.fromkeys(TOKEN_FIELDS, 0), 'days': {}, 'models': {}, 'context': None, 'window': None,
            'offset': 0, 'ids': {}, 'codex_total': None, 'replies': 0,
            'cost': 0.0, 'fresh': 0, 'unpriced': 0, 'day_models': {}}


def _add(state, at_ts, model, counts):
    total = sum(counts.get(k, 0) for k in ('input', 'output', 'cache_read', 'cache_write'))
    counts = dict(counts, total=total)
    for key in TOKEN_FIELDS:
        state['tokens'][key] += counts.get(key, 0)
    day = day_of(at_ts)
    if day:
        state['days'][day] = state['days'].get(day, 0) + total
    if model:
        state['models'][model] = state['models'].get(model, 0) + total
    # "fresh" tokens: everything but cache reads, which re-read the same conversation on every reply and dwarf the rest
    fresh = total - counts.get('cache_read', 0)
    cost = cost_of(model, counts)
    state['fresh'] += fresh
    if cost is None:
        state['unpriced'] += total
    else:
        state['cost'] += cost
    if day:
        slot = state['day_models'].setdefault(day, {}).setdefault(model_key(model) or model or 'unknown', [0, 0.0])
        slot[0] += fresh
        slot[1] += cost or 0.0


def _claude_usage(state, record):
    message = record.get('message')
    if record.get('type') != 'assistant' or not isinstance(message, dict) or not isinstance(message.get('usage'), dict):
        return
    usage = message['usage']
    key = message.get('id') or record.get('requestId') or record.get('uuid')
    if key:
        if key in state['ids']:
            return                       # the same reply, written once per content block
        # Those repeats are adjacent, so recent ids are enough; remembering every id kept growing with the session.
        state['ids'][key] = None
        if len(state['ids']) > RECENT_IDS:
            del state['ids'][next(iter(state['ids']))]
    counts = {'input': _num(usage.get('input_tokens')), 'output': _num(usage.get('output_tokens')),
              'cache_read': _num(usage.get('cache_read_input_tokens')), 'cache_write': _num(usage.get('cache_creation_input_tokens'))}
    if not any(counts.values()):
        return
    split = usage.get('cache_creation') if isinstance(usage.get('cache_creation'), dict) else {}
    if _num(split.get('ephemeral_1h_input_tokens')):
        counts['cache_write_1h'] = _num(split.get('ephemeral_1h_input_tokens'))     # priced at 2x input, not 1.25x
    model = message.get('model') if message.get('model') != '<synthetic>' else None
    state['replies'] += 1
    _add(state, parse_time(record.get('timestamp')), model, counts)
    state['context'] = counts['input'] + counts['cache_read'] + counts['cache_write']


def _codex_usage(state, record):
    payload = record.get('payload')
    if record.get('type') == 'turn_context' and isinstance(payload, dict) and payload.get('model'):
        state['model'] = payload['model']
        return
    if record.get('type') != 'event_msg' or not isinstance(payload, dict) or payload.get('type') != 'token_count':
        return
    info = payload.get('info')
    if not isinstance(info, dict) or not isinstance(info.get('total_token_usage'), dict):
        return
    total = info['total_token_usage']
    now = {'input': max(0, _num(total.get('input_tokens')) - _num(total.get('cached_input_tokens'))),
           'cache_read': _num(total.get('cached_input_tokens')), 'output': _num(total.get('output_tokens')),
           'reasoning': _num(total.get('reasoning_output_tokens')), 'cache_write': 0}
    before = state['codex_total'] or dict.fromkeys(now, 0)
    if sum(now.values()) < sum(before.values()):
        before = dict.fromkeys(now, 0)          # a new count (should not happen): start over from here
    delta = {k: max(0, now[k] - before[k]) for k in now}
    state['codex_total'] = now
    if any(delta.values()):
        state['replies'] += 1
        _add(state, parse_time(record.get('timestamp')), state.get('model'), delta)
    last = info.get('last_token_usage') if isinstance(info.get('last_token_usage'), dict) else {}
    if last:
        state['context'] = _num(last.get('input_tokens')) + _num(last.get('output_tokens'))
    if _num(info.get('model_context_window')):
        state['window'] = info['model_context_window']


def _agy_usage(state, record):
    if record.get('type') != 'PLANNER_RESPONSE':
        return
    sent, cached = _num(record.get('input_tokens')), _num(record.get('cache_read_tokens'))
    counts = {'input': max(0, sent - cached), 'cache_read': cached, 'output': _num(record.get('output_tokens')),
              'cache_write': _num(record.get('cache_write_tokens'))}
    if not any(counts.values()):
        return
    state['replies'] += 1
    model = record.get('model') if isinstance(record.get('model'), str) else None
    _add(state, parse_time(record.get('created_at')), model, counts)
    state['context'] = max(sent, cached) + counts['cache_write']


_token_cache, _token_lock = {}, threading.Lock()
RECENT_IDS = 256
_USAGE_MARK = {'claude': b'"usage"', 'codex': b'token_count', 'agy': b'output_tokens'}
_USAGE = {'claude': _claude_usage, 'codex': _codex_usage, 'agy': _agy_usage}
_MODEL_MARK = b'turn_context'


def tokens(entry):
    """Token use of one session file, read from where the last call stopped."""
    path, tool, size = entry['path'], entry['tool'], entry['size']
    with _token_lock:
        state = _token_cache.get(path)
        if state is None or size < state['offset'] or state.get('inode') != entry.get('inode'):
            state = _blank_tokens()
            state['inode'] = entry.get('inode')
            _token_cache[path] = state
        if size > state['offset']:
            with open(path, 'rb') as handle:
                handle.seek(state['offset'])
                while state['offset'] < size:
                    data = handle.read(min(TOKEN_CHUNK, size - state['offset']))
                    if not data:
                        break
                    end = data.rfind(b'\n')
                    if end < 0:
                        if len(data) < TOKEN_CHUNK:
                            break              # a line still being written: read it next time
                        end = len(data) - 1    # one giant line without usage worth reading: skip it
                    for line in data[:end + 1].split(b'\n'):
                        if _USAGE_MARK[tool] not in line and not (tool == 'codex' and _MODEL_MARK in line):
                            continue
                        try:
                            record = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(record, dict):
                            _USAGE[tool](state, record)
                    state['offset'] += end + 1
                    handle.seek(state['offset'])
        out = {'tokens': dict(state['tokens']), 'days': dict(state['days']), 'models': dict(state['models']),
               'context': state['context'], 'window': state['window'], 'replies': state['replies'],
               'cost': round(state['cost'], 4), 'fresh': state['fresh'], 'unpriced': state['unpriced'],
               'day_models': {d: {m: list(v) for m, v in ms.items()} for d, ms in state['day_models'].items()}}
    return out


# ── one session's summary ───────────────────────────────────────────────
_cache, _cache_lock = {}, threading.Lock()


def summarize(entry):
    """One session's list entry, cached until its file changes."""
    key = entry['path']
    stamp = (entry['mtime'], entry['size'])
    with _cache_lock:
        hit = _cache.get(key)
    if hit and hit[0] == stamp:
        return hit[1]
    tool, path = entry['tool'], entry['path']
    head = read_head(path)
    tail, cut = read_tail(path, entry['size']) if entry['size'] > HEAD_BYTES else ([], False)
    meta = _meta(tool, head, {})
    if tail:
        _meta(tool, tail, meta)
    first_messages = messages(tool, head)
    last_messages = messages(tool, tail) if tail else first_messages
    if not last_messages and cut:                          # one huge last line: look further back once
        tail, cut = read_tail(path, entry['size'], DETAIL_BYTES)
        last_messages = messages(tool, tail)
    first_prompt = next((m['text'] for m in first_messages if m['role'] == 'user' and m['text']), '')
    last = next((m for m in reversed(last_messages) if m['text'] or m['tools']), None)
    last_text = next((m for m in reversed(last_messages) if m['text']), None)
    if tool == 'agy':
        known = agy_index(entry['root']).get(file_id(tool, path)) or {}
        meta['cwd'] = meta.get('cwd') or known.get('cwd')
        first_prompt = first_prompt or known.get('prompt') or ''
    cwd = meta.get('cwd') or ''
    title = meta.get('custom_title') or meta.get('summary') or first_prompt
    used = tokens(entry)
    summary = {
        'key': f'{tool}:{file_id(tool, path)}', 'tool': tool, 'id': file_id(tool, path),   # the id the file is found by
        'user': entry['user'], 'cwd': cwd, 'project': os.path.basename(cwd.rstrip('/')) or cwd or '',
        'title': one_line(title, TITLE_CHARS) or 'Untitled session',
        'first_prompt': one_line(first_prompt, PREVIEW_CHARS),
        'last': None if not last else {
            'role': last['role'], 'at': last.get('at'), 'tools': last['tools'][-3:],
            'text': one_line((last_text or {}).get('text', '') if not last['text'] else last['text'], PREVIEW_CHARS)},
        'started': meta.get('started'), 'updated': iso(entry['mtime']), 'updated_ts': entry['mtime'],
        'model': meta.get('model'), 'branch': meta.get('branch'), 'version': meta.get('version'),
        'size': entry['size'], 'archived': entry['archived'],
        'tokens': used['tokens'], 'context': used['context'], 'window': used['window'], 'replies': used['replies'],
        'models': used['models'], '_days': used['days'],
        'cost': used['cost'] if used['cost'] or not used['unpriced'] else None, 'fresh': used['fresh'],
        'doing': doing(tool, tail or head),
    }
    with _cache_lock:
        _cache[key] = (stamp, summary)
        if len(_cache) > 4 * MAX_LIMIT:
            for stale in list(_cache)[:len(_cache) - 2 * MAX_LIMIT]:
                _cache.pop(stale, None)
                _token_cache.pop(stale, None)
    return summary


# ── what a session is doing now ─────────────────────────────────────────
_DOING_KEYS = ('command', 'file_path', 'path', 'pattern', 'url', 'query', 'description', 'prompt', 'notebook_path')


def _tool_detail(name, args):
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            return one_line(mask(args), 120)
    if not isinstance(args, dict):
        return ''
    for key in _DOING_KEYS:
        value = args.get(key)
        if isinstance(value, list):
            value = ' '.join(str(v) for v in value)
        if isinstance(value, str) and value.strip():
            return one_line(mask(value), 120)
    return ''


def doing(tool, records):
    """{'tool', 'detail', 'at'} for the step a session was last on: a tool call that has no result yet, or 'thinking' after a
    result or a prompt; None once it last answered in text (it is then done, or waiting for you). Only meaningful while its
    process runs: the Monitor shows it for open sessions."""
    for r in reversed(records or []):
        if tool == 'claude':
            kind = r.get('type')
            if kind not in ('user', 'assistant') or r.get('isSidechain') or r.get('isMeta'):
                continue
            content = (r.get('message') or {}).get('content') if isinstance(r.get('message'), dict) else None
            blocks = content if isinstance(content, list) else []
            if kind == 'assistant':
                calls = [b for b in blocks if isinstance(b, dict) and b.get('type') == 'tool_use']
                if calls:
                    c = calls[-1]
                    return {'tool': str(c.get('name') or 'tool')[:60], 'detail': _tool_detail(c.get('name'), c.get('input')), 'at': r.get('timestamp')}
                if any(isinstance(b, dict) and b.get('type') == 'text' and str(b.get('text', '')).strip() for b in blocks):
                    return None
                continue                                  # a thinking-only record: look further back
            return {'tool': 'thinking', 'detail': '', 'at': r.get('timestamp')}       # a tool result or your prompt
        if tool == 'codex':
            payload = r.get('payload') if isinstance(r.get('payload'), dict) else {}
            kind = payload.get('type') if r.get('type') in ('response_item', 'event_msg') else None
            if kind in ('function_call', 'local_shell_call', 'custom_tool_call'):
                args = payload.get('arguments') or payload.get('input') or (payload.get('action') or {})
                return {'tool': str(payload.get('name') or 'shell')[:60], 'detail': _tool_detail(payload.get('name'), args), 'at': r.get('timestamp')}
            if kind in ('function_call_output', 'custom_tool_call_output', 'user_message'):
                return {'tool': 'thinking', 'detail': '', 'at': r.get('timestamp')}
            if kind in ('agent_message', 'message') and (kind == 'agent_message' or payload.get('role') == 'assistant'):
                return None
            continue
        return None
    return None


# ── running processes (/proc) ───────────────────────────────────────────
def classify(name, cmdline, exe):
    argv = [str(a) for a in (cmdline or [])]
    first = os.path.basename(argv[0]) if argv else ''
    second = os.path.basename(argv[1]) if len(argv) > 1 else ''
    exe, name = exe or '', name or ''
    runtime = first.startswith(('node', 'bun')) or first == 'deno'
    script = argv[1] if len(argv) > 1 and runtime else ''
    if first == 'claude' or name == 'claude' or '/claude/versions/' in exe or (runtime and (
            second == 'claude' or re.search(r'claude-code/(cli\.m?js|bin/claude)$', script))):
        return 'claude'
    if first == 'codex' or name == 'codex' or re.match(r'codex-(x86_64|aarch64)', name) or (runtime and (
            second == 'codex' or '@openai/codex' in script)):
        return 'codex'
    if first == 'agy' or name == 'agy' or os.path.basename(exe) == 'agy':
        return 'agy'
    return None


def _flag_value(argv, names):
    for i, arg in enumerate(argv):
        for name in names:
            if arg == name and i + 1 < len(argv) and _ID.match(argv[i + 1]):
                return argv[i + 1]
            if arg.startswith(name + '=') and _ID.match(arg[len(name) + 1:]):
                return arg[len(name) + 1:]
    return None


def _resume_id(kind, argv):
    if kind == 'claude':
        return _flag_value(argv, ('--resume', '-r', '--session-id'))
    if kind == 'agy':
        return _flag_value(argv, ('--conversation', '-r'))
    for i, arg in enumerate(argv):                 # codex resume <id> / codex exec resume <id>
        if arg == 'resume' and i + 1 < len(argv) and _ID.match(argv[i + 1]):
            return argv[i + 1]
    return None


PROC = '/proc'
CONFIG_ENV = {'claude': 'CLAUDE_CONFIG_DIR', 'codex': 'CODEX_HOME'}
HOME_DIR = {'claude': '.claude', 'codex': '.codex', 'agy': AGY_DIR}
_cpu_seen = {}        # (pid, start ticks) -> (cpu ticks, monotonic time) for CPU use since the previous scan


def _read(path, binary=False):
    try:
        with open(path, 'rb' if binary else 'r', **({} if binary else {'errors': 'replace'})) as handle:
            return handle.read()
    except OSError:
        return None


def _link(path):
    try:
        return os.readlink(path)
    except OSError:
        return ''


def _boot_time():
    for line in (_read(os.path.join(PROC, 'stat')) or '').splitlines():
        if line.startswith('btime '):
            return int(line.split()[1])
    return 0


def _proc_info(pid):
    base = os.path.join(PROC, str(pid))
    raw = _read(os.path.join(base, 'cmdline'), True)
    if not raw:
        return None
    argv = [a.decode('utf-8', 'replace') for a in raw.rstrip(b'\0').split(b'\0')]
    name = (_read(os.path.join(base, 'comm')) or '').strip()
    exe = _link(os.path.join(base, 'exe'))
    kind = classify(name, argv, exe)
    if not kind:
        return None
    stat = _read(os.path.join(base, 'stat')) or ''
    fields = stat[stat.rfind(')') + 2:].split() if ')' in stat else []
    if len(fields) < 22:
        return None
    ppid, utime, stime, start = int(fields[1]), int(fields[11]), int(fields[12]), int(fields[19])
    uid = None
    for line in (_read(os.path.join(base, 'status')) or '').splitlines():
        if line.startswith('Uid:'):
            uid = int(line.split()[1])
    try:
        user = pwd.getpwuid(uid).pw_name if uid is not None else ''
    except KeyError:
        user = str(uid)
    statm = (_read(os.path.join(base, 'statm')) or '0 0').split()
    tty = _link(os.path.join(base, 'fd', '0'))
    return {'pid': pid, 'ppid': ppid, 'kind': kind, 'argv': argv, 'user': user, 'cwd': _link(os.path.join(base, 'cwd')),
            'ticks': utime + stime, 'start': start, 'rss': int(statm[1]) * os.sysconf('SC_PAGE_SIZE') if len(statm) > 1 else 0,
            'tty': tty[5:] if tty.startswith('/dev/pts/') or tty.startswith('/dev/tty') else ''}


def _environ_value(pid, key):
    raw = _read(os.path.join(PROC, str(pid), 'environ'), True) or b''
    prefix = key.encode() + b'='
    for item in raw.split(b'\0'):
        if item.startswith(prefix):
            return item[len(prefix):].decode('utf-8', 'replace')
    return None


def _open_jsonl(pid, kind='codex'):
    """Session files a process has open: Codex keeps its rollout open; agy holds presence/<id>.lock, which names its
    transcript."""
    folder = os.path.join(PROC, str(pid), 'fd')
    try:
        names = os.listdir(folder)
    except OSError:
        return []
    found = []
    for fd in names:
        target = _link(os.path.join(folder, fd))
        if kind == 'codex' and target.endswith('.jsonl'):
            found.append(target)
        elif kind == 'agy' and target.endswith('.lock') and os.path.basename(os.path.dirname(target)) == 'presence':
            root, cid = os.path.dirname(os.path.dirname(target)), os.path.basename(target)[:-5]
            if _ID.match(cid):
                logs = os.path.join(root, 'brain', cid, '.system_generated', 'logs')
                found += [os.path.realpath(os.path.join(logs, n)) for n in AGY_FILES]
    return found


CLAUDE_BUSY = ('busy', 'shell')      # Claude Code's own state for a process that is working (a reply, a tool, a command)


def _claude_record(pid, start, config_dir, home):
    """(session id, state) from Claude Code's own record of a running process, <config>/sessions/<pid>.json, or None.

    Claude Code writes it for every interactive process and keeps it current (/clear and --resume included), with the
    process's start time (procStart, the same ticks as /proc/<pid>/stat), so a pid the kernel has reused never matches.
    Guessing from folders and write times paired processes with the wrong conversations when several ran in one folder."""
    folder = config_dir or (os.path.join(home, '.claude') if home else None)
    if not folder:
        return None
    raw = _read(os.path.join(folder, 'sessions', f'{int(pid)}.json'))
    try:
        record = json.loads(raw) if raw else None
    except ValueError:
        return None
    if not isinstance(record, dict) or str(record.get('procStart')) != str(start):
        return None
    sid = record.get('sessionId')
    if not isinstance(sid, str) or not _ID.match(sid):
        return None
    state = record.get('status') if isinstance(record.get('status'), str) else None
    return sid, state


def _home_of(user):
    try:
        return pwd.getpwnam(user).pw_dir if user else None
    except KeyError:
        return None


def _tree():
    """({pid: [child pids]}, {pid: rss bytes}) for every process, read once per scan: a session's MCP servers, shells and
    builds are its children, and they often use more memory than the session itself."""
    kids, rss = {}, {}
    page = os.sysconf('SC_PAGE_SIZE')
    for name in os.listdir(PROC):
        if not name.isdigit():
            continue
        stat = _read(os.path.join(PROC, name, 'stat')) or ''
        fields = stat[stat.rfind(')') + 2:].split() if ')' in stat else []
        if len(fields) < 22:
            continue
        pid = int(name)
        kids.setdefault(int(fields[1]), []).append(pid)
        rss[pid] = int(fields[21]) * page
    return kids, rss


def _label(pid):
    """A short name for a child process: 'node mojulo', 'python colab-mcp', 'java GradleDaemon', 'bash'."""
    argv = [a.decode('utf-8', 'replace') for a in (_read(os.path.join(PROC, str(pid), 'cmdline'), True) or b'').rstrip(b'\0').split(b'\0') if a]
    if not argv:
        return (_read(os.path.join(PROC, str(pid), 'comm')) or '?').strip()
    head = os.path.basename(argv[0])
    if head.startswith(('node', 'python', 'bun', 'deno')):
        for i, a in enumerate(argv[1:], 1):
            if a == '-c':
                return head[:40]
            if a == '-m' and i + 1 < len(argv):
                return f"{head.split('.')[0]} {argv[i + 1][:40]}"
            if not a.startswith('-'):
                parts = [p for p in a.split('/') if p and p not in ('node_modules', 'scripts', 'bin', 'dist', 'src', 'lib')]
                return f"{head.split('.')[0]} {(parts[-2] if len(parts) > 1 and parts[-1].startswith(('index', 'main', 'mcp', 'cli')) else parts[-1] if parts else a)[:40]}"
    if head == 'java':
        main = next((a for a in reversed(argv) if not a.startswith('-') and '.' in a and '/' not in a), '')
        return 'java ' + (main.rsplit('.', 1)[-1] or 'app')[:40]
    return head[:40]


def _descendants(pid, kids, skip):
    out, todo = [], list(kids.get(pid, []))
    while todo:
        child = todo.pop()
        if child in skip:
            continue
        out.append(child)
        todo.extend(kids.get(child, []))
    return out


def memory():
    """The server's memory from /proc/meminfo, in bytes: {total, available, swap_total, swap_free}."""
    info = {}
    for line in (_read(os.path.join(PROC, 'meminfo')) or '').splitlines():
        key, _, rest = line.partition(':')
        if key in ('MemTotal', 'MemAvailable', 'SwapTotal', 'SwapFree') and rest.split():
            info[key] = int(rest.split()[0]) * 1024
    return {'total': info.get('MemTotal', 0), 'available': info.get('MemAvailable', 0),
            'swap_total': info.get('SwapTotal', 0), 'swap_free': info.get('SwapFree', 0)}


def _tmux_of(pid):
    """(socket, pane) of the tmux pane a process runs in, from the TMUX / TMUX_PANE it inherited, or None."""
    value, pane = _environ_value(pid, 'TMUX'), _environ_value(pid, 'TMUX_PANE')
    if not value or not pane or not re.match(r'^%\d{1,6}$', pane):
        return None
    socket_file = value.split(',', 1)[0]
    return (socket_file, pane) if os.path.isabs(socket_file) else None


def processes():
    """Running Claude Code and Codex processes (a wrapper and the program it starts count once), or None without /proc."""
    if not os.path.isdir(PROC):
        return None
    hz = os.sysconf('SC_CLK_TCK') or 100
    boot = _boot_time()
    found = {}
    own = os.getpid()
    for name in os.listdir(PROC):
        if not name.isdigit() or int(name) == own:
            continue
        info = _proc_info(int(name))
        if info:
            info['children'] = []
            found[info['pid']] = info
    for pid in list(found):
        parent = found.get(found[pid]['ppid'])
        if parent and parent['kind'] == found[pid]['kind']:
            parent['children'].append(found.pop(pid))
    now = time.monotonic()
    alive, out = set(), []
    try:
        kids, all_rss = _tree()
    except OSError:
        kids, all_rss = {}, {}
    leaders = set(found)
    for pid, info in found.items():
        group = [info] + info['children']
        cpu = rss = 0.0
        open_files = []
        for member in group:
            key = (member['pid'], member['start'])
            alive.add(key)
            previous = _cpu_seen.get(key)
            if previous and now > previous[1]:
                cpu += 100.0 * (member['ticks'] - previous[0]) / hz / (now - previous[1])
            else:                                   # first sight: the average since it started
                age = time.time() - (boot + member['start'] / hz)
                cpu += 100.0 * member['ticks'] / hz / age if age > 0 else 0.0
            _cpu_seen[key] = (member['ticks'], now)
            rss += member['rss']
            if info['kind'] in ('codex', 'agy'):
                open_files += _open_jsonl(member['pid'], info['kind'])
        members = {m['pid'] for m in group}
        family = [c for m in group for c in _descendants(m['pid'], kids, members | (leaders - {pid}))]
        heavy = {}
        for child in sorted(family, key=lambda c: -all_rss.get(c, 0))[:12]:
            if all_rss.get(child, 0) >= 8 * 1024 * 1024:
                label = _label(child)
                heavy[label] = heavy.get(label, 0) + all_rss[child]
        tree_rss = int(rss + sum(all_rss.get(c, 0) for c in family))
        argv = info['argv']
        started = boot + info['start'] / hz if boot else 0
        config_dir = _environ_value(pid, CONFIG_ENV[info['kind']]) if CONFIG_ENV.get(info['kind']) else None
        home = _home_of(info['user'])
        record = None
        if info['kind'] == 'claude':
            for member in group:                       # the record is keyed by the claude process, not a wrapper around it
                record = _claude_record(member['pid'], member['start'], config_dir, home)
                if record:
                    break
        out.append({
            'pid': pid, 'ppid': info['ppid'], 'pids': [m['pid'] for m in group], 'kind': info['kind'], 'user': info['user'],
            'cwd': info['cwd'],
            'started_ts': started, 'started': iso(started) if started else None,
            'cpu': round(max(cpu, 0.0), 1), 'rss': int(rss), 'tty': info['tty'],
            'args': one_line(' '.join([os.path.basename(argv[0])] + argv[1:]) if argv else '', 200),
            'headless': any(a in ('-p', '--print') for a in argv) or (len(argv) > 1 and argv[1] == 'exec'),
            'resume_id': _resume_id(info['kind'], argv), 'open_files': open_files,
            'session_id': record[0] if record else None, 'state': record[1] if record else None,
            'config_dir': config_dir, 'home': home,
            'tree_rss': tree_rss, 'tree_top': [{'name': k, 'rss': v} for k, v in sorted(heavy.items(), key=lambda x: -x[1])[:4]],
            'tmux': _tmux_of(pid),
        })
    for key in list(_cpu_seen):
        if key not in alive:
            _cpu_seen.pop(key, None)
    return out


def _process_view(p):
    view = {k: p.get(k) for k in ('pid', 'user', 'cwd', 'started', 'cpu', 'rss', 'tty', 'args', 'headless', 'tree_rss', 'tree_top')}
    # A session started outside ATS but inside some tmux can be opened from the Monitor by its pid (ats_ai_launch.attach)
    view['attach'] = f"pid-{p['pid']}" if p.get('tmux') and not p.get('headless') else None
    return view


def match(procs, files, summaries):
    """pid -> file path, for each process whose session file can be told apart.

    Exact links first: a file the process has open (Codex, agy), Claude Code's own pid record, an id on its command line.
    Only a process with none of these is matched by folder, and only to a conversation that began after the process did
    (one written to later is not enough: an older conversation in the same folder is a different, closed session), the
    closest such start winning. A conversation that belongs to another process by an exact link is never guessed."""
    by_path = {f['path']: f for f in files}
    by_id = {}
    for f in files:
        by_id.setdefault((f['tool'], file_id(f['tool'], f['path'])), f['path'])
    cwd_of = {s_path: s['cwd'] for s_path, s in summaries.items()}
    began = {s_path: parse_time(s.get('started')) for s_path, s in summaries.items()}
    claimed = {(p['kind'], p['session_id']) for p in procs if p.get('session_id')}
    taken, result, guess = set(), {}, []
    for p in sorted(procs, key=lambda p: p['started_ts']):
        path = next((f for f in p['open_files'] if f in by_path and f not in taken), None)
        for sid in (p.get('session_id'), p['resume_id']):
            if not path and sid:
                path = by_id.get((p['kind'], sid))
                path = None if path in taken else path
        if path:
            taken.add(path)
            result[p['pid']] = path
        elif not p.get('session_id') and p['cwd']:
            guess.append(p)             # a known session id without a file yet means "no messages yet", never a guess
    for p in guess:
        candidates = []
        for f in files:
            start = began.get(f['path'])
            if (f['tool'] != p['kind'] or f['path'] in taken or (f['tool'], file_id(f['tool'], f['path'])) in claimed
                    or f['mtime'] < p['started_ts'] - 5 or start is None or start < p['started_ts'] - 5):
                continue
            same_folder = cwd_of.get(f['path']) == p['cwd'] or (
                p['kind'] == 'claude' and os.path.basename(os.path.dirname(f['path'])) == claude_folder_name(p['cwd']))
            if same_folder:
                candidates.append((start - p['started_ts'], f['path']))
        if candidates:
            path = min(candidates)[1]
            taken.add(path)
            result[p['pid']] = path
    return result


def _process_roots(procs):
    extra = []
    for p in procs or []:
        if p['config_dir']:
            extra.append((p['kind'], p['config_dir'], p['user']))
        elif p['home']:
            extra.append((p['kind'], os.path.join(p['home'], HOME_DIR[p['kind']]), p['user']))
    return extra


def _history(files, now):
    """Tokens per day over the last HISTORY_DAYS, from every session file written in that time, split by tool:
    {'YYYY-MM-DD': {'total': n, 'claude': n, ...}} with only days that have use. Reads each file incrementally, so
    after the first call only new lines are read."""
    since = now - HISTORY_DAYS * 86400
    first = day_of(since)
    recent = [f for f in files if f['mtime'] >= since]
    out = {}
    for f in recent[:HISTORY_FILES]:
        try:
            f.setdefault('inode', os.stat(f['path']).st_ino)
            used = tokens(f)
        except OSError:
            continue
        for day, count in used['days'].items():
            if day < first or not count:
                continue
            slot = out.setdefault(day, {'total': 0, 'fresh': 0, 'cost': 0.0, 'models': {}})
            slot['total'] += count
            slot[f['tool']] = slot.get(f['tool'], 0) + count
            for model, (fresh, cost) in (used.get('day_models', {}).get(day) or {}).items():
                slot['fresh'] += fresh
                slot['cost'] += cost
                m = slot['models'].setdefault(model, {'fresh': 0, 'cost': 0.0})
                m['fresh'] += fresh
                m['cost'] += cost
    # Forget files that left the window (and were not summarised): otherwise every file ever read stays in memory.
    keep = {f['path'] for f in recent[:HISTORY_FILES]} | set(list(_cache))
    with _token_lock:
        for path in [p for p in _token_cache if p not in keep]:
            del _token_cache[path]
    for slot in out.values():
        slot['cost'] = round(slot['cost'], 4)
        for m in slot['models'].values():
            m['cost'] = round(m['cost'], 4)
    return dict(sorted(out.items())), len(recent) > HISTORY_FILES


# ── what the Monitor asks for ───────────────────────────────────────────
def collect(limit=DEFAULT_LIMIT, launch=None):
    """The list: running and recent sessions, counts and token use. Never raises for one unreadable file.

    `launch` is launch_state() worked out by the caller beforehand. The Monitor reads this list in a gevent worker thread,
    where a subprocess cannot be started (tmux list-panes), so it asks for the launch state on its event loop first."""
    limit = max(1, min(int(limit), MAX_LIMIT))
    procs = processes()
    found_roots = roots(_process_roots(procs))
    files = session_files(found_roots)
    now = time.time()
    # the newest files, plus any file a live process may be writing (it can be older than the cut-off when idle for long),
    # plus every file touched in the chart's days so their token totals are complete
    chosen = files[:limit]
    chosen_paths = {f['path'] for f in chosen}
    since = now - DAYS * 86400
    if procs:
        since = min(since, min(p['started_ts'] for p in procs) - 5)
    chosen += [f for f in files[limit:] if f['mtime'] >= since and f['path'] not in chosen_paths][:MAX_LIMIT]
    summaries = {}
    for f in chosen:
        try:
            st = os.stat(f['path'])
            f['inode'] = st.st_ino
            summaries[f['path']] = summarize(f)
        except OSError:
            continue
    boot = _boot_time() if procs is not None else 0
    matched = match(procs or [], [f for f in chosen if f['path'] in summaries], summaries)
    by_path_pid = {path: pid for pid, path in matched.items()}
    proc_by_pid = {p['pid']: p for p in procs or []}
    sessions, days, totals = [], {}, dict.fromkeys(TOKEN_FIELDS, 0)
    for index, f in enumerate(chosen):
        if f['path'] not in summaries:
            continue
        s = dict(summaries[f['path']])
        for day, count in s.pop('_days').items():
            days[day] = days.get(day, 0) + count
        for key in TOKEN_FIELDS:
            totals[key] += s['tokens'][key]
        pid = by_path_pid.get(f['path'])
        if pid:
            s['process'] = _process_view(proc_by_pid[pid])
            state = proc_by_pid[pid].get('state')
            if state:                                  # Claude Code says whether it is working or waiting for input
                s['status'] = 'running' if state in CLAUDE_BUSY else 'idle'
            else:
                s['status'] = 'running' if now - f['mtime'] < RUNNING_SECONDS else 'idle'
        elif procs is None:
            s['status'] = 'running' if now - f['mtime'] < RUNNING_SECONDS else 'ended'
        else:
            s['status'] = 'ended'
        if s['status'] == 'ended' and is_interrupted(s, boot):
            s['interrupted'] = True
        if index < limit or pid:
            sessions.append(s)
    for p in procs or []:
        if p['pid'] not in matched:            # started, but nothing written yet (or a file this user cannot read)
            sessions.append({
                'key': f"{p['kind']}:pid{p['pid']}", 'tool': p['kind'], 'id': None, 'user': p['user'], 'cwd': p['cwd'],
                'project': os.path.basename(p['cwd'].rstrip('/')) or p['cwd'], 'title': 'New session, no messages yet',
                'first_prompt': '', 'last': None, 'started': p['started'], 'updated': p['started'],
                'updated_ts': p['started_ts'], 'status': 'idle', 'process': _process_view(p), 'model': None,
                'branch': None, 'version': None, 'size': 0, 'archived': False, 'no_file': True,
                'tokens': dict.fromkeys(TOKEN_FIELDS, 0), 'context': None, 'window': None, 'replies': 0, 'models': {}})
    launch, managed = launch if isinstance(launch, tuple) and len(launch) == 2 else _launch_state()
    _mark_managed(sessions, managed, procs or [], matched, proc_by_pid)
    order = {'running': 0, 'idle': 1, 'ended': 2}
    sessions.sort(key=lambda s: (order[s['status']], -(s['updated_ts'] or 0)))
    history, capped = _history(files, now)
    for day, count in history.items():             # the history reads every file of the year, the list only some
        days[day] = max(days.get(day, 0), count['total'])
    today = day_of(now)
    midnight = datetime.datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    chart = [day_of(now - i * 86400) for i in range(DAYS - 1, -1, -1)]
    counts = {'running': sum(s['status'] == 'running' for s in sessions), 'idle': sum(s['status'] == 'idle' for s in sessions),
              'today': sum(f['mtime'] >= midnight for f in files), 'total': len(files),
              'claude': sum(f['tool'] == 'claude' for f in files), 'codex': sum(f['tool'] == 'codex' for f in files),
              'agy': sum(f['tool'] == 'agy' for f in files)}
    notes = []
    if procs is None:
        notes.append('This server has no /proc, so running sessions are guessed from recent writes.')
    elif hasattr(os, 'geteuid') and os.geteuid() != 0:
        notes.append("Not running as root, so other users' sessions and some process details may be missing.")
    return {
        'server': socket.gethostname(), 'scanned_at': iso(now), 'sessions': sessions, 'counts': counts,
        'tokens': {'today': days.get(today, 0), 'days': [{'day': d, 'total': days.get(d, 0)} for d in chart],
                   'listed': totals,
                   'history': {'days': history, 'span': HISTORY_DAYS, 'capped': capped}},
        'roots': [{'tool': t, 'path': p, 'user': u, 'sessions': sum(f['root'] == p for f in files)} for t, p, u in found_roots],
        'limit': limit, 'more': len(files) > limit, 'process_scan': procs is not None, 'notes': notes,
        'launch': launch, 'managed': managed, 'booted': iso(boot) if boot else None,
        'memory': dict(memory(), sessions=sum(int(p.get('tree_rss') or 0) for p in procs or [])) if procs is not None else None,
        'interrupted': sum(bool(s.get('interrupted')) for s in sessions),
    }


def is_interrupted(s, boot):
    """True when a session that is no longer running was last written to in the INTERRUPT_WINDOW before this server
    started: it was most likely working when the server froze, crashed or rebooted, so the Monitor offers to resume it.
    A session resumed since then is written to after the start, so it no longer counts."""
    updated = s.get('updated_ts') or 0
    return bool(boot and s.get('id') and not s.get('archived') and boot - INTERRUPT_WINDOW <= updated < boot)


def launch_state():
    """(what "New session" can do here, the sessions ATS started that are running): pass it to collect(launch=...)."""
    return _launch_state()


def _launch_state():
    """(what "New session" can do here, the sessions ATS started that are running); empty when ats_ai_launch is absent."""
    try:
        import ats_ai_launch
    except ImportError:
        return None, []
    try:
        return ats_ai_launch.launch_info(), ats_ai_launch.list_managed()
    except Exception:
        return None, []


def _mark_managed(sessions, managed, procs, matched, proc_by_pid):
    """Tag each listed session that runs inside a tmux session ATS started (its pane's process is the session's process
    or that process's parent), and list a started one that has no matching process yet."""
    if not managed:
        return
    by_pane = {m['pid']: m for m in managed if m['pid']}
    owner = {}
    for p in procs:
        for pid in p.get('pids', [p['pid']]) + [p.get('ppid')]:
            if pid in by_pane:
                owner[p['pid']] = by_pane[pid]
                break
    used = set()
    for s in sessions:
        pid = (s.get('process') or {}).get('pid')
        m = owner.get(pid)
        if m:
            s['managed'] = {'name': m['name'], 'attached': m['attached']}
            used.add(m['name'])
    for m in managed:
        if m['name'] in used:
            continue
        cwd = m['cwd'] or ''
        started = m['started_ts'] or time.time()
        sessions.append({
            'key': f"{m['tool']}:{m['name']}", 'tool': m['tool'], 'id': None, 'user': m['user'], 'cwd': cwd,
            'project': os.path.basename(cwd.rstrip('/')) or cwd, 'title': 'Starting, no messages yet',
            'first_prompt': '', 'last': None, 'started': iso(started), 'updated': iso(started), 'updated_ts': started,
            'status': 'idle', 'process': None, 'model': None, 'branch': None, 'version': None, 'size': 0, 'archived': False,
            'no_file': True, 'managed': {'name': m['name'], 'attached': m['attached']},
            'tokens': dict.fromkeys(TOKEN_FIELDS, 0), 'context': None, 'window': None, 'replies': 0, 'models': {}})


def find_file(tool, session_id):
    procs = processes()
    for f in session_files([r for r in roots(_process_roots(procs)) if r[0] == tool]):
        if file_id(tool, f['path']) == session_id:
            try:
                f['inode'] = os.stat(f['path']).st_ino
            except OSError:
                return None
            return f
    return None


def resume_command(tool, session_id, cwd):
    run = {'claude': f'claude --resume {session_id}', 'codex': f'codex resume {session_id}',
           'agy': f'agy --conversation {session_id}'}[tool]
    return f'cd {shlex.quote(cwd)} && {run}' if cwd else run


def session(tool, session_id):
    """One session, opened: its summary, latest messages (text only) and a resume command; None if the file is gone.
    Raises ValueError for a tool or id that cannot name a session file."""
    if tool not in TOOLS or not isinstance(session_id, str) or not _ID.match(session_id):
        raise ValueError('Unknown session')
    entry = find_file(tool, session_id)
    if not entry:
        return None
    summary = dict(summarize(entry))
    summary.pop('_days', None)
    records, cut = read_tail(entry['path'], entry['size'], DETAIL_BYTES)
    found = [m for m in messages(tool, records) if m['text'].strip()]       # the conversation only: no tool calls or output
    shown = found[-DETAIL_MESSAGES:]
    out = [{'role': m['role'], 'at': m.get('at'), 'text': clip(m['text'], DETAIL_CHARS)} for m in shown]
    return dict(summary, messages=out, earlier=cut or len(found) > len(shown),
                path=entry['path'], resume=resume_command(tool, summary['id'], summary['cwd']))
