"""Read-only account-wide check of links in current public Markdown documentation."""
import argparse
import concurrent.futures
import contextlib
import html
import http.client
import ipaddress
import json
import os
import posixpath
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse as urlparse
import urllib.request
from collections import Counter, defaultdict, deque
from html.parser import HTMLParser
from pathlib import Path

from markdown_it import MarkdownIt
from linkify_it import LinkifyIt

NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}\Z")
MAX_FILE = 4 * 1024 * 1024
TLS = ssl.create_default_context()
GIT_ENV = {"PATH": os.environ.get("PATH", ""), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
           "GIT_LFS_SKIP_SMUDGE": "1", "LC_ALL": "C.UTF-8"}


def discover(owner, token):
    if not OWNER.fullmatch(owner):
        raise ValueError("Invalid GitHub owner.")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Repository-Link-Checker"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    result = []
    for page in range(1, 10001):
        query = urlparse.urlencode({"type": "owner", "per_page": 100, "page": page, "sort": "full_name"})
        request = urllib.request.Request(f"https://api.github.com/users/{owner}/repos?{query}", headers=headers)
        with urllib.request.urlopen(request, timeout=30) as response:
            entries = json.load(response)
        if not isinstance(entries, list):
            raise ValueError("Invalid GitHub repository list.")
        for item in entries:
            if item["private"] is not False or item["owner"]["login"].casefold() != owner.casefold():
                continue
            if not NAME.fullmatch(item["name"]) or item["name"] in (".", ".."):
                raise ValueError("Invalid repository name in GitHub response.")
            result.append({"name": item["name"], "fork": item["fork"], "archived": item["archived"],
                           "default_branch": item.get("default_branch"), "size": item.get("size", 0)})
        if len(entries) < 100:
            return sorted(result, key=lambda x: x["name"].casefold())
    raise ValueError("Repository pagination did not complete.")


def select(entries, requested, archived, forks):
    if requested:
        selected = [x for x in entries if x["name"].casefold() == requested.casefold()]
    else:
        selected = [x for x in entries if (archived or not x["archived"]) and (forks or not x["fork"])]
    if not selected:
        raise ValueError("No matching owned public repositories. Enter a repository name without the owner.")
    return selected


class HTMLLinks(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.ignored = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("code", "pre", "script", "style"):
            self.ignored += 1
        if self.ignored:
            return
        attrs = dict(attrs)
        attr = "href" if tag == "a" else "src" if tag == "img" else None
        if attr and attrs.get(attr):
            self.links.append(attrs[attr])

    def handle_endtag(self, tag):
        if tag in ("code", "pre", "script", "style") and self.ignored:
            self.ignored -= 1


def extract_links(source):
    """Return unique rendered links with the source block's starting line."""
    parser = MarkdownIt("commonmark", {"html": True}).enable("table")
    linkifier = LinkifyIt()
    found = set()
    line = 1
    for block in parser.parse(source):
        if block.map:
            line = block.map[0] + 1
        if block.type not in ("inline", "html_block"):
            continue
        tokens = block.children if block.type == "inline" else [block]
        markup = HTMLLinks()
        inside_link = 0
        for token in tokens or []:
            target = None
            if token.type == "link_open":
                inside_link += 1
                target = token.attrGet("href")
            elif token.type == "link_close":
                inside_link = max(0, inside_link - 1)
            elif token.type == "image":
                target = token.attrGet("src")
            elif token.type in ("html_inline", "html_block"):
                markup.feed(token.content)
            elif token.type == "text" and not inside_link and not markup.ignored:
                for match in linkifier.match(token.content) or []:
                    if match.raw.lower().startswith(("http://", "https://")):
                        found.add((match.url, line))
            if target:
                found.add((target, line))
        found.update((target, line) for target in markup.links)
    return sorted(found, key=lambda x: (x[1], x[0]))


def normalize_url(target):
    """Allow unauthenticated public HTTP(S) only; reject examples and unsafe URLs."""
    if target.startswith("//"):
        target = "https:" + target
    try:
        p = urlparse.urlsplit(target)
        if p.scheme.lower() not in ("http", "https") or not p.hostname:
            return None
        host = p.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        port = 443 if p.scheme.lower() == "https" else 80
        if p.username is not None or p.password is not None or p.port not in (None, port):
            return None
        if host in ("localhost", "example.com", "example.net", "example.org", "example.edu") or host.endswith(
                (".localhost", ".local", ".test", ".invalid", ".example", ".internal", ".example.com", ".example.net", ".example.org")):
            return None
        if "." not in host and ":" not in host:
            return None
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in target) or len(target) > 8192:
            return None
        if any(re.search(r"(?:token|password|passwd|secret|signature|api.?key|auth|credential|session|code|sig)$",
                         key, re.I) for key, _ in urlparse.parse_qsl(p.query, keep_blank_values=True, max_num_fields=1000)):
            return None
        # Avoid executing common action endpoints even if a document contains one.
        if re.search(r"/(?:logout|signout|unsubscribe|delete|revoke|reset-password)(?:/|$)", p.path, re.I):
            return None
        netloc = f"[{host}]" if ":" in host else host
        path = urlparse.quote(p.path or "/", safe="/%:@!$&'()*+,;=-._~")
        query = urlparse.quote(p.query, safe="=&%/:?@!$'()*+,;~-._")
        return urlparse.urlunsplit((p.scheme.lower(), netloc, path, query, ""))
    except (ValueError, UnicodeError):
        return None


def public_addresses(host, port):
    addresses = sorted({x[4][0] for x in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    if not addresses:
        raise OSError("No address.")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
            raise ValueError("Non-public address.")
    return addresses


class HostDeferred(Exception):
    """The host is not accepting automated requests."""


class HostGate:
    def __init__(self):
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(2)
        self.next_request = 0.0
        self.limited = False
        self.reason = None
        self.forbidden = 0

    def wait(self):
        with self.lock:
            if self.limited:
                return False
            now = time.monotonic()
            delay = max(0, self.next_request - now)
            self.next_request = max(now, self.next_request) + 0.35
        time.sleep(delay)
        with self.lock:
            return not self.limited

    def observe(self, code):
        with self.lock:
            if self.limited:
                return
            self.forbidden = self.forbidden + 1 if code == 403 else 0
            if code == 429 or self.forbidden >= 5:
                self.limited = True
                self.reason = "HTTP 429 rate limit" if code == 429 else "Five consecutive HTTP 403 responses"


GATES = defaultdict(HostGate)
GATES_LOCK = threading.Lock()


def blocked_host_reason(host):
    with GATES_LOCK:
        gate = GATES.get(host)
    if gate is None:
        return None
    with gate.lock:
        return gate.reason


def request_once(url):
    p = urlparse.urlsplit(url)
    port = 443 if p.scheme == "https" else 80
    with GATES_LOCK:
        gate = GATES[p.hostname]
    if not gate.slots.acquire(timeout=15):
        raise OSError("Host concurrency limit wait expired.")
    try:
        if not gate.wait():
            raise HostDeferred(gate.reason or "Host requests suspended")
        addresses = public_addresses(p.hostname, port)
        last_error = None
        for address in addresses[:2]:
            try:
                # Connect to the vetted address, without resolving the hostname again.
                # Preserve the hostname for TLS certificate checks, SNI and Host.
                connection = http.client.HTTPConnection(p.hostname, port, timeout=10)
                with contextlib.closing(connection):
                    connection.sock = socket.create_connection((address, port), timeout=10)
                    if p.scheme == "https":
                        connection.sock = TLS.wrap_socket(connection.sock, server_hostname=p.hostname)
                    path = p.path or "/"
                    if p.query:
                        path += "?" + p.query
                    connection.request("GET", path, headers={"User-Agent": "ElektroStudios-Documentation-Link-Checker/1.0",
                                                              "Accept": "*/*", "Connection": "close"})
                    response = connection.getresponse()
                    code, location = response.status, response.getheader("Location")
                    gate.observe(code)
                    response.close()
                    return code, location
            except (OSError, http.client.HTTPException) as exc:
                last_error = exc
        raise last_error or OSError("Connection failed.")
    finally:
        gate.slots.release()


def follow(url, request=request_once):
    visited = set()
    for _ in range(6):
        if url in visited:
            return "unverified", "Redirect loop"
        visited.add(url)
        try:
            code, location = request(url)
        except HostDeferred as exc:
            return "deferred", str(exc)
        except ValueError:
            return "skipped", "Non-public or unsafe destination"
        except (OSError, http.client.HTTPException):
            return "unverified", "DNS, TLS, timeout or connection error"
        if code in (301, 302, 303, 307, 308) and location:
            url = normalize_url(urlparse.urljoin(url, location))
            if url is None:
                return "skipped", "Unsafe or example redirect destination"
            continue
        if 200 <= code < 300:
            return "ok", str(code)
        if code in (404, 410):
            return "missing", str(code)
        return "unverified", f"HTTP {code}"
    return "unverified", "Too many redirects"


class NoApiRedirect(urllib.request.HTTPRedirectHandler):
    """Never send the GitHub token to another URL supplied by a response."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHubVerifier:
    """Verify public GitHub resources through metadata and REST rather than browser-only routes."""
    def __init__(self, owner, entries, rows, token=None):
        self.public = {f"{owner}/{x['name']}".casefold(): x for x in entries}
        self.commits = {x["repository"].casefold(): x["commit"] for x in rows if x.get("commit")}
        self.token = token
        self.lock = threading.Lock()
        self.cache = {}
        self.suspended = False
        self.opener = urllib.request.build_opener(NoApiRedirect())

    @staticmethod
    def target(url):
        parsed = urlparse.urlsplit(url)
        if parsed.hostname not in ("github.com", "www.github.com"):
            return None
        parts = [urlparse.unquote(part) for part in parsed.path.strip("/").split("/")]
        if len(parts) < 2 or not OWNER.fullmatch(parts[0]) or not NAME.fullmatch(parts[1]):
            return None
        if any(part in ("", ".", "..") or "/" in part or "\\" in part for part in parts):
            return None
        return "/".join(parts[:2]), parts[2:]

    def known_route(self, url):
        target = self.target(url)
        if not target:
            return None
        repo, route = target
        key = repo.casefold()
        if key not in self.public:
            return None
        if not route or route in (["stargazers"], ["watchers"], ["forks"]):
            return "ok", "Public repository and standard GitHub route verified by discovery metadata"
        if route in (["zipball"], ["tarball"]) and key in self.commits:
            return "ok", "Public repository archive target verified by its scanned Git commit"
        return None

    def api(self, path, query=None):
        # Paths are constructed from validated route components, never arbitrary URLs.
        key = path + ("?" + urlparse.urlencode(query) if query else "")
        with self.lock:
            if key in self.cache:
                return self.cache[key]
            if self.suspended:
                return None, None
            headers = {"Accept": "application/vnd.github+json",
                       "User-Agent": "Repository-Link-Checker",
                       "X-GitHub-Api-Version": "2022-11-28"}
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            request = urllib.request.Request("https://api.github.com" + key, headers=headers)
            status, data = None, None
            try:
                with self.opener.open(request, timeout=15) as response:
                    status = response.status
                    raw = response.read(8 * 1024 * 1024 + 1)
                    if len(raw) <= 8 * 1024 * 1024:
                        data = json.loads(raw)
                    if response.headers.get("X-RateLimit-Remaining") == "0":
                        self.suspended = True
            except urllib.error.HTTPError as error:
                status = error.code
                if status in (403, 429):
                    self.suspended = True
                error.close()
            except (OSError, ValueError):
                pass
            self.cache[key] = (status, data)
            return status, data

    def verify(self, url):
        known = self.known_route(url)
        if known:
            return known
        target = self.target(url)
        if not target:
            return None
        repo, route = target
        base = "/repos/" + "/".join(urlparse.quote(part, safe="") for part in repo.split("/"))
        metadata = self.public.get(repo.casefold())
        if metadata is None:
            status, data = self.api(base)
            if status != 200 or not isinstance(data, dict) or data.get("private") is not False:
                return None
            metadata = data
        if not route or route in (["stargazers"], ["watchers"], ["forks"]):
            return "ok", "Public GitHub repository verified by REST metadata"
        if route in (["zipball"], ["tarball"]) and metadata.get("size", 0) > 0:
            status, data = self.api(base + "/commits/" + urlparse.quote(metadata.get("default_branch") or "HEAD", safe=""))
            if status == 200 and isinstance(data, dict) and data.get("sha"):
                return "ok", "Public repository default-branch commit verified by REST"
        # Verify exact repository file/directory resources, not arbitrary UI endpoints.
        if len(route) >= 3 and route[0] in ("blob", "tree"):
            ref, path_parts = route[1], route[2:]
        elif len(route) == 3 and route[:2] == ["actions", "workflows"] and route[2].endswith((".yml", ".yaml")):
            ref, path_parts = metadata.get("default_branch"), [".github", "workflows", route[2]]
        else:
            return None
        if not ref:
            return None
        file_path = "/".join(path_parts)
        endpoint = base + "/contents/" + "/".join(urlparse.quote(part, safe="") for part in path_parts)
        status, data = self.api(endpoint, {"ref": ref})
        if status == 200:
            if route[0] == "tree" and isinstance(data, list):
                return "ok", "GitHub directory verified by REST contents"
            if isinstance(data, dict) and data.get("path") == file_path and data.get("type") == "file":
                return "ok", "GitHub file verified by REST contents"
        # Only confirm absence for an immutable commit and a successful, complete
        # parent listing. A 404 from an API token alone is never proof of absence.
        if status == 404 and route[0] in ("blob", "tree") and re.fullmatch(r"[a-fA-F0-9]{40}", ref):
            parent = base + "/contents" + ("/" + "/".join(urlparse.quote(part, safe="") for part in path_parts[:-1]) if len(path_parts) > 1 else "")
            parent_status, siblings = self.api(parent, {"ref": ref})
            if (parent_status == 200 and isinstance(siblings, list) and len(siblings) < 1000
                    and all(isinstance(item, dict) and isinstance(item.get("name"), str) for item in siblings)
                    and not any(item["name"] == path_parts[-1] for item in siblings)):
                return "broken", "GitHub REST confirmed the path is absent from the specified immutable commit"
        return None


def check_url(url, follow_request=follow, sleep=time.sleep, verifier=None):
    if verifier is not None:
        known = verifier.known_route(url)
        if known:
            return known
    first = follow_request(url)
    if first[0] != "missing":
        return first
    # GitHub frequently uses 404 for browser-only or inaccessible resources.
    # A REST success is stronger evidence than repeating the same browser request.
    github = urlparse.urlsplit(url).hostname in ("github.com", "www.github.com")
    if github and verifier is not None:
        verified = verifier.verify(url)
        if verified:
            return verified
    sleep(1)
    second = follow_request(url)
    if second[0] == "ok":
        return second
    if first[1] == "410" and second == ("missing", "410") and not github:
        return "broken", "HTTP 410 Gone reproduced on two requests"
    if second[0] == "missing":
        return "unverified", f"HTTP {first[1]} and {second[1]}; absence not independently confirmed"
    return "unverified", "Missing response was not reproduced"


def git(root, *args, timeout=120):
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=root,
                          env=GIT_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True, timeout=timeout).stdout


def is_document(path, scope):
    name = posixpath.basename(path).lower()
    if not name.endswith((".md", ".markdown", ".mdown", ".mkd")):
        return False
    return scope != "readme-only" or ("/" not in path and name.split(".")[0] == "readme")


def collect(owner, entry, scope):
    repo = f"{owner}/{entry['name']}"
    row = {"repository": repo, "fork": entry["fork"], "archived": entry["archived"],
           "documents": 0, "skippedDocuments": 0, "error": None, "commit": None}
    links = set()
    print(f"Collecting: {repo}", flush=True)
    last_update = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="link-audit-") as directory:
            clone_args = ["clone", "--bare", "--depth=1", "--single-branch", "--no-tags", "--quiet"]
            if scope == "readme-only":
                # GitHub supports partial clone: do not download unrelated source/binary blobs.
                clone_args.append("--filter=blob:none")
            git(directory, *clone_args, "--", f"https://github.com/{repo}.git", "repo.git", timeout=300)
            root = Path(directory) / "repo.git"
            refs = git(root, "for-each-ref", "--format=%(refname)")
            if not refs:
                return row, links
            row["commit"] = git(root, "rev-parse", "HEAD").decode("ascii").strip()
            tree = git(root, "ls-tree", "-z", "HEAD") if scope == "readme-only" else git(root, "ls-tree", "-r", "-z", "-l", "HEAD")
            for item in tree.split(b"\0"):
                if not item:
                    continue
                metadata, rawpath = item.split(b"\t", 1)
                mode, kind, oid, *sizes = metadata.split()
                path = rawpath.decode("utf-8", errors="replace")
                if not is_document(path, scope) or kind != b"blob" or mode == b"120000":
                    continue
                try:
                    size = int(sizes[0]) if sizes else int(git(root, "cat-file", "-s", oid.decode("ascii")))
                    if size > MAX_FILE:
                        row["skippedDocuments"] += 1
                        continue
                    source = git(root, "cat-file", "blob", oid.decode("ascii")).decode("utf-8-sig")
                    for target, line in extract_links(source):
                        # External HTTP(S) only: site-relative paths and fragments require
                        # knowledge of the documentation host/build and are out of scope.
                        if not target.lower().startswith(("http://", "https://", "//")):
                            continue
                        normalized = normalize_url(target)
                        if normalized is None:
                            links.add((None, path, line))
                        else:
                            links.add((normalized, path, line))
                    row["documents"] += 1
                    if time.monotonic() - last_update >= 10:
                        print(f"Collecting: {repo} | {row['documents']} documents, {len(links)} link locations so far", flush=True)
                        last_update = time.monotonic()
                except (UnicodeError, ValueError, RecursionError, subprocess.SubprocessError):
                    row["skippedDocuments"] += 1
    except (OSError, subprocess.SubprocessError, ValueError):
        row["error"] = "Repository clone or Git tree could not be read"
    return row, links


def collect_repositories(owner, entries, scope, heartbeat=10):
    rows, locations = [], {}
    started = time.monotonic()
    print(f"Phase 1/2: collecting Markdown from {len(entries)} repositories; scope: {scope}.", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        pending = {executor.submit(collect, owner, entry, scope): entry["name"] for entry in entries}
        while pending:
            done, _ = concurrent.futures.wait(pending, timeout=heartbeat,
                                              return_when=concurrent.futures.FIRST_COMPLETED)
            for future in done:
                pending.pop(future)
                row, links = future.result()
                rows.append(row)
                locations[row["repository"]] = links
                print(f"Collected [{len(rows)}/{len(entries)}]: {row['repository']} | "
                      f"{row['documents']} documents | {len(links)} link locations"
                      + (" | INCOMPLETE" if row["error"] or row["skippedDocuments"] else ""), flush=True)
            if not done:
                print(f"Collection progress: {len(rows)}/{len(entries)} repositories | "
                      f"{int(time.monotonic() - started)}s elapsed | collecting remaining repositories", flush=True)
    return sorted(rows, key=lambda row: row["repository"].casefold()), locations


def check_urls(urls, checker=check_url, workers=24, per_host=2, heartbeat=10, emit=None):
    """Schedule different hosts fairly, keep requests bounded, and report real progress."""
    if workers < 1 or per_host < 1 or heartbeat <= 0:
        raise ValueError("Invalid link-check scheduler limits.")
    if emit is None:
        emit = lambda message: print(message, flush=True)
    queues = defaultdict(deque)
    for url in dict.fromkeys(urls):
        queues[urlparse.urlsplit(url).hostname].append(url)
    hosts = deque(queues)
    total = sum(map(len, queues.values()))
    results, counts, active = {}, Counter(), Counter()
    started = time.monotonic()
    last_log = started
    pending = {}
    emit(f"Phase 2/2: checking {total} unique URLs across {len(hosts)} hosts.")
    def progress():
        elapsed = max(0, int(time.monotonic() - started))
        checked = len(results) - counts["deferred"] - counts["skipped"]
        percentage = 100 if not total else checked * 100 / total
        emit(f"Link check: {checked}/{total} ({percentage:.1f}%) | "
             f"reachable: {counts['ok']} | broken: {counts['broken']} | "
             f"unverified: {counts['unverified']} | deferred: {counts['deferred']} | skipped: {counts['skipped']} | "
             f"active: {len(pending)} | remaining: {total - len(results)} | elapsed: {elapsed}s")

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        while hosts or pending:
            # At most two outstanding checks per initial host, distributed round-robin.
            # The existing request gate also limits redirected destinations.
            for _ in range(len(hosts)):
                if len(pending) >= workers:
                    break
                host = hosts.popleft()
                reason = blocked_host_reason(host)
                if reason:
                    remaining = queues[host]
                    number = len(remaining)
                    for url in remaining:
                        results[url] = ("deferred", reason)
                    counts["deferred"] += number
                    remaining.clear()
                    emit(f"Host suspended: {host} | {number} URLs not checked | {reason}")
                    continue
                if active[host] < per_host:
                    url = queues[host].popleft()
                    pending[executor.submit(checker, url)] = (host, url)
                    active[host] += 1
                if queues[host]:
                    hosts.append(host)
            if not pending:
                if not hosts:
                    break
                continue
            done, _ = concurrent.futures.wait(pending, timeout=heartbeat,
                                              return_when=concurrent.futures.FIRST_COMPLETED)
            for future in done:
                host, url = pending.pop(future)
                active[host] -= 1
                outcome = future.result()
                results[url] = outcome
                counts[outcome[0]] += 1
            now = time.monotonic()
            if now - last_log >= heartbeat:
                progress()
                last_log = now
    progress()
    return results


def safe_display(url):
    p = urlparse.urlsplit(url)
    return urlparse.urlunsplit((p.scheme, p.netloc, p.path, "", "")) + (" [query omitted]" if p.query else "")


def build_report(rows, locations, results):
    issues = []
    summary = Counter()
    uncertain_missing = {url for url, outcome in results.items()
                         if outcome[0] == "unverified" and "absence not independently confirmed" in outcome[1]}
    for row in rows:
        counts = Counter()
        for url, path, line in locations[row["repository"]]:
            state, reason = results.get(url, ("deferred", "Check did not start")) if url else ("skipped", "Example or unsafe URL")
            counts["notChecked" if state == "deferred" else state] += 1
            if state == "broken":
                issues.append({"repository": row["repository"], "commit": row["commit"], "file": path,
                               "line": line, "url": safe_display(url), "reason": reason})
        row["counts"] = {key: counts[key] for key in ("ok", "broken", "unverified", "skipped", "notChecked")}
        summary.update(counts)
    issues.sort(key=lambda x: (x["repository"].casefold(), x["file"], x["line"], x["url"]))
    discovered = {url for links in locations.values() for url, _, _ in links if url}
    completed = {url for url, result in results.items() if result[0] not in ("deferred", "skipped")}
    skipped = {url for url, result in results.items() if result[0] == "skipped"}
    return {"schemaVersion": 3, "repositories": rows, "totals": dict(summary),
            "uniqueUrlsDiscovered": len(discovered), "uniqueUrlsChecked": len(completed),
            "uniqueUrlsSkipped": len(skipped),
            "uniqueUrlsNotChecked": len(discovered.difference(completed, skipped)),
            "uniqueUrlsUnscheduled": len(discovered.difference(results)),
            "uniqueUrlsUnconfirmedMissing": len(uncertain_missing), "issues": issues}


def report_exit_code(document):
    """Fail on collection or scheduler errors, not on external host restrictions."""
    if document["uniqueUrlsUnscheduled"] or any(
            row["error"] or row["skippedDocuments"] for row in document["repositories"]):
        return 2
    return 0


def render_report(output, document):
    output.mkdir(parents=True, exist_ok=True)
    (output / "REPORT.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    template = Path(__file__).with_name("link-report.html").read_text(encoding="utf-8")
    payload = json.dumps(document, ensure_ascii=True).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    (output / "REPORT.html").write_text(template.replace("__REPORT_DATA__", payload), encoding="utf-8")
    rows = document["repositories"]
    totals = document["totals"]
    incomplete = [r for r in rows if r["error"] or r["skippedDocuments"]]
    affected = [r for r in rows if r["counts"]["broken"]]
    status = ("Incomplete: repository collection or scheduler error" if report_exit_code(document) else
              "Completed with unchecked URLs due to external restrictions" if document["uniqueUrlsNotChecked"] else
              "Completed")
    lines = ["# Documentation link check", "", f"**Run status: {status}**", "",
             f"- Repositories selected: **{len(rows)}**",
             f"- Repositories with verified broken links: **{len(affected)}**",
             f"- Broken link locations: **{totals.get('broken', 0)}**",
             f"- Unique URLs checked: **{document['uniqueUrlsChecked']} / {document['uniqueUrlsDiscovered']}**",
             f"- Unique URLs not checked (host suspended or check not started): **{document['uniqueUrlsNotChecked']}**",
             f"- Unique URLs skipped by destination safety checks: **{document['uniqueUrlsSkipped']}**",
             f"- Repeated missing responses without independent confirmation: **{document['uniqueUrlsUnconfirmedMissing']}**",
             f"- Unverified link locations (blocked, limited or transient): **{totals.get('unverified', 0)}**",
             f"- Repositories with incomplete document scans: **{len(incomplete)}**", "",
             "Download the report above and open REPORT.html. Broken links require a confirmed absent GitHub path at an immutable commit or repeated HTTP 410 Gone. Ambiguous HTTP 404 responses are unverified.",
             "Unverified and skipped links are not declared broken or healthy. The HTML lists every repository.", ""]
    if affected or incomplete:
        lines.extend(["| Repository | Broken locations | Scan status |", "| --- | ---: | --- |"])
        for r in rows:
            if r in affected or r in incomplete:
                state = r["error"] or ("Some documents were skipped" if r["skippedDocuments"] else "Complete")
                lines.append(f"| {r['repository']} | {r['counts']['broken']} | {state} |")
    else:
        lines.append("No verified broken links were found.")
    (output / "SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def boolean(value):
    if value not in ("true", "false"):
        raise argparse.ArgumentTypeError("Expected true or false.")
    return value == "true"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repository", default="")
    parser.add_argument("--scope", choices=("all-markdown", "readme-only"), default="readme-only")
    parser.add_argument("--include-archived", type=boolean, default=True)
    parser.add_argument("--include-forks", type=boolean, default=False)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    token = os.environ.pop("GH_TOKEN", None)
    try:
        discovered = discover(args.owner, token)
        entries = select(discovered, args.repository, args.include_archived, args.include_forks)
    except (OSError, ValueError, KeyError):
        print("Repository discovery or selection failed. Verify the owner and repository name.", flush=True)
        return 2
    rows, locations = collect_repositories(args.owner, entries, args.scope)
    verifier = GitHubVerifier(args.owner, discovered, rows, token)
    del token
    # Deduplicate across every repository before making external requests.
    urls = sorted({url for links in locations.values() for url, _, _ in links if url})
    print("Largest repositories by unique HTTP(S) URL count:", flush=True)
    for row in sorted(rows, key=lambda r: len({url for url, _, _ in locations[r["repository"]] if url}), reverse=True)[:10]:
        number = len({url for url, _, _ in locations[row["repository"]] if url})
        print(f"  {row['repository']}: {number} unique URLs", flush=True)
    print("Largest hosts by unique URL count:", flush=True)
    for host, number in Counter(urlparse.urlsplit(url).hostname for url in urls).most_common(10):
        print(f"  {host}: {number} unique URLs", flush=True)
    results = {url: outcome for url in urls if (outcome := verifier.known_route(url)) is not None}
    print(f"Verified {len(results)} standard GitHub routes from public repository metadata and Git commits.", flush=True)
    results.update(check_urls([url for url in urls if url not in results],
                              checker=lambda url: check_url(url, verifier=verifier)))
    document = build_report(rows, locations, results)
    document["scope"] = args.scope
    render_report(args.output, document)
    print(f"Report: {len(document['issues'])} broken link locations. See the run summary.", flush=True)
    if report_exit_code(document):
        print("::error::Repository collection or link scheduling did not complete; see the report.", flush=True)
        return 2
    if document["uniqueUrlsNotChecked"]:
        print(f"::warning::{document['uniqueUrlsNotChecked']} URLs could not be checked because of external host restrictions; see the report.", flush=True)
    if document["issues"]:
        print("::warning::Verified broken links detected; see the report.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
