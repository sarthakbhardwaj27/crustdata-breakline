import { hasScanSignal } from "./detector";
import type { RepoFile } from "./types";

const GH_API = "https://api.github.com";

export interface GitHubRepoSummary {
  full_name: string;
  name: string;
  owner: string;
  private: boolean;
  default_branch: string;
  language: string | null;
  pushed_at: string;
  stargazers_count: number;
  description: string | null;
}

function ghHeaders(token?: string): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "Breakline-Worker/1.0",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

function decodeBase64Utf8(b64: string): string {
  const clean = b64.replace(/\s/g, "");
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function encodeBase64Utf8(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export async function verifyGitHubToken(token: string): Promise<{
  login: string;
  avatar_url: string;
  name: string | null;
  email: string | null;
}> {
  const res = await fetch(`${GH_API}/user`, { headers: ghHeaders(token) });
  if (!res.ok) {
    throw new Error(`Invalid GitHub PAT (${res.status})`);
  }
  const data = (await res.json()) as { login: string; avatar_url: string; name: string | null; email: string | null };
  let email = data.email || null;

  // If GitHub profile email is private, fetch primary verified email via /user/emails
  if (!email) {
    try {
      const emRes = await fetch(`${GH_API}/user/emails`, { headers: ghHeaders(token) });
      if (emRes.ok) {
        const emails = (await emRes.json()) as Array<{ email: string; primary: boolean; verified: boolean }>;
        email =
          emails.find((e) => e.primary && e.verified)?.email ||
          emails.find((e) => e.verified && !e.email.endsWith("users.noreply.github.com"))?.email ||
          emails[0]?.email ||
          null;
      }
    } catch {
      // fallback to null if token lacks user:email scope
    }
  }

  return { login: data.login, avatar_url: data.avatar_url, name: data.name, email };
}

export async function listUserRepos(token: string): Promise<GitHubRepoSummary[]> {
  const res = await fetch(`${GH_API}/user/repos?sort=pushed&per_page=30&affiliation=owner,collaborator`, {
    headers: ghHeaders(token),
  });
  if (!res.ok) {
    throw new Error(`Failed to list GitHub repos (${res.status})`);
  }
  const raw = (await res.json()) as Array<{
    full_name: string;
    name: string;
    owner: { login: string };
    private: boolean;
    default_branch: string;
    language: string | null;
    pushed_at: string;
    stargazers_count: number;
    description: string | null;
  }>;
  return raw.map((r) => ({
    full_name: r.full_name,
    name: r.name,
    owner: r.owner.login,
    private: r.private,
    default_branch: r.default_branch,
    language: r.language,
    pushed_at: r.pushed_at,
    stargazers_count: r.stargazers_count,
    description: r.description,
  }));
}

export async function getRepoMeta(repo: string, token?: string): Promise<{ default_branch: string; headSha: string }> {
  const metaRes = await fetch(`${GH_API}/repos/${repo}`, { headers: ghHeaders(token) });
  if (!metaRes.ok) {
    throw new Error(`Cannot access repo "${repo}" (${metaRes.status}). Check repo name or PAT permissions.`);
  }
  const meta = (await metaRes.json()) as { default_branch: string };
  const branch = meta.default_branch || "main";
  const refRes = await fetch(`${GH_API}/repos/${repo}/git/ref/heads/${branch}`, { headers: ghHeaders(token) });
  if (!refRes.ok) {
    throw new Error(`Cannot read branch "${branch}" for ${repo} (${refRes.status})`);
  }
  const ref = (await refRes.json()) as { object: { sha: string } };
  return { default_branch: branch, headSha: ref.object.sha };
}

export async function getSingleFile(
  repo: string,
  path: string,
  branch: string,
  token?: string
): Promise<{ content: string; sha: string } | null> {
  const res = await fetch(`${GH_API}/repos/${repo}/contents/${encodeURIComponent(path).replace(/%2F/g, "/")}?ref=${branch}`, {
    headers: ghHeaders(token),
  });
  if (res.status === 404) return null;
  if (!res.ok) return null;
  const data = (await res.json()) as { content?: string; sha?: string; type?: string };
  if (data.type !== "file" || !data.content || !data.sha) return null;
  return { content: decodeBase64Utf8(data.content), sha: data.sha };
}

export async function getChangedFilesSince(
  repo: string,
  baseSha: string,
  headSha: string,
  token?: string
): Promise<string[]> {
  if (!baseSha || baseSha === headSha) return [];
  const res = await fetch(`${GH_API}/repos/${repo}/compare/${baseSha}...${headSha}`, {
    headers: ghHeaders(token),
  });
  if (!res.ok) return [];
  const data = (await res.json()) as { files?: Array<{ filename: string; status: string }> };
  return (data.files || []).filter((f) => f.status !== "removed").map((f) => f.filename);
}

const MANIFEST_NAMES = new Set(["package.json", "requirements.txt", "pyproject.toml", "Cargo.toml", "go.mod"]);
const CODE_EXTS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".go", ".rs"];
const SKIP_DIRS = ["node_modules/", "dist/", "build/", ".next/", "vendor/", "target/", ".git/", "__pycache__/", "coverage/"];

/** Biggest single file worth reading (bigger ones are generated or bundled). */
const MAX_FILE_BYTES = 180_000;
/** Every manifest is read (monorepos have many); this only guards against pathological repos. */
const MAX_MANIFESTS = 50;
const MAX_DOCS = 8;
/** Full scan: how many code files the detectors get, and their combined size. */
const MAX_CODE_FILES = 300;
const MAX_CODE_BYTES = 6_000_000;
/** Stop reading a repo archive after this much uncompressed data. */
const MAX_ARCHIVE_BYTES = 250_000_000;
/** Incremental scan: changed/tracked files fetched one by one, plus all manifests. */
const MAX_INCREMENTAL_FILES = 40;
/** Per-file fallback (archive unavailable): keep request counts low. */
const FALLBACK_CODE_FILES_WITH_TOKEN = 40;
const FALLBACK_CODE_FILES_NO_TOKEN = 18;
const FETCH_CONCURRENCY = 10;

type FileKind = "manifest" | "code" | "doc";

function classifyPath(path: string): FileKind | null {
  if (SKIP_DIRS.some((d) => path.includes(d))) return null;
  const base = path.split("/").pop() || "";
  if (MANIFEST_NAMES.has(base)) return "manifest";
  if (base.toLowerCase() === "breakline.md" || base.toLowerCase() === "breakline_spec.md") return null;
  if (path.endsWith(".md") && (base.toLowerCase() === "readme.md" || path.startsWith("docs/"))) return "doc";
  if (CODE_EXTS.some((ext) => path.endsWith(ext)) && !path.includes(".test.") && !path.includes(".spec.") && !path.endsWith(".min.js")) {
    return "code";
  }
  return null;
}

function dirPriority(path: string): number {
  if (path.startsWith("src/")) return 0;
  if (path.startsWith("app/") || path.startsWith("api/") || path.startsWith("lib/")) return 1;
  return 2;
}

function depth(path: string): number {
  return path.split("/").length;
}

export interface RepoFetchStats {
  /** "archive" = whole repo in one download; "per_file" = one request per file. */
  source: "archive" | "per_file" | "incremental";
  /** Files that looked scannable (right type, under the size limit). */
  candidates: number;
  /** Code files that mention a known vendor, model or key. */
  signalFiles: number;
  /** True when a cap cut the selection short. */
  truncated: boolean;
}

/**
 * Pick what the detectors read from the candidates of a full scan:
 * every manifest, the main docs, then code — files that mention a known vendor,
 * model or key first, then src/ → app|api|lib/ → everything else.
 */
function selectFullScan(
  candidates: RepoFile[],
  hasSignal: (content: string) => boolean
): { files: RepoFile[]; signalFiles: number; truncated: boolean } {
  const manifests = candidates
    .filter((f) => f.kind === "manifest")
    .sort((a, b) => depth(a.path) - depth(b.path) || a.path.localeCompare(b.path));
  const docs = candidates
    .filter((f) => f.kind === "doc")
    .sort((a, b) => depth(a.path) - depth(b.path) || a.path.localeCompare(b.path));
  const code = candidates
    .filter((f) => f.kind === "code")
    .map((f) => ({ f, signal: hasSignal(f.content) }))
    .sort(
      (a, b) =>
        Number(b.signal) - Number(a.signal) ||
        dirPriority(a.f.path) - dirPriority(b.f.path) ||
        a.f.path.localeCompare(b.f.path)
    );

  const pickedCode: RepoFile[] = [];
  let bytes = 0;
  for (const { f } of code) {
    if (pickedCode.length >= MAX_CODE_FILES || bytes + f.content.length > MAX_CODE_BYTES) break;
    pickedCode.push(f);
    bytes += f.content.length;
  }

  return {
    files: [...manifests.slice(0, MAX_MANIFESTS), ...docs.slice(0, MAX_DOCS), ...pickedCode],
    signalFiles: code.filter((c) => c.signal).length,
    truncated: manifests.length > MAX_MANIFESTS || pickedCode.length < code.length,
  };
}

/** Git's blob id for some content — the same `sha` the contents API returns, needed to update files in PRs. */
async function gitBlobSha(bytes: Uint8Array): Promise<string> {
  const header = new TextEncoder().encode(`blob ${bytes.length}\0`);
  const all = new Uint8Array(header.length + bytes.length);
  all.set(header, 0);
  all.set(bytes, header.length);
  const digest = await crypto.subtle.digest("SHA-1", all);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Reads exact byte counts out of a stream of chunks. */
class ByteReader {
  private buf: Uint8Array = new Uint8Array(0);
  private pos = 0;
  consumed = 0;
  constructor(private reader: ReadableStreamDefaultReader<Uint8Array>) {}

  private async fill(n: number): Promise<boolean> {
    while (this.buf.length - this.pos < n) {
      const { done, value } = await this.reader.read();
      if (done || !value) return false;
      const rest = this.buf.subarray(this.pos);
      const next = new Uint8Array(rest.length + value.length);
      next.set(rest, 0);
      next.set(value, rest.length);
      this.buf = next;
      this.pos = 0;
    }
    return true;
  }

  async read(n: number): Promise<Uint8Array | null> {
    if (!(await this.fill(n))) return null;
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    this.consumed += n;
    return out;
  }

  async skip(n: number): Promise<boolean> {
    let left = n;
    while (left > 0) {
      const available = this.buf.length - this.pos;
      if (available === 0) {
        const { done, value } = await this.reader.read();
        if (done || !value) return false;
        this.buf = value;
        this.pos = 0;
        continue;
      }
      const take = Math.min(available, left);
      this.pos += take;
      left -= take;
    }
    this.consumed += n;
    return true;
  }

  cancel(): void {
    this.reader.cancel().catch(() => {});
  }
}

function tarString(block: Uint8Array, start: number, len: number): string {
  const slice = block.subarray(start, start + len);
  const end = slice.indexOf(0);
  return new TextDecoder().decode(end === -1 ? slice : slice.subarray(0, end));
}

function tarSize(block: Uint8Array): number {
  const raw = tarString(block, 124, 12).trim();
  return raw ? parseInt(raw, 8) || 0 : 0;
}

function paxPath(body: Uint8Array): string | null {
  const text = new TextDecoder().decode(body);
  for (const record of text.split("\n")) {
    const m = record.match(/^\d+ path=(.*)$/);
    if (m) return m[1];
  }
  return null;
}

/**
 * Download the whole repo as one gzipped tarball (a single GitHub API request)
 * and keep the text of every scannable file. Streams, so big binaries and
 * vendored folders are skipped without being held in memory.
 */
async function readRepoArchive(
  repo: string,
  ref: string,
  token?: string
): Promise<{ candidates: RepoFile[]; truncated: boolean }> {
  const res = await fetch(`${GH_API}/repos/${repo}/tarball/${encodeURIComponent(ref)}`, {
    headers: ghHeaders(token),
  });
  if (!res.ok || !res.body) {
    throw new Error(`Archive download failed for ${repo} (${res.status})`);
  }

  const bytes = new ByteReader(res.body.pipeThrough(new DecompressionStream("gzip")).getReader());
  const decoder = new TextDecoder();
  const candidates: RepoFile[] = [];
  let pendingName: string | null = null;
  let truncated = false;

  try {
    for (;;) {
      if (bytes.consumed > MAX_ARCHIVE_BYTES) {
        truncated = true;
        break;
      }
      const header = await bytes.read(512);
      if (!header || header.every((b) => b === 0)) break;

      const size = tarSize(header);
      const padded = Math.ceil(size / 512) * 512;
      const type = String.fromCharCode(header[156] || 48);

      if (type === "x" || type === "L") {
        // Long path for the next entry (pax or GNU style).
        const body = await bytes.read(padded);
        if (!body) break;
        pendingName = type === "x" ? paxPath(body.subarray(0, size)) : tarString(body, 0, size);
        continue;
      }

      const name = pendingName ?? (() => {
        const prefix = tarString(header, 345, 155);
        const base = tarString(header, 0, 100);
        return prefix ? `${prefix}/${base}` : base;
      })();
      pendingName = null;

      // GitHub wraps everything in "<owner>-<repo>-<sha>/"; drop that folder.
      const path = name.includes("/") ? name.slice(name.indexOf("/") + 1) : "";
      const kind = (type === "0" || type === "\0") && path && size <= MAX_FILE_BYTES ? classifyPath(path) : null;

      if (!kind) {
        if (!(await bytes.skip(padded))) break;
        continue;
      }

      const body = await bytes.read(padded);
      if (!body) break;
      const content = body.subarray(0, size);
      candidates.push({ path, kind, sha: await gitBlobSha(content), content: decoder.decode(content) });
    }
  } finally {
    bytes.cancel();
  }

  return { candidates, truncated };
}

async function mapLimited<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  });
  await Promise.all(workers);
  return out;
}

async function fetchPaths(
  repo: string,
  branch: string,
  token: string | undefined,
  items: Array<{ path: string; kind: FileKind }>
): Promise<RepoFile[]> {
  const fetched = await mapLimited(items, FETCH_CONCURRENCY, async (item) => {
    const file = await getSingleFile(repo, item.path, branch, token);
    if (!file) return null;
    return { path: item.path, sha: file.sha, content: file.content, kind: item.kind } satisfies RepoFile;
  });
  return fetched.filter((f): f is RepoFile => f !== null);
}

async function listTree(
  repo: string,
  branch: string,
  token?: string
): Promise<Array<{ path: string; kind: FileKind }>> {
  const treeRes = await fetch(`${GH_API}/repos/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`, {
    headers: ghHeaders(token),
  });
  if (!treeRes.ok) {
    throw new Error(`Failed to fetch repo tree for ${repo} (${treeRes.status})`);
  }
  const tree = (await treeRes.json()) as { tree: Array<{ path: string; type: string; size?: number }> };
  const out: Array<{ path: string; kind: FileKind }> = [];
  for (const item of tree.tree) {
    if (item.type !== "blob" || (item.size && item.size > MAX_FILE_BYTES)) continue;
    const kind = classifyPath(item.path);
    if (kind) out.push({ path: item.path, kind });
  }
  return out;
}

/**
 * Load the files a scan reads.
 *
 * - Full scan: the whole repo arrives as one archive; every manifest is kept,
 *   and up to 300 code files, ranked by whether they mention a known vendor,
 *   model or key. If the archive can't be downloaded, falls back to fetching
 *   files one by one with smaller caps.
 * - Incremental scan (`onlyPaths`): just the tracked and changed files, plus
 *   every manifest in the repo so dependency checks stay complete.
 */
export async function fetchRepoFilesDetailed(
  repo: string,
  branch: string,
  token?: string,
  onlyPaths?: string[],
  hasSignal: (content: string) => boolean = hasScanSignal
): Promise<{ files: RepoFile[]; stats: RepoFetchStats }> {
  if (onlyPaths && onlyPaths.length > 0) {
    let manifestPaths: Array<{ path: string; kind: FileKind }> = [];
    try {
      manifestPaths = (await listTree(repo, branch, token))
        .filter((t) => t.kind === "manifest")
        .sort((a, b) => depth(a.path) - depth(b.path))
        .slice(0, MAX_MANIFESTS);
    } catch {
      // Without the tree, fall back to whatever manifests were tracked.
    }
    const manifestSet = new Set(manifestPaths.map((m) => m.path));
    const others: Array<{ path: string; kind: FileKind }> = [];
    for (const p of new Set(onlyPaths)) {
      if (manifestSet.has(p)) continue;
      others.push({ path: p, kind: classifyPath(p) || "code" });
    }
    const selected = [...manifestPaths, ...others.slice(0, MAX_INCREMENTAL_FILES)];
    const files = await fetchPaths(repo, branch, token, selected);
    return {
      files,
      stats: {
        source: "incremental",
        candidates: manifestPaths.length + others.length,
        signalFiles: files.filter((f) => f.kind === "code" && hasSignal(f.content)).length,
        truncated: others.length > MAX_INCREMENTAL_FILES,
      },
    };
  }

  try {
    const archive = await readRepoArchive(repo, branch, token);
    const picked = selectFullScan(archive.candidates, hasSignal);
    return {
      files: picked.files,
      stats: {
        source: "archive",
        candidates: archive.candidates.length,
        signalFiles: picked.signalFiles,
        truncated: archive.truncated || picked.truncated,
      },
    };
  } catch (err) {
    console.warn(`[github] archive read failed for ${repo}, fetching files one by one:`, err);
  }

  const tree = await listTree(repo, branch, token);
  const manifests = tree
    .filter((t) => t.kind === "manifest")
    .sort((a, b) => depth(a.path) - depth(b.path))
    .slice(0, token ? MAX_MANIFESTS : 5);
  const docs = tree.filter((t) => t.kind === "doc").slice(0, 4);
  const code = tree
    .filter((t) => t.kind === "code")
    .sort((a, b) => dirPriority(a.path) - dirPriority(b.path));
  const codeCap = token ? FALLBACK_CODE_FILES_WITH_TOKEN : FALLBACK_CODE_FILES_NO_TOKEN;
  const files = await fetchPaths(repo, branch, token, [...manifests, ...docs, ...code.slice(0, codeCap)]);
  return {
    files,
    stats: {
      source: "per_file",
      candidates: tree.length,
      signalFiles: files.filter((f) => f.kind === "code" && hasSignal(f.content)).length,
      truncated: code.length > codeCap,
    },
  };
}

export async function fetchRepoFiles(
  repo: string,
  branch: string,
  token?: string,
  onlyPaths?: string[]
): Promise<RepoFile[]> {
  return (await fetchRepoFilesDetailed(repo, branch, token, onlyPaths)).files;
}

export async function createFixPullRequest(params: {
  repo: string;
  baseBranch: string;
  token: string;
  branchName: string;
  commitMessage: string;
  prTitle: string;
  prBody: string;
  draft?: boolean;
  files: Array<{ path: string; content: string }>;
}): Promise<{ prUrl: string; prNumber: number }> {
  const { repo, baseBranch, token, branchName, commitMessage, prTitle, prBody, draft, files } = params;

  // 1. Get base branch SHA
  const refRes = await fetch(`${GH_API}/repos/${repo}/git/ref/heads/${baseBranch}`, { headers: ghHeaders(token) });
  if (!refRes.ok) throw new Error(`Failed to read base branch ${baseBranch} (${refRes.status})`);
  const refData = (await refRes.json()) as { object: { sha: string } };
  const baseSha = refData.object.sha;

  // 2. Create new branch (append short timestamp suffix if exists)
  let activeBranch = branchName;
  let createBranchRes = await fetch(`${GH_API}/repos/${repo}/git/refs`, {
    method: "POST",
    headers: { ...ghHeaders(token), "Content-Type": "application/json" },
    body: JSON.stringify({ ref: `refs/heads/${activeBranch}`, sha: baseSha }),
  });
  if (createBranchRes.status === 422) {
    activeBranch = `${branchName}-${Date.now().toString().slice(-4)}`;
    createBranchRes = await fetch(`${GH_API}/repos/${repo}/git/refs`, {
      method: "POST",
      headers: { ...ghHeaders(token), "Content-Type": "application/json" },
      body: JSON.stringify({ ref: `refs/heads/${activeBranch}`, sha: baseSha }),
    });
  }
  if (!createBranchRes.ok) {
    const errText = await createBranchRes.text();
    if (createBranchRes.status === 404 || createBranchRes.status === 403) {
      throw new Error(
        `GitHub denied branch creation on ${repo} (${createBranchRes.status}). Make sure your PAT has 'repo' write access to this repository.`
      );
    }
    throw new Error(`Failed to create branch (${createBranchRes.status}): ${errText}`);
  }

  // 3. Commit each file onto activeBranch (read existing blob SHA from baseBranch to avoid new-branch propagation 404s)
  for (const file of files) {
    const cleanPath = file.path.replace(/^\/+/, "");
    const existing =
      (await getSingleFile(repo, cleanPath, activeBranch, token)) ||
      (await getSingleFile(repo, cleanPath, baseBranch, token));
    const putRes = await fetch(`${GH_API}/repos/${repo}/contents/${encodeURIComponent(cleanPath).replace(/%2F/g, "/")}`, {
      method: "PUT",
      headers: { ...ghHeaders(token), "Content-Type": "application/json" },
      body: JSON.stringify({
        message: commitMessage,
        content: encodeBase64Utf8(file.content),
        branch: activeBranch,
        ...(existing ? { sha: existing.sha } : {}),
      }),
    });
    if (!putRes.ok) {
      const errText = await putRes.text();
      throw new Error(`Failed to commit ${cleanPath} (${putRes.status}): ${errText}`);
    }
  }

  // 4. Open Pull Request
  const prRes = await fetch(`${GH_API}/repos/${repo}/pulls`, {
    method: "POST",
    headers: { ...ghHeaders(token), "Content-Type": "application/json" },
    body: JSON.stringify({
      title: prTitle,
      head: activeBranch,
      base: baseBranch,
      body: prBody,
      draft: Boolean(draft),
    }),
  });
  if (!prRes.ok) {
    const errText = await prRes.text();
    throw new Error(`Failed to open PR (${prRes.status}): ${errText}`);
  }
  const pr = (await prRes.json()) as { html_url: string; number: number };
  return { prUrl: pr.html_url, prNumber: pr.number };
}
