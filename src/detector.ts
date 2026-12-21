import type {
  CodeMatch,
  DetectedApiUsage,
  DetectedDependency,
  DetectedModelUsage,
  DetectedSecret,
  RepoFile,
} from "./types";

function cleanVersion(raw: string): string {
  return raw.trim().replace(/^[\^~>=<v\s]+/, "").split(/[\s,]/)[0] || raw.trim();
}

function getContextWindow(lines: string[], idx: number): string {
  const start = Math.max(0, idx - 6);
  const end = Math.min(lines.length, idx + 7);
  return lines
    .slice(start, end)
    .map((l, i) => `${start + i + 1}: ${l}`)
    .join("\n");
}

export function detectDependencies(files: RepoFile[]): DetectedDependency[] {
  const deps: DetectedDependency[] = [];
  const codeFiles = files.filter((f) => f.kind === "code");

  for (const file of files.filter((f) => f.kind === "manifest")) {
    const base = file.path.split("/").pop() || "";
    const lines = file.content.split("\n");

    if (base === "package.json") {
      try {
        const pkg = JSON.parse(file.content) as {
          scripts?: Record<string, string>;
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const all = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        const scripts = pkg.scripts || {};
        for (const [name, rawSpec] of Object.entries(all)) {
          const version = cleanVersion(rawSpec);
          if (!version || version === "*" || version === "latest") continue;
          const lineIdx = lines.findIndex((l) => l.includes(`"${name}"`));
          const codeHits = findPackageUsage(name, codeFiles);
          // Also check package.json scripts for CLI tools (e.g. gh-pages, vite, wrangler, eslint)
          const cliBase = name.includes("/") ? name.split("/").pop() || name : name;
          for (const [scriptName, scriptCmd] of Object.entries(scripts)) {
            if (scriptCmd.includes(cliBase)) {
              const sLine = lines.findIndex((l) => l.includes(`"${scriptName}"`));
              codeHits.push({
                file: file.path,
                line: sLine >= 0 ? sLine + 1 : 1,
                snippet: `scripts.${scriptName}: "${scriptCmd}"`,
              });
            }
          }
          deps.push({
            name,
            version,
            rawSpec,
            ecosystem: "npm",
            manifestFile: file.path,
            line: lineIdx >= 0 ? lineIdx + 1 : 1,
            usedInFiles: codeHits,
          });
        }
      } catch {
        // ignore malformed package.json
      }
    } else if (base === "requirements.txt") {
      lines.forEach((rawLine, idx) => {
        const line = rawLine.split("#")[0].trim();
        const match = line.match(/^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][A-Za-z0-9._-]*)/);
        if (match) {
          const name = match[1];
          const version = match[2];
          deps.push({
            name,
            version,
            rawSpec: line,
            ecosystem: "PyPI",
            manifestFile: file.path,
            line: idx + 1,
            usedInFiles: findPackageUsage(name, codeFiles),
          });
        }
      });
    } else if (base === "Cargo.toml") {
      lines.forEach((rawLine, idx) => {
        const match = rawLine.trim().match(/^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"/);
        if (match && !["name", "version", "edition", "authors", "license", "description"].includes(match[1])) {
          deps.push({
            name: match[1],
            version: cleanVersion(match[2]),
            rawSpec: match[2],
            ecosystem: "crates.io",
            manifestFile: file.path,
            line: idx + 1,
            usedInFiles: findPackageUsage(match[1].replace(/-/g, "_"), codeFiles),
          });
        }
      });
    } else if (base === "go.mod") {
      lines.forEach((rawLine, idx) => {
        const match = rawLine.trim().match(/^([a-zA-Z0-9.\-_/]+)\s+v([0-9][^\s]*)/);
        if (match) {
          const shortName = match[1].split("/").pop() || match[1];
          deps.push({
            name: match[1],
            version: match[2],
            rawSpec: `v${match[2]}`,
            ecosystem: "Go",
            manifestFile: file.path,
            line: idx + 1,
            usedInFiles: findPackageUsage(shortName, codeFiles),
          });
        }
      });
    }
  }

  return deps;
}

function findPackageUsage(pkgName: string, codeFiles: RepoFile[]): Array<{ file: string; line: number; snippet: string }> {
  const hits: Array<{ file: string; line: number; snippet: string }> = [];
  const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const normalizedPy = pkgName.replace(/-/g, "_").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`(?:from\\s+['"\`]?${escaped}|require\\(['"\`]${escaped}|import\\s+.*${normalizedPy}|use\\s+${normalizedPy})`, "i");

  for (const file of codeFiles) {
    const lines = file.content.split("\n");
    for (let i = 0; i < lines.length; i++) {
      if (pattern.test(lines[i])) {
        hits.push({ file: file.path, line: i + 1, snippet: lines[i].trim() });
        if (hits.length >= 8) return hits;
      }
    }
  }
  return hits;
}

interface ApiRule {
  vendor: string;
  category: string;
  officialUrl: string;
  regex: RegExp;
}

const API_RULES: ApiRule[] = [
  {
    vendor: "Stripe",
    category: "Payment Gateway",
    officialUrl: "https://docs.stripe.com/changelog",
    regex: /(?:api\.stripe\.com|stripe\.charges|\/v1\/charges|stripe\.paymentIntents|from\s+['"]stripe['"]|import\s+stripe)/i,
  },
  {
    vendor: "OpenAI",
    category: "AI API",
    officialUrl: "https://platform.openai.com/docs/deprecations",
    regex: /(?:api\.openai\.com|from\s+['"]openai['"]|import\s+openai|openai\.chat\.completions|openai\.completions)/i,
  },
  {
    vendor: "Anthropic",
    category: "AI API",
    officialUrl: "https://docs.anthropic.com/en/docs/about-claude/model-deprecations",
    regex: /(?:api\.anthropic\.com|@anthropic-ai\/sdk|import\s+anthropic|anthropic\.messages)/i,
  },
  {
    vendor: "Crustdata",
    category: "Live B2B Data API",
    officialUrl: "https://docs.crustdata.com/docs/changelog",
    regex: /(?:api\.crustdata\.com|crustdata)/i,
  },
  {
    vendor: "Google Gemini",
    category: "AI API",
    officialUrl: "https://ai.google.dev/gemini-api/docs/deprecations",
    regex: /(?:generativelanguage\.googleapis\.com|@google\/generative-ai|google\.generativeai|@google\/genai)/i,
  },
  {
    vendor: "Twilio",
    category: "Communications API",
    officialUrl: "https://www.twilio.com/docs/changelog",
    regex: /(?:api\.twilio\.com|from\s+['"]twilio['"]|import\s+twilio)/i,
  },
  {
    vendor: "GitHub API",
    category: "Developer Platform",
    officialUrl: "https://github.blog/changelog/",
    regex: /(?:api\.github\.com|@octokit\/)/i,
  },
];

export function detectExternalApis(files: RepoFile[]): DetectedApiUsage[] {
  const byVendor = new Map<string, DetectedApiUsage>();

  const addHit = (vendor: string, category: string, officialUrl: string, endpoint: string | null, file: RepoFile, lines: string[], i: number) => {
    let entry = byVendor.get(vendor);
    if (!entry) {
      entry = { vendor, category, endpoints: [], officialUrl, matches: [] };
      byVendor.set(vendor, entry);
    }
    if (endpoint && !entry.endpoints.includes(endpoint)) {
      entry.endpoints.push(endpoint);
    }
    if (entry.matches.length < 10 && !entry.matches.some((m) => m.file === file.path && m.line === i + 1)) {
      entry.matches.push({
        file: file.path,
        line: i + 1,
        snippet: lines[i].trim(),
        context: getContextWindow(lines, i),
      });
    }
  };

  // Catch ANY third-party HTTP(S) API URL present in code (not just hardcoded vendors)
  const ANY_HTTP_URL = /https?:\/\/([a-z0-9.-]+\.[a-z]{2,})(\/[^\s'"`)}\]]*)?/gi;
  const IGNORE_HOSTS = new Set([
    "localhost",
    "127.0.0.1",
    "example.com",
    "schema.org",
    "w3.org",
    "osv.dev",
    "github.com",
    "githubusercontent.com",
    "npmjs.org",
    "pypi.org",
    "mozilla.org",
    "shields.io",
    "cdn.tailwindcss.com",
  ]);

  for (const file of files.filter((f) => f.kind === "code" || f.kind === "doc")) {
    const lines = file.content.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      let matchedKnown = false;
      for (const rule of API_RULES) {
        if (!rule.regex.test(line)) continue;
        matchedKnown = true;
        const endpointMatch = line.match(/https?:\/\/[^\s'"`]+|\/v\d+\/[a-zA-Z0-9/_-]+/);
        addHit(rule.vendor, rule.category, rule.officialUrl, endpointMatch ? endpointMatch[0] : null, file, lines, i);
      }

      if (!matchedKnown && file.kind === "code") {
        ANY_HTTP_URL.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = ANY_HTTP_URL.exec(line)) !== null) {
          const host = m[1].toLowerCase();
          const rootParts = host.split(".");
          const rootDomain = rootParts.slice(-2).join(".");
          if (IGNORE_HOSTS.has(rootDomain) || IGNORE_HOSTS.has(host)) continue;
          const vendorRaw = rootParts[rootParts.length - 2] || host;
          const vendorName = vendorRaw.charAt(0).toUpperCase() + vendorRaw.slice(1);
          addHit(vendorName, "External Third-Party API", `https://${rootDomain}/docs`, m[0], file, lines, i);
        }
      }
    }
  }

  return Array.from(byVendor.values());
}

const MODEL_REGEX =
  /\b(gpt-3\.5-turbo(?:-[a-z0-9-]+)?|gpt-4(?:-[a-z0-9-]+)?|gpt-4o(?:-[a-z0-9-]+)?|o1(?:-[a-z0-9-]+)?|text-embedding-ada-002|claude-2(?:\.\d)?|claude-instant-[a-z0-9.-]+|claude-3(?:-[a-z0-9.-]+)+|gemini-1\.0-pro|gemini-1\.5-(?:pro|flash)(?:-[a-z0-9-]+)?|gemini-pro|llama-3(?:\.1)?-70b(?:-[a-z0-9-]+)?|mixtral-8x7b(?:-[a-z0-9-]+)?)\b/gi;

function inferProvider(modelId: string): DetectedModelUsage["provider"] {
  const m = modelId.toLowerCase();
  if (m.startsWith("gpt-") || m.startsWith("o1") || m.startsWith("text-embedding-")) return "OpenAI";
  if (m.startsWith("claude-")) return "Anthropic";
  if (m.startsWith("gemini-")) return "Google";
  if (m.startsWith("llama-") || m.startsWith("mixtral-")) return "Meta/Groq";
  return "Other";
}

export function detectAiModels(files: RepoFile[]): DetectedModelUsage[] {
  const byModel = new Map<string, DetectedModelUsage>();

  for (const file of files) {
    const lines = file.content.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      MODEL_REGEX.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = MODEL_REGEX.exec(line)) !== null) {
        const modelId = m[1];
        let entry = byModel.get(modelId);
        if (!entry) {
          entry = { provider: inferProvider(modelId), modelId, matches: [] };
          byModel.set(modelId, entry);
        }
        if (entry.matches.length < 10) {
          entry.matches.push({
            file: file.path,
            line: i + 1,
            snippet: line.trim(),
            context: getContextWindow(lines, i),
          });
        }
      }
    }
  }

  return Array.from(byModel.values());
}

const SECRET_RULES: Array<{ kind: string; regex: RegExp; envVar: string }> = [
  { kind: "OpenAI API Key", regex: /sk-(?:proj-)?[A-Za-z0-9_-]{20,}/, envVar: "OPENAI_API_KEY" },
  { kind: "Anthropic API Key", regex: /sk-ant-[A-Za-z0-9_-]{20,}/, envVar: "ANTHROPIC_API_KEY" },
  { kind: "Stripe Live Secret Key", regex: /sk_live_[A-Za-z0-9]{16,}/, envVar: "STRIPE_SECRET_KEY" },
  { kind: "GitHub Personal Access Token", regex: /ghp_[A-Za-z0-9]{20,}/, envVar: "GITHUB_TOKEN" },
  { kind: "AWS Access Key ID", regex: /AKIA[0-9A-Z]{16}/, envVar: "AWS_ACCESS_KEY_ID" },
];

export function detectHardcodedSecrets(files: RepoFile[]): DetectedSecret[] {
  const secrets: DetectedSecret[] = [];
  for (const file of files.filter((f) => f.kind === "code")) {
    const lines = file.content.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const rule of SECRET_RULES) {
        const m = line.match(rule.regex);
        if (m) {
          const token = m[0];
          const masked = `${token.slice(0, 7)}...${token.slice(-4)}`;
          secrets.push({
            kind: rule.kind,
            file: file.path,
            line: i + 1,
            redactedSnippet: line.trim().replace(token, masked),
            envVarSuggestion: rule.envVar,
          });
        }
      }
    }
  }
  return secrets;
}

/**
 * Cheap pre-check used when choosing which files to scan: does this file mention
 * anything the detectors care about (a known vendor API, an AI model id, or a
 * hardcoded key)? Files that do are scanned before everything else.
 */
const MODEL_TEST = new RegExp(MODEL_REGEX.source, "i");
export function hasScanSignal(content: string): boolean {
  if (MODEL_TEST.test(content)) return true;
  if (API_RULES.some((rule) => rule.regex.test(content))) return true;
  return SECRET_RULES.some((rule) => rule.regex.test(content));
}
