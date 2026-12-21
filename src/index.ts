import { Hono } from "hono";
import { cors } from "hono/cors";
import {
  analyzeAiModels,
  analyzeApiChanges,
  detectStandaloneStaleDocs,
  generateAiFileRewrite,
  reviewPatchRippleImpact,
} from "./analyzer";
import { crawlOfficialChangelogs } from "./crawler";
import { detectAiModels, detectDependencies, detectExternalApis, detectHardcodedSecrets } from "./detector";
import { sendAutomaticCategoryEmails, sendBreaklineEmailAlert } from "./email";
import {
  createFixPullRequest,
  fetchRepoFiles,
  fetchRepoFilesDetailed,
  getChangedFilesSince,
  getRepoMeta,
  getSingleFile,
  listUserRepos,
  verifyGitHubToken,
} from "./github";
import { type JobTrigger, deleteJobs, failedJob, listJobs, newJobId, recordJob, scanJobFromReport } from "./history";
import { extractTrackedPaths, generateBreaklineMd, parseBreaklineMd } from "./manifest";
import { buildSecretFindings, scanDependenciesWithOsv } from "./security";
import type { Env, Finding, ScanReport } from "./types";

const app = new Hono<{ Bindings: Env }>();

app.use("/api/*", cors());

function resolveGitHubToken(c: { req: { header: (name: string) => string | undefined }; env: Env }): string | undefined {
  return c.req.header("X-GitHub-Token")?.trim() || c.env.GITHUB_TOKEN?.trim() || undefined;
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Multi-tenant user scoping: resolves the authenticated GitHub username from the PAT
 * (cached by SHA-256 token hash in KV for 10m; raw token is never stored).
 * Unauthenticated public scans are isolated under "public".
 */
async function resolveUserIdentity(
  token: string | undefined,
  env: Env
): Promise<{ login: string; email: string | null }> {
  if (!token) return { login: "public", email: env.ALERT_TO_EMAIL || null };
  const hash = (await sha256Hex(token)).slice(0, 24);
  const cacheKey = `auth:id:${hash}`;
  const cached = (await env.BREAKLINE_KV.get(cacheKey, "json").catch(() => null)) as {
    login?: string;
    email?: string | null;
  } | null;
  if (cached?.login) return { login: cached.login, email: cached.email ?? null };

  try {
    const user = await verifyGitHubToken(token);
    const id = { login: user.login.toLowerCase(), email: user.email || null };
    await env.BREAKLINE_KV.put(cacheKey, JSON.stringify(id), { expirationTtl: 600 }).catch(() => {});
    return id;
  } catch {
    return { login: "public", email: env.ALERT_TO_EMAIL || null };
  }
}

async function resolveUserScope(token: string | undefined, env: Env): Promise<string> {
  const id = await resolveUserIdentity(token, env);
  return id.login;
}

const kRepos = (user: string) => `u:${user}:repos`;
const kScan = (user: string, repo: string) => `u:${user}:scan:${repo.toLowerCase()}`;
const kManifest = (user: string, repo: string) => `u:${user}:manifest:${repo.toLowerCase()}`;
const kSched = (user: string, repo: string) => `u:${user}:schedule:${repo.toLowerCase()}`;
const kPrDedupe = (user: string, repo: string, id: string) => `u:${user}:dedupe:pr:${repo.toLowerCase()}:${id}`;
const kEmailDedupe = (user: string, repo: string, id: string) => `u:${user}:dedupe:email:${repo.toLowerCase()}:${id}`;

function normalizeRepo(input: string): string {
  const cleaned = input.trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/, "").replace(/\/+$/, "");
  const parts = cleaned.split("/");
  if (parts.length < 2) throw new Error('Invalid repo format. Use "owner/repo" or a full GitHub URL.');
  return `${parts[0]}/${parts[1]}`;
}

function applyFilePatch(content: string, finding: Finding): string {
  const { actionType, originalLine, replacementLine } = finding.fixPlan;

  if (actionType === "remove_unused_dep" && finding.cveDetails) {
    const pkg = finding.cveDetails.packageName;
    if (finding.fixPlan.targetFile?.endsWith("package.json")) {
      try {
        const parsed = JSON.parse(content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        if (parsed.dependencies && pkg in parsed.dependencies) delete parsed.dependencies[pkg];
        if (parsed.devDependencies && pkg in parsed.devDependencies) delete parsed.devDependencies[pkg];
        return JSON.stringify(parsed, null, 2) + "\n";
      } catch {
        // fallback line removal
      }
    }
    return content
      .split("\n")
      .filter((l) => !l.includes(pkg))
      .join("\n");
  }

  if (actionType === "upgrade_dep" && finding.cveDetails?.fixedVersion) {
    const pkg = finding.cveDetails.packageName;
    const cur = finding.cveDetails.currentVersion;
    const fix = finding.cveDetails.fixedVersion;
    return content
      .split("\n")
      .map((l) => (l.includes(pkg) && l.includes(cur) ? l.replace(cur, fix) : l))
      .join("\n");
  }

  if (actionType === "swap_model" && finding.modelReplacement) {
    return content.replaceAll(finding.modelReplacement.currentModel, finding.modelReplacement.dropInModel);
  }

  if (actionType === "replace_secret") {
    return content.replace(
      /(["'])(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\1/g,
      "process.env.API_KEY"
    );
  }

  if (originalLine && replacementLine !== undefined && content.includes(originalLine)) {
    return content.replace(originalLine, replacementLine);
  }

  return content;
}

async function runRepositoryScan(params: {
  userScope: string;
  repo: string;
  env: Env;
  ghToken?: string;
  forceFullScan?: boolean;
  alertEmail?: string;
}): Promise<ScanReport> {
  const start = Date.now();
  const { userScope, repo, env, ghToken, forceFullScan, alertEmail } = params;
  const steps: string[] = [];

  const meta = await getRepoMeta(repo, ghToken);
  const branch = meta.default_branch;
  const headSha = meta.headSha;
  steps.push(`Connected to ${repo}@${branch} (${headSha.slice(0, 7)}) as @${userScope}`);

  // Read internally maintained BREAKLINE.md from KV (never pollutes user's repo!)
  const existingManifestContent = forceFullScan
    ? null
    : await env.BREAKLINE_KV.get(kManifest(userScope, repo)).catch(() => null);
  const parsedManifest = existingManifestContent ? parseBreaklineMd(existingManifestContent) : null;

  let scanMode: ScanReport["scanMode"] = "bootstrap_full";
  let files;

  if (parsedManifest && parsedManifest.lastScannedSha) {
    scanMode = "incremental_manifest";
    const trackedPaths = extractTrackedPaths(parsedManifest);
    const changedSince = await getChangedFilesSince(repo, parsedManifest.lastScannedSha, headSha, ghToken);
    const combinedPaths = Array.from(new Set([...trackedPaths, ...changedSince]));
    const loaded = await fetchRepoFilesDetailed(repo, branch, ghToken, combinedPaths);
    files = loaded.files;
    steps.push(
      `Loaded internal BREAKLINE.md from Agent Memory — incremental fast scan on ${files.length} file(s): tracked/changed files plus every manifest${loaded.stats.truncated ? " (capped)" : ""}`
    );
  } else {
    const loaded = await fetchRepoFilesDetailed(repo, branch, ghToken);
    files = loaded.files;
    const how = loaded.stats.source === "archive" ? "downloaded the repo in one archive" : "fetched files one by one";
    steps.push(
      `First scan — ${how}, ${loaded.stats.candidates} scannable file(s); reading ${files.length} (${loaded.stats.signalFiles} mention a known vendor, model or key${loaded.stats.truncated ? "; capped" : ""}) & saved internal BREAKLINE.md`
    );
  }

  const deps = detectDependencies(files);
  const secrets = detectHardcodedSecrets(files);
  const apis = detectExternalApis(files);
  const models = detectAiModels(files);
  steps.push(`Detected ${deps.length} dependencies, ${apis.length} external APIs, ${models.length} AI models`);

  const [cveFindings, crawled] = await Promise.all([
    scanDependenciesWithOsv(deps, files),
    crawlOfficialChangelogs(apis, env, ghToken),
  ]);
  const secretFindings = buildSecretFindings(secrets);
  steps.push(`OSV.dev scanned ${deps.length} packages -> ${cveFindings.length} CVE(s); crawled ${crawled.length} official changelog source(s)`);

  const modelFindings = analyzeAiModels(models, files);
  const apiResult = await analyzeApiChanges({ apis, crawled, files, env });
  const coreFindings: Finding[] = [...secretFindings, ...cveFindings, ...modelFindings, ...apiResult.findings];
  const staleDocFindings = detectStandaloneStaleDocs(coreFindings, files);

  const allFindings = [...coreFindings, ...staleDocFindings];
  const severityOrder: Record<Finding["severity"], number> = { P0: 0, P1: 1, P2: 2, SKIP: 3 };
  allFindings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  for (const f of allFindings) {
    const prRecord = await env.BREAKLINE_KV.get(kPrDedupe(userScope, repo, f.id), "json").catch(() => null);
    if (prRecord && typeof prRecord === "object" && "prUrl" in prRecord) {
      const pr = prRecord as { prUrl: string; prNumber?: number };
      f.actions.prUrl = pr.prUrl;
      f.actions.prNumber = pr.prNumber;
    }
    const emailSent = await env.BREAKLINE_KV.get(kEmailDedupe(userScope, repo, f.id)).catch(() => null);
    if (emailSent) f.actions.emailSentAt = emailSent;
  }

  const breaklineMdPreview = generateBreaklineMd({
    repo,
    branch,
    headSha,
    apis,
    models,
    findings: allFindings,
  });

  // Always persist updated BREAKLINE.md internally in KV for this user + repo
  await env.BREAKLINE_KV.put(kManifest(userScope, repo), breaklineMdPreview);
  const breaklineMdPrUrl = undefined;

  const p0Count = allFindings.filter((f) => f.severity === "P0").length;
  const p1Count = allFindings.filter((f) => f.severity === "P1").length;
  const p2Count = allFindings.filter((f) => f.severity === "P2").length;
  const totalEval = apiResult.totalChangesEvaluated + allFindings.length;
  const noisePct = totalEval > 0 ? Math.round((apiResult.noiseSkipped / totalEval) * 100) : 0;

  const modelSavings = modelFindings
    .map((f) => f.modelReplacement?.estimatedCostSavingsPct || 0)
    .filter((n) => n > 0);
  const avgModelSavings = modelSavings.length ? Math.round(modelSavings.reduce((a, b) => a + b, 0) / modelSavings.length) : 0;

  const detectedStack: ScanReport["detectedStack"] = [
    ...apis.map((a) => {
      const hit = allFindings.find((f) => f.category === "api_breaking" && f.vendor === a.vendor);
      return {
        name: a.vendor,
        kind: "api" as const,
        status: (hit ? (hit.severity === "P0" ? "critical" : "warning") : "healthy") as "healthy" | "warning" | "critical",
        officialUrl: a.officialUrl,
      };
    }),
    ...models.map((m) => {
      const hit = modelFindings.find((f) => f.modelReplacement?.currentModel === m.modelId);
      return {
        name: m.modelId,
        kind: "ai_model" as const,
        status: (hit ? (hit.severity === "P0" ? "critical" : "warning") : "healthy") as "healthy" | "warning" | "critical",
        officialUrl: hit?.officialUrl,
      };
    }),
    ...deps.slice(0, 12).map((d) => {
      const hit = cveFindings.find((f) => f.cveDetails?.packageName === d.name);
      return {
        name: d.name,
        kind: "package" as const,
        version: d.version,
        status: (hit ? (hit.severity === "P0" ? "critical" : "warning") : "healthy") as "healthy" | "warning" | "critical",
        officialUrl: hit?.officialUrl,
      };
    }),
  ];

  steps.push(`Prioritized ${p0Count} P0, ${p1Count} P1, ${p2Count} P2 issues via ${apiResult.aiModelUsed}`);

  const savedSched = (await env.BREAKLINE_KV.get(kSched(userScope, repo), "json").catch(() => null)) as {
    intervalHours?: number;
    autoPrOnCron?: boolean;
    alertEmail?: string;
  } | null;
  const scheduleHours = savedSched?.intervalHours ?? 6;
  const autoPrOnCron = savedSched?.autoPrOnCron ?? true;
  const resolvedAlertEmail = alertEmail?.trim() || savedSched?.alertEmail || env.ALERT_TO_EMAIL;

  const report: ScanReport = {
    scanId: `scan-${Date.now().toString(36)}`,
    repo,
    branch,
    headSha,
    scanMode,
    hasBreaklineMd: Boolean(parsedManifest),
    breaklineMdPreview,
    breaklineMdPrUrl,
    aiModelUsed: apiResult.aiModelUsed,
    crawlSources: crawled.map((c) => ({ vendor: c.vendor, method: c.sourceMethod, url: c.officialUrl })),
    scheduleHours,
    autoPrOnCron,
    autoEmailLogs: [],
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - start,
    steps,
    summary: {
      dependenciesDetected: deps.length,
      apisDetected: apis.length,
      modelsDetected: models.length,
      totalChangesEvaluated: totalEval,
      noiseSkipped: apiResult.noiseSkipped,
      noiseSkippedPct: noisePct,
      p0Count,
      p1Count,
      p2Count,
      cveCount: cveFindings.length,
      estimatedModelSavingsPct: avgModelSavings,
      prsCreated: allFindings.filter((f) => Boolean(f.actions.prUrl)).length,
      emailsSent: 0,
    },
    detectedStack,
    findings: allFindings,
  };

  // 1. Automatically raise deduplicated Fix PRs for safe P0/P1 issues when autoPrOnCron is enabled & PAT is present
  if (autoPrOnCron && ghToken) {
    const candidates = allFindings
      .filter((f) => (f.severity === "P0" || f.severity === "P1") && f.fixPlan.safeForAutoPr && !f.actions.prUrl && f.fixPlan.targetFile)
      .slice(0, 2);

    for (const finding of candidates) {
      try {
        const targetFile = finding.fixPlan.targetFile!;
        const currentFile = await getSingleFile(repo, targetFile, branch, ghToken);
        if (!currentFile) continue;
        const patchedContent = applyFilePatch(currentFile.content, finding);
        if (patchedContent === currentFile.content) continue;

        const audit = await reviewPatchRippleImpact({ env, finding, repoFiles: files });
        finding.actions.aiImpactAudit = audit;
        const openAsDraft = audit.verdict === "BLOCK_AUTO_PR";

        const pr = await createFixPullRequest({
          repo,
          baseBranch: branch,
          token: ghToken,
          branchName: `breakline/auto-${finding.id}`,
          commitMessage: `fix(breakline): ${finding.title.slice(0, 64)}`,
          prTitle: `[Breakline ${openAsDraft ? "Draft" : "Auto-PR"} ${finding.severity}] ${finding.title}`,
          draft: openAsDraft,
          prBody: `## Automatic Fix by Breakline\n\n- **Severity:** \`${finding.severity}\`\n- **Reason:** ${finding.reason}\n- **Official Source:** ${finding.officialUrl}\n- **AI Cross-File Audit (${audit.modelUsed}):** \`${audit.verdict}\` — ${audit.summary}\n\n\`\`\`diff\n${finding.fixPlan.diffPreview}\n\`\`\``,
          files: [{ path: targetFile, content: patchedContent }],
        });

        finding.actions.prUrl = pr.prUrl;
        finding.actions.prNumber = pr.prNumber;
        await env.BREAKLINE_KV.put(kPrDedupe(userScope, repo, finding.id), JSON.stringify(pr));
      } catch {
        // skip if PAT lacks write access on a third-party public repo
      }
    }
    report.summary.prsCreated = allFindings.filter((f) => Boolean(f.actions.prUrl)).length;
    const autoCount = candidates.filter((f) => Boolean(f.actions.prUrl)).length;
    if (autoCount > 0) {
      steps.push(`Automatically raised ${autoCount} verified Fix PR(s) with AI Cross-File Audit`);
    }
  }

  // 2. Automatically send 1 separate email per issue category (Security, API Changes, AI Models) — including live PR links!
  if (allFindings.length > 0) {
    const emailLogs = await sendAutomaticCategoryEmails({
      env,
      report,
      toEmail: resolvedAlertEmail,
    });
    report.autoEmailLogs = emailLogs;
    const deliveredCount = emailLogs.filter((e) => e.delivered).length;
    report.summary.emailsSent = deliveredCount;
    if (deliveredCount > 0) {
      steps.push(
        `Auto-emailed ${deliveredCount} separate report(s) (${emailLogs.filter((e) => e.delivered).map((e) => e.label).join(", ")}) to ${emailLogs[0].to}`
      );
    } else if (emailLogs.length > 0) {
      steps.push(`Prepared ${emailLogs.length} category email(s) for ${emailLogs[0].to} (${emailLogs[0].error || "unverified destination"})`);
    }
  }

  // Persist strictly inside this user's isolated namespace
  await env.BREAKLINE_KV.put(kScan(userScope, repo), JSON.stringify(report));
  const connected = ((await env.BREAKLINE_KV.get(kRepos(userScope), "json").catch(() => null)) as string[] | null) || [];
  if (!connected.some((r) => r.toLowerCase() === repo.toLowerCase())) {
    connected.unshift(repo);
    await env.BREAKLINE_KV.put(kRepos(userScope), JSON.stringify(connected.slice(0, 25)));
  }

  return report;
}

// 1. Verify GitHub PAT
app.post("/api/auth/verify", async (c) => {
  const token = resolveGitHubToken(c);
  if (!token) {
    return c.json({ ok: false, error: "No GitHub PAT provided." }, 401);
  }
  try {
    const user = await verifyGitHubToken(token);
    return c.json({ ok: true, user, usingServerSecret: !c.req.header("X-GitHub-Token") });
  } catch (err) {
    return c.json({ ok: false, error: err instanceof Error ? err.message : "Auth failed" }, 401);
  }
});

// 2. Check server status
app.get("/api/auth/status", async (c) => {
  return c.json({
    hasServerToken: Boolean(c.env.GITHUB_TOKEN),
    hasCrustdataKey: Boolean(c.env.CRUSTDATA_API_KEY),
    hasEmailBinding: Boolean(c.env.SEND_EMAIL || c.env.RESEND_API_KEY),
    aiModel: "@cf/openai/gpt-oss-120b",
  });
});

// 3. List ONLY this user's GitHub repos + ONLY this user's connected repos
app.get("/api/repos", async (c) => {
  const token = resolveGitHubToken(c);
  const userScope = await resolveUserScope(token, c.env);

  const connected = ((await c.env.BREAKLINE_KV.get(kRepos(userScope), "json").catch(() => null)) as string[] | null) || [];

  const connectedSummaries = await Promise.all(
    connected.map(async (repo) => {
      const scan = (await c.env.BREAKLINE_KV.get(kScan(userScope, repo), "json").catch(() => null)) as ScanReport | null;
      return {
        repo,
        p0Count: scan?.summary.p0Count || 0,
        p1Count: scan?.summary.p1Count || 0,
        p2Count: scan?.summary.p2Count || 0,
        prsCreated: scan?.summary.prsCreated || 0,
        scheduleHours: scan?.scheduleHours ?? null,
        hasBreaklineMd: scan?.hasBreaklineMd || false,
        scannedAt: scan?.scannedAt || null,
      };
    })
  );

  if (!token) {
    return c.json({ userScope, repos: [], connected: connectedSummaries });
  }

  try {
    const repos = await listUserRepos(token);
    return c.json({ userScope, repos, connected: connectedSummaries });
  } catch (err) {
    return c.json({ userScope, repos: [], connected: connectedSummaries, error: err instanceof Error ? err.message : "Failed" });
  }
});

// 3b. Configure selected repos & per-repo cron interval + auto-PR + email (scoped to user)
app.post("/api/repos/configure", async (c) => {
  try {
    const token = resolveGitHubToken(c);
    const userScope = await resolveUserScope(token, c.env);
    const body = (await c.req.json()) as {
      repos?: string[];
      repo?: string;
      intervalHours?: number;
      autoPrOnCron?: boolean;
      alertEmail?: string;
    };
    const interval = typeof body.intervalHours === "number" ? body.intervalHours : 6;
    const autoPrOnCron = typeof body.autoPrOnCron === "boolean" ? body.autoPrOnCron : true;
    const alertEmail = body.alertEmail?.trim() || undefined;
    const connected = ((await c.env.BREAKLINE_KV.get(kRepos(userScope), "json").catch(() => null)) as string[] | null) || [];

    if (body.repos && Array.isArray(body.repos)) {
      const normalized = body.repos.map((r) => normalizeRepo(r));
      const merged = Array.from(new Set([...normalized, ...connected])).slice(0, 25);
      await c.env.BREAKLINE_KV.put(kRepos(userScope), JSON.stringify(merged));
      for (const r of normalized) {
        await c.env.BREAKLINE_KV.put(
          kSched(userScope, r),
          JSON.stringify({ repo: r, intervalHours: interval, autoPrOnCron, alertEmail })
        );
      }
      return c.json({ ok: true, userScope, connected: merged, intervalHours: interval, autoPrOnCron, alertEmail });
    }

    if (body.repo) {
      const r = normalizeRepo(body.repo);
      const prev = (await c.env.BREAKLINE_KV.get(kSched(userScope, r), "json").catch(() => null)) as {
        intervalHours?: number;
        autoPrOnCron?: boolean;
        alertEmail?: string;
        lastRunAt?: string;
      } | null;
      const next = {
        repo: r,
        intervalHours: typeof body.intervalHours === "number" ? body.intervalHours : (prev?.intervalHours ?? 6),
        autoPrOnCron: typeof body.autoPrOnCron === "boolean" ? body.autoPrOnCron : (prev?.autoPrOnCron ?? true),
        alertEmail: alertEmail !== undefined ? alertEmail : prev?.alertEmail,
        lastRunAt: prev?.lastRunAt,
      };
      await c.env.BREAKLINE_KV.put(kSched(userScope, r), JSON.stringify(next));
      const report = (await c.env.BREAKLINE_KV.get(kScan(userScope, r), "json").catch(() => null)) as ScanReport | null;
      if (report) {
        report.scheduleHours = next.intervalHours;
        report.autoPrOnCron = next.autoPrOnCron;
        await c.env.BREAKLINE_KV.put(kScan(userScope, r), JSON.stringify(report));
      }
      return c.json({ ok: true, userScope, ...next });
    }

    return c.json({ error: "Provide repos[] or repo" }, 400);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "Failed to configure repos" }, 400);
  }
});

// 3c. Remove a monitored repo cleanly (scoped to user)
app.delete("/api/repos/:owner/:name", async (c) => {
  const token = resolveGitHubToken(c);
  const userScope = await resolveUserScope(token, c.env);
  const repo = `${c.req.param("owner")}/${c.req.param("name")}`;
  const connected = ((await c.env.BREAKLINE_KV.get(kRepos(userScope), "json").catch(() => null)) as string[] | null) || [];
  const next = connected.filter((r) => r.toLowerCase() !== repo.toLowerCase());
  await c.env.BREAKLINE_KV.put(kRepos(userScope), JSON.stringify(next));
  await c.env.BREAKLINE_KV.delete(kSched(userScope, repo)).catch(() => {});
  await c.env.BREAKLINE_KV.delete(kScan(userScope, repo)).catch(() => {});
  await deleteJobs(c.env, userScope, repo);
  return c.json({ ok: true, userScope, removed: repo, connected: next });
});

// 4. Run 3-task scan (scoped to user; auto-sends separate category emails to user's GitHub email)
app.post("/api/scan", async (c) => {
  try {
    const body = (await c.req.json()) as { repo?: string; forceFullScan?: boolean };
    if (!body.repo) return c.json({ error: "Missing repo" }, 400);
    const repo = normalizeRepo(body.repo);
    const ghToken = resolveGitHubToken(c);
    const identity = await resolveUserIdentity(ghToken, c.env);
    const userScope = identity.login;
    const startedAt = Date.now();
    const prev = (await c.env.BREAKLINE_KV.get(kScan(userScope, repo), "json").catch(() => null)) as ScanReport | null;
    let report: ScanReport;
    try {
      report = await runRepositoryScan({
        userScope,
        repo,
        env: c.env,
        ghToken,
        forceFullScan: body.forceFullScan,
        alertEmail: identity.email || undefined,
      });
    } catch (err) {
      if (prev) await recordJob(c.env, userScope, failedJob({ repo, kind: "scan", trigger: "manual", startedAt, error: err }));
      throw err;
    }
    await recordJob(c.env, userScope, scanJobFromReport({ repo, trigger: "manual", startedAt, prev, report }));
    return c.json(report);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "Scan failed" }, 400);
  }
});

// 5. Load saved scan report (scoped to user)
app.get("/api/scans/:owner/:name", async (c) => {
  const token = resolveGitHubToken(c);
  const userScope = await resolveUserScope(token, c.env);
  const repo = `${c.req.param("owner")}/${c.req.param("name")}`;
  const scan = await c.env.BREAKLINE_KV.get(kScan(userScope, repo), "json");
  if (!scan) return c.json({ error: "No scan found" }, 404);
  return c.json(scan);
});

// 6. Raise real GitHub Fix PR (scoped to user)
app.post("/api/action/pr", async (c) => {
  try {
    const token = resolveGitHubToken(c);
    if (!token) return c.json({ error: "GitHub PAT with 'repo' scope is required to raise a PR." }, 401);
    const userScope = await resolveUserScope(token, c.env);

    const body = (await c.req.json()) as { repo?: string; findingId?: string; allowAiRewrite?: boolean };
    if (!body.repo || !body.findingId) return c.json({ error: "Missing repo or findingId" }, 400);

    const repo = normalizeRepo(body.repo);
    const report = (await c.env.BREAKLINE_KV.get(kScan(userScope, repo), "json")) as ScanReport | null;
    if (!report) return c.json({ error: `No saved scan found for ${repo} under @${userScope}. Click Re-scan first.` }, 404);

    const finding = report.findings.find((f) => f.id === body.findingId);
    if (!finding) return c.json({ error: `Finding ${body.findingId} not found in latest scan.` }, 404);
    const targetFile = (finding.fixPlan.targetFile || finding.codeMatches[0]?.file || finding.staleDocMatches[0]?.file || "").replace(/^\/+/, "");
    if (!targetFile) return c.json({ error: "No target file identified for this finding." }, 400);

    const isDraftRewrite = !finding.fixPlan.safeForAutoPr;
    if (isDraftRewrite && !body.allowAiRewrite) {
      return c.json({ error: finding.fixPlan.skipPrReason || "Finding marked unsafe for automatic PR." }, 400);
    }

    const currentFile = await getSingleFile(repo, targetFile, report.branch, token);
    if (!currentFile) return c.json({ error: `Could not read ${targetFile} from ${repo}` }, 404);

    let patchedContent: string;
    let rewriteModel: string | null = null;

    if (isDraftRewrite) {
      const rw = await generateAiFileRewrite({ env: c.env, finding, targetFile, currentContent: currentFile.content });
      patchedContent = rw.patchedContent;
      rewriteModel = rw.modelUsed;
    } else {
      patchedContent = applyFilePatch(currentFile.content, finding);
      if (patchedContent === currentFile.content) {
        const rw = await generateAiFileRewrite({ env: c.env, finding, targetFile, currentContent: currentFile.content });
        patchedContent = rw.patchedContent;
        rewriteModel = rw.modelUsed;
      }
    }

    const repoFiles = await fetchRepoFiles(repo, report.branch, token);
    const audit = await reviewPatchRippleImpact({ env: c.env, finding, repoFiles });
    finding.actions.aiImpactAudit = audit;

    let openAsDraft = isDraftRewrite;
    if (audit.verdict === "BLOCK_AUTO_PR") {
      openAsDraft = true;
      const fallbackFinding: Finding = {
        ...finding,
        reason: `${finding.reason} Note: AI Cross-File Audit warned: ${audit.summary} — upgrade/fix safely instead of breaking dependent scripts/code.`,
        fixPlan:
          finding.fixPlan.actionType === "remove_unused_dep" && finding.cveDetails?.fixedVersion
            ? {
                ...finding.fixPlan,
                actionType: "upgrade_dep",
                diffPreview: `- ${finding.cveDetails.packageName}@${finding.cveDetails.currentVersion}\n+ ${finding.cveDetails.packageName}@${finding.cveDetails.fixedVersion} (upgraded instead of removed — ${audit.summary})`,
              }
            : finding.fixPlan,
      };
      const upgraded =
        fallbackFinding.fixPlan.actionType === "upgrade_dep"
          ? applyFilePatch(currentFile.content, fallbackFinding)
          : currentFile.content;
      if (upgraded !== currentFile.content) {
        patchedContent = upgraded;
        rewriteModel = "safe-upgrade-fallback";
      } else {
        const rw = await generateAiFileRewrite({ env: c.env, finding: fallbackFinding, targetFile, currentContent: currentFile.content });
        patchedContent = rw.patchedContent;
        rewriteModel = rw.modelUsed;
      }
    }

    // Keep Fix PRs clean — only commit the actual patched file (BREAKLINE.md stays internal in KV)
    const prFiles: Array<{ path: string; content: string }> = [{ path: targetFile, content: patchedContent }];

    const pr = await createFixPullRequest({
      repo,
      baseBranch: report.branch,
      token,
      branchName: `breakline/${finding.id}`,
      commitMessage: `fix(breakline): ${finding.title.slice(0, 68)}`,
      prTitle: `${openAsDraft ? "[Breakline Draft] " : `[Breakline ${finding.severity}] `}${finding.title}`,
      draft: openAsDraft,
      prBody: [
        `## ${openAsDraft ? "AI-Reviewed Draft PR by Breakline (Needs Human Review)" : "Automated Fix by Breakline"}`,
        "",
        `- **Severity:** \`${finding.severity}\``,
        `- **Category:** \`${finding.category}\``,
        `- **Reason:** ${finding.reason}`,
        `- **Official Reference:** ${finding.officialUrl}`,
        ...(rewriteModel ? [`- **Code Rewrite Model:** \`${rewriteModel}\``] : []),
        "",
        "### AI Cross-File Ripple-Effect Audit",
        `- **Verdict:** \`${audit.verdict}\` (via \`${audit.modelUsed}\`)`,
        `- **Files Checked:** ${audit.checkedFiles.map((f) => `\`${f}\``).join(", ")}`,
        `- **Other Impacted Files:** ${audit.affectedOtherFiles.length ? audit.affectedOtherFiles.map((f) => `\`${f}\``).join(", ") : "None detected"}`,
        `- **Analysis:** ${audit.summary}`,
        "",
        "### Diff Preview",
        "```diff",
        finding.fixPlan.diffPreview,
        "```",
      ].join("\n"),
      files: prFiles,
    });

    finding.actions.prUrl = pr.prUrl;
    finding.actions.prNumber = pr.prNumber;
    report.summary.prsCreated = report.findings.filter((f) => Boolean(f.actions.prUrl)).length;

    await c.env.BREAKLINE_KV.put(kPrDedupe(userScope, repo, finding.id), JSON.stringify(pr));
    await c.env.BREAKLINE_KV.put(kScan(userScope, repo), JSON.stringify(report));
    await recordJob(c.env, userScope, {
      id: newJobId(),
      repo,
      kind: "fix_pr",
      trigger: "manual",
      status: "success",
      startedAt: new Date().toISOString(),
      summary: `${body.allowAiRewrite ? "AI draft PR" : "Fix PR"} #${pr.prNumber} opened for ${finding.severity} · ${finding.title}`,
      prs: [{ prUrl: pr.prUrl, prNumber: pr.prNumber, title: finding.title }],
    });

    return c.json({ ok: true, prUrl: pr.prUrl, prNumber: pr.prNumber, audit });
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "Failed to raise PR" }, 400);
  }
});

// 7. Raise real GitHub PR to add/update BREAKLINE.md manifest
app.post("/api/action/breakline-md", async (c) => {
  try {
    const token = resolveGitHubToken(c);
    if (!token) return c.json({ error: "GitHub PAT with 'repo' scope is required." }, 401);
    const userScope = await resolveUserScope(token, c.env);

    const body = (await c.req.json()) as { repo?: string };
    if (!body.repo) return c.json({ error: "Missing repo" }, 400);

    const repo = normalizeRepo(body.repo);
    const report = (await c.env.BREAKLINE_KV.get(kScan(userScope, repo), "json")) as ScanReport | null;
    if (!report) return c.json({ error: "Run a scan first." }, 404);

    const pr = await createFixPullRequest({
      repo,
      baseBranch: report.branch,
      token,
      branchName: `breakline/manifest-${Date.now().toString().slice(-4)}`,
      commitMessage: "chore(breakline): add/update BREAKLINE.md dependency & model manifest",
      prTitle: "[Breakline] Add/Update BREAKLINE.md for incremental scanning",
      prBody:
        "Adds `BREAKLINE.md` at the repository root tracking all dependent external APIs, AI models, and OSV.dev CVE status. Subsequent Breakline runs read this file directly instead of scanning the entire codebase.",
      files: [{ path: "BREAKLINE.md", content: report.breaklineMdPreview }],
    });

    report.breaklineMdPrUrl = pr.prUrl;
    await c.env.BREAKLINE_KV.put(kScan(userScope, repo), JSON.stringify(report));

    return c.json({ ok: true, prUrl: pr.prUrl, prNumber: pr.prNumber });
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "Failed to raise BREAKLINE.md PR" }, 400);
  }
});

// 8. Send Cloudflare Email Alert
app.post("/api/action/email", async (c) => {
  try {
    const token = resolveGitHubToken(c);
    const userScope = await resolveUserScope(token, c.env);
    const body = (await c.req.json()) as { repo?: string; findingId?: string; toEmail?: string };
    if (!body.repo) return c.json({ error: "Missing repo" }, 400);

    const repo = normalizeRepo(body.repo);
    const report = (await c.env.BREAKLINE_KV.get(kScan(userScope, repo), "json")) as ScanReport | null;
    if (!report) return c.json({ error: "Run a scan first." }, 404);

    const finding = body.findingId ? report.findings.find((f) => f.id === body.findingId) : undefined;
    const result = await sendBreaklineEmailAlert({ env: c.env, report, finding, toEmail: body.toEmail });

    const now = new Date().toISOString();
    if (finding) {
      finding.actions.emailSentAt = now;
      await c.env.BREAKLINE_KV.put(kEmailDedupe(userScope, repo, finding.id), now);
    }
    report.summary.emailsSent = report.findings.filter((f) => Boolean(f.actions.emailSentAt)).length + (finding ? 0 : 1);
    await c.env.BREAKLINE_KV.put(kScan(userScope, repo), JSON.stringify(report));

    return c.json({ ok: true, ...result });
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "Email failed" }, 400);
  }
});

async function runCronAutopilotForRepo(params: {
  userScope: string;
  repo: string;
  env: Env;
  token?: string;
  autoPrOnCron: boolean;
  trigger: JobTrigger;
}): Promise<{ report: ScanReport; autoPrsCreated: Array<{ findingId: string; prUrl: string; prNumber: number }> }> {
  const { userScope, repo, env, token, autoPrOnCron, trigger } = params;
  const startedAt = Date.now();
  const prev = (await env.BREAKLINE_KV.get(kScan(userScope, repo), "json").catch(() => null)) as ScanReport | null;
  let report: ScanReport;
  try {
    report = await runRepositoryScan({ userScope, repo, env, ghToken: token });
  } catch (err) {
    await recordJob(env, userScope, failedJob({ repo, kind: "scan", trigger, startedAt, error: err }));
    throw err;
  }
  const autoPrsCreated: Array<{ findingId: string; prUrl: string; prNumber: number }> = [];

  if (autoPrOnCron && token) {
    const candidates = report.findings
      .filter((f) => (f.severity === "P0" || f.severity === "P1") && f.fixPlan.safeForAutoPr && !f.actions.prUrl && f.fixPlan.targetFile)
      .slice(0, 2);

    if (candidates.length > 0) {
      const repoFiles = await fetchRepoFiles(repo, report.branch, token);
      for (const finding of candidates) {
        try {
          const targetFile = finding.fixPlan.targetFile!;
          const currentFile = await getSingleFile(repo, targetFile, report.branch, token);
          if (!currentFile) continue;
          const patchedContent = applyFilePatch(currentFile.content, finding);
          if (patchedContent === currentFile.content) continue;

          const audit = await reviewPatchRippleImpact({ env, finding, repoFiles });
          finding.actions.aiImpactAudit = audit;
          const openAsDraft = audit.verdict === "BLOCK_AUTO_PR";

          const prFiles: Array<{ path: string; content: string }> = [{ path: targetFile, content: patchedContent }];

          const pr = await createFixPullRequest({
            repo,
            baseBranch: report.branch,
            token,
            branchName: `breakline/cron-${finding.id}`,
            commitMessage: `fix(breakline-cron): ${finding.title.slice(0, 62)}`,
            prTitle: `[Breakline ${openAsDraft ? "Draft" : "Auto-PR"} ${finding.severity}] ${finding.title}`,
            draft: openAsDraft,
            prBody: `## Scheduled Autopilot Fix by Breakline\n\n- **Reason:** ${finding.reason}\n- **Official Source:** ${finding.officialUrl}\n- **AI Cross-File Audit (${audit.modelUsed}):** \`${audit.verdict}\` — ${audit.summary}\n\n\`\`\`diff\n${finding.fixPlan.diffPreview}\n\`\`\``,
            files: prFiles,
          });

          finding.actions.prUrl = pr.prUrl;
          finding.actions.prNumber = pr.prNumber;
          autoPrsCreated.push({ findingId: finding.id, prUrl: pr.prUrl, prNumber: pr.prNumber });
          await env.BREAKLINE_KV.put(kPrDedupe(userScope, repo, finding.id), JSON.stringify(pr));
        } catch {
          // continue to next candidate
        }
      }
      report.summary.prsCreated = report.findings.filter((f) => Boolean(f.actions.prUrl)).length;
      await env.BREAKLINE_KV.put(kScan(userScope, repo), JSON.stringify(report));
    }
  }

  // PRs opened by the scan itself and by the extra autopilot pass are both picked up from the report diff.
  await recordJob(env, userScope, scanJobFromReport({ repo, trigger, startedAt, prev, report }));

  return { report, autoPrsCreated };
}

// 9. Trigger Cron Autopilot on demand (scoped to user)
app.post("/api/cron/run-now", async (c) => {
  try {
    const token = resolveGitHubToken(c);
    const userScope = await resolveUserScope(token, c.env);
    const body = (await c.req.json()) as { repo?: string };
    if (!body.repo) return c.json({ error: "Missing repo" }, 400);
    const repo = normalizeRepo(body.repo);
    const sched = (await c.env.BREAKLINE_KV.get(kSched(userScope, repo), "json").catch(() => null)) as {
      autoPrOnCron?: boolean;
    } | null;
    const { report, autoPrsCreated } = await runCronAutopilotForRepo({
      userScope,
      repo,
      env: c.env,
      token,
      autoPrOnCron: sched?.autoPrOnCron ?? true,
      trigger: "autopilot",
    });
    return c.json({ ok: true, report, autoPrsCreated });
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "Cron run failed" }, 400);
  }
});

// 10. Job history for a repo (scoped to user, newest first)
app.get("/api/history/:owner/:name", async (c) => {
  const userScope = await resolveUserScope(resolveGitHubToken(c), c.env);
  const repo = `${c.req.param("owner")}/${c.req.param("name")}`;
  return c.json({ jobs: await listJobs(c.env, userScope, repo) });
});

// Static assets fallback
app.all("*", (c) => c.env.ASSETS.fetch(c.req.raw));

export default {
  fetch: app.fetch,
  async scheduled(_event: ScheduledEvent, env: Env): Promise<void> {
    if (!env.GITHUB_TOKEN) return;
    const userScope = await resolveUserScope(env.GITHUB_TOKEN, env);
    const connected = ((await env.BREAKLINE_KV.get(kRepos(userScope), "json").catch(() => null)) as string[] | null) || [];
    const now = Date.now();
    for (const repo of connected.slice(0, 8)) {
      try {
        const sched = (await env.BREAKLINE_KV.get(kSched(userScope, repo), "json").catch(() => null)) as {
          intervalHours?: number;
          autoPrOnCron?: boolean;
          alertEmail?: string;
          lastRunAt?: string;
        } | null;
        const intervalHours = sched?.intervalHours ?? 6;
        if (intervalHours <= 0) continue;
        const lastMs = sched?.lastRunAt ? Date.parse(sched.lastRunAt) : 0;
        if (now - lastMs < intervalHours * 3600_000) continue;

        const { report } = await runCronAutopilotForRepo({
          userScope,
          repo,
          env,
          token: env.GITHUB_TOKEN,
          autoPrOnCron: sched?.autoPrOnCron ?? true,
          trigger: "schedule",
        });
        await env.BREAKLINE_KV.put(
          kSched(userScope, repo),
          JSON.stringify({
            repo,
            intervalHours,
            autoPrOnCron: sched?.autoPrOnCron ?? true,
            alertEmail: sched?.alertEmail,
            lastRunAt: new Date(now).toISOString(),
          })
        );
        if (report.summary.p0Count > 0) {
          await sendBreaklineEmailAlert({ env, report, toEmail: sched?.alertEmail });
        }
      } catch {
        // continue to next repo
      }
    }
  },
};
