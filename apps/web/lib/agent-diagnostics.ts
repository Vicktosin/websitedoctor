import { z } from "zod";

const relativePath = z.string().max(300);
const pathList = z.array(relativePath).max(50);

export const integrityReportSchema = z.object({
  scannedAt: z.string().datetime({ offset: true }),
  status: z.enum(["complete", "partial", "checksums_unavailable"]),
  durationMs: z.number().int().min(0).max(600_000),
  core: z.object({
    version: z.string().max(40).optional(),
    locale: z.string().max(20).optional(),
    checksumsAvailable: z.boolean(),
    checkedFiles: z.number().int().min(0).max(100_000),
    modified: pathList,
    missing: pathList,
    unknownPhp: pathList,
  }),
  rootUnknownFiles: pathList,
  uploadsPhp: pathList,
  muPlugins: pathList,
  contentRootPhp: pathList,
  suspiciousFiles: z.array(z.object({ path: relativePath, signatures: z.array(z.string().max(60)).max(20) })).max(50),
  htaccess: z.object({
    present: z.boolean(),
    bytes: z.number().int().min(0).optional(),
    sha256: z.string().regex(/^[a-f0-9]{64}$/i).optional(),
    hasWordPressBlock: z.boolean().optional(),
    suspiciousLines: z.array(z.object({ line: z.number().int().min(1), reason: z.string().max(60), text: z.string().max(200) })).max(10).optional(),
  }),
  robotsFile: z.object({ present: z.boolean(), bytes: z.number().int().min(0).optional(), sitemapEntries: z.number().int().min(0).optional() }),
  admins: z.object({
    count: z.number().int().min(0).max(100_000),
    recent: z.array(z.object({ login: z.string().max(60), registeredAt: z.string().datetime({ offset: true }) })).max(20),
  }),
  themeIntegrity: z.array(z.object({
    stylesheet: z.string().max(100),
    version: z.string().max(40),
    status: z.enum(["scanned", "suspicious", "modified", "not_checked"]),
    officialCheck: z.enum(["verified", "modified", "unavailable"]).optional(),
    modified: z.array(relativePath).max(10),
    addedPhp: z.array(relativePath).max(10),
    suspicious: z.array(z.object({ path: relativePath, signatures: z.array(z.string().max(60)).max(20), sha256: z.string().regex(/^[a-f0-9]{64}$/) })).max(20),
    checkedAt: z.string().datetime({ offset: true }),
  })).max(50).optional(),
  pluginIntegrity: z.array(z.object({
    plugin: z.string().max(200),
    version: z.string().max(40),
    status: z.enum(["verified", "modified", "no_checksums", "not_checked"]),
    modified: z.array(relativePath).max(10),
    addedPhp: z.array(relativePath).max(10),
    missing: z.number().int().min(0).max(100_000),
    checkedAt: z.string().datetime({ offset: true }),
  })).max(60).optional(),
  fileHashes: z.record(relativePath, z.string().regex(/^[a-f0-9]{64}$/)).refine((value) => Object.keys(value).length <= 150, "Too many file hashes.").optional(),
  truncated: z.boolean(),
});

export type IntegrityReport = z.infer<typeof integrityReportSchema>;

// Plugin 0.9.2+: a plugin/theme "Requires PHP" header. An unexpected value is dropped, never a reason to reject the sync.
const requiresPhpSchema = z.string().regex(/^\d{1,2}(\.\d{1,2}){0,2}$/).optional().catch(undefined);

export const agentDiagnosticSchema = z.object({
  collectedAt: z.string().datetime({ offset: true }),
  site: z.object({
    wpVersion: z.string().max(40),
    phpVersion: z.string().max(40),
    memoryLimit: z.string().max(40),
    environmentType: z.enum(["production", "staging", "development", "local"]).optional(),
    pluginVersion: z.string().regex(/^\d+(\.\d+){1,3}$/).optional(),
    customCssSha256: z.string().regex(/^[a-f0-9]{64}$/i).optional(),
    debugMode: z.boolean(),
    cronDisabled: z.boolean(),
    overdueCronCount: z.number().int().min(0).max(1000),
    scheduledTaskCount: z.number().int().min(0).max(1000).optional(),
    activeTheme: z.object({ name: z.string().max(200), version: z.string().max(40), stylesheet: z.string().max(100) }),
  }),
  plugins: z.array(z.object({
    name: z.string().max(200),
    version: z.string().max(40),
    file: z.string().max(200),
    active: z.boolean(),
    updateAvailable: z.boolean(),
    source: z.enum(["wordpress.org", "other"]).optional(),
    newVersion: z.string().regex(/^[0-9A-Za-z.+-]{1,40}$/).optional(),
    requiresPhp: requiresPhpSchema,
  })).max(500),
  themes: z.array(z.object({
    stylesheet: z.string().max(100),
    name: z.string().max(200),
    version: z.string().max(40),
    parent: z.string().max(100).nullable(),
    active: z.boolean(),
    parentOfActive: z.boolean(),
    updateAvailable: z.boolean(),
    source: z.enum(["wordpress.org", "other"]),
    newVersion: z.string().regex(/^[0-9A-Za-z.+-]{1,40}$/).optional(),
    requiresPhp: requiresPhpSchema,
  })).max(50).optional(),
  editablePages: z.array(z.object({
    id: z.number().int().positive(),
    url: z.string().url().max(2000),
    postType: z.string().max(40),
    contentSha256: z.string().regex(/^[a-f0-9]{64}$/i).optional(),
  })).max(100).optional(),
  fatalErrors: z.array(z.object({
    id: z.string().max(64), observedAt: z.string().datetime({ offset: true }), type: z.string().max(40),
    message: z.string().max(500), file: z.string().max(200), plugin: z.string().max(200).nullable().optional(), line: z.number().int().min(0),
  })).max(20).optional(),
  phpErrors: z.array(z.object({
    id: z.string().regex(/^[a-f0-9]{32}$/i),
    level: z.enum(["warning", "notice", "deprecated", "fatal", "parse_error", "uncaught_exception"]),
    message: z.string().max(500),
    file: z.string().max(200),
    plugin: z.string().max(200).nullable().optional(),
    line: z.number().int().min(0).max(2_147_483_647),
  })).max(20).optional(),
  phpErrorLog: z.object({
    collectionEnabled: z.boolean(),
    status: z.enum(["disabled", "readable", "not_found", "unreadable", "empty", "unavailable"]),
    observedCount: z.number().int().min(0).max(20),
    limit: z.literal(20),
  }).optional(),
  scheduledTasks: z.array(z.object({
    id: z.string().max(64), hook: z.string().max(200), scheduledAt: z.string().datetime({ offset: true }), overdue: z.boolean(),
    status: z.enum(["pending", "running", "completed", "failed"]),
    lastStartedAt: z.string().datetime({ offset: true }).nullable(), lastCompletedAt: z.string().datetime({ offset: true }).nullable(),
    failure: z.object({ type: z.string().max(40), message: z.string().max(500), source: z.enum(["fatal_error", "application_report"]).optional() }).nullable(),
  })).max(100).optional(),
  cronHistory: z.array(z.object({
    id: z.string().max(64), hook: z.string().max(200), scheduledAt: z.string().datetime({ offset: true }),
    status: z.enum(["running", "completed", "failed"]), startedAt: z.string().datetime({ offset: true }).optional(),
    completedAt: z.string().datetime({ offset: true }).optional(),
    failure: z.object({ type: z.string().max(40), message: z.string().max(500), source: z.enum(["fatal_error", "application_report"]).optional() }).optional(),
  })).max(100).optional(),
  conflictTesting: z.object({
    status: z.enum(["not_run", "completed", "failed"]),
    environment: z.enum(["live_site_observation", "disposable_staging"]),
    stagingRequired: z.boolean(), liveDeactivationPerformed: z.boolean(), testedAt: z.string().datetime({ offset: true }).nullable(),
    activePlugins: z.array(z.string().max(200)).max(100), activeTheme: z.string().max(100),
    findings: z.array(z.object({
      components: z.array(z.string().max(200)).min(1).max(3),
      result: z.enum(["conflict", "no_conflict", "inconclusive"]),
      evidence: z.string().max(1000),
      baselineFindings: z.array(z.object({ fingerprint: z.string().max(160), severity: z.enum(["low", "medium", "high"]) })).max(100).optional(),
      probeFindings: z.array(z.object({ fingerprint: z.string().max(160), severity: z.enum(["low", "medium", "high"]) })).max(100).optional(),
    })).max(100),
  }).superRefine((report, context) => {
    if (report.environment === "live_site_observation" && report.liveDeactivationPerformed) {
      context.addIssue({ code: z.ZodIssueCode.custom, message: "Live conflict diagnostics cannot deactivate components." });
    }
    if (report.environment === "disposable_staging" && report.status === "completed" && report.testedAt === null) {
      context.addIssue({ code: z.ZodIssueCode.custom, message: "Completed staging tests require a timestamp." });
    }
  }).optional(),
  integrity: integrityReportSchema.optional(),
  hardening: z.array(z.object({
    id: z.string().max(60),
    enabled: z.boolean(),
    verified: z.boolean().nullable(),
    detail: z.string().max(300),
    changedAt: z.string().nullable(),
  })).max(20).optional(),
  // Speed and accessibility measures switched on through the plugin (0.8.0+). A malformed block is
  // dropped instead of rejecting the whole sync.
  performance: z.object({
    measures: z.array(z.object({
      id: z.string().max(60),
      enabled: z.boolean(),
      verified: z.boolean().nullable(),
      detail: z.string().max(300),
    })).max(40),
    server: z.string().max(80),
    cachePlugins: z.array(z.string().max(100)).max(20),
  }).optional().catch(undefined),
  settings: z.object({
    blogname: z.string().max(500),
    blogdescription: z.string().max(2000),
  }).optional(),
  issues: z.array(z.object({
    fingerprint: z.string().regex(/^[a-z0-9:_-]{1,100}$/i),
    title: z.string().min(1).max(200),
    description: z.string().max(2000),
    severity: z.enum(["low", "medium", "high", "critical"]),
  })).max(50),
  authorizedLogExcerpt: z.string().max(16_384).optional(),
});

export type AgentDiagnostics = z.output<typeof agentDiagnosticSchema>;

export type DiagnosticRepair = { path: string; action: "shortened" | "trimmed" | "clamped" | "cleaned" | "removed" };

export type DiagnosticParseResult =
  | { success: true; data: AgentDiagnostics; repairs: DiagnosticRepair[] }
  | { success: false; fields: string[] };

type Container = Record<PropertyKey, unknown> | unknown[];

const REMOVED = Symbol("removed");
const MAX_REPAIR_PASSES = 8;

function isContainer(value: unknown): value is Container {
  return typeof value === "object" && value !== null;
}

function formatPath(path: readonly PropertyKey[]): string {
  return path.map((segment, index) => {
    if (typeof segment === "number") return `[${segment}]`;
    const key = String(segment);
    if (/^[A-Za-z_$][\w$]*$/.test(key)) return index === 0 ? key : `.${key}`;
    return `[${JSON.stringify(key.length > 80 ? `${key.slice(0, 80)}…` : key)}]`;
  }).join("") || "(payload)";
}

/** The container holding the last segment of `path`, or null when an ancestor is missing or was removed. */
function locate(root: Container, path: readonly PropertyKey[]): { container: Container; key: PropertyKey } | null {
  let container: unknown = root;
  for (const segment of path.slice(0, -1)) {
    if (!isContainer(container)) return null;
    container = (container as Record<PropertyKey, unknown>)[segment as never];
  }
  return isContainer(container) ? { container, key: path[path.length - 1] } : null;
}

function isPresent(container: Container, key: PropertyKey): boolean {
  if (Array.isArray(container)) return typeof key === "number" && key < container.length && container[key] !== REMOVED;
  return Object.prototype.hasOwnProperty.call(container, key);
}

function cleanFingerprint(value: string): string {
  return value.replace(/[^a-z0-9:_-]+/gi, "-").slice(0, 100);
}

function repairIssue(root: Container, issue: z.core.$ZodIssue, touched: Set<unknown[]>): DiagnosticRepair | null {
  const path = issue.path;
  if (path.length === 0) return null;
  const location = locate(root, path);
  if (!location) return null;
  const { container, key } = location;
  const record = container as Record<PropertyKey, unknown>;
  const value = isPresent(container, key) ? record[key as never] : undefined;
  const id = formatPath(path);

  if (issue.code === "too_big" && typeof issue.maximum === "number") {
    if (typeof value === "string") { record[key as never] = value.slice(0, issue.maximum); return { path: id, action: "shortened" }; }
    if (Array.isArray(value)) { value.length = issue.maximum; return { path: id, action: "trimmed" }; }
    if (typeof value === "number") { record[key as never] = issue.maximum; return { path: id, action: "clamped" }; }
  }
  if (issue.code === "too_small" && typeof issue.minimum === "number" && typeof value === "number") {
    record[key as never] = issue.minimum;
    return { path: id, action: "clamped" };
  }
  // A finding whose identifier has an unexpected character (a theme folder with a dot, say) is kept
  // under a cleaned identifier rather than lost.
  if (issue.code === "invalid_format" && path.length === 3 && path[0] === "issues" && path[2] === "fingerprint" && typeof value === "string") {
    const cleaned = cleanFingerprint(value);
    if (cleaned !== value && cleaned.length > 0) { record[key as never] = cleaned; return { path: id, action: "cleaned" }; }
  }

  // Otherwise drop the smallest part that holds the problem: the value itself when it is there, and when it is
  // missing (a required field) the object or list item around it.
  for (let depth = path.length; depth >= 1; depth -= 1) {
    const target = path.slice(0, depth);
    const found = locate(root, target);
    if (!found) return null;
    if (!isPresent(found.container, found.key)) continue;
    if (Array.isArray(found.container)) {
      found.container[found.key as number] = REMOVED;
      touched.add(found.container);
    } else {
      delete (found.container as Record<PropertyKey, unknown>)[found.key as never];
    }
    return { path: formatPath(target), action: "removed" };
  }
  return null;
}

function describeIssues(issues: readonly z.core.$ZodIssue[]): string[] {
  return [...new Set(issues.map((issue) => `${formatPath(issue.path)}: ${issue.message}`))].slice(0, 20);
}

/**
 * Validate a plugin sync. A payload that breaks a limit is repaired instead of rejected outright: text and lists
 * over their limit are shortened, out-of-range numbers are clamped, and anything else invalid is dropped at the
 * smallest enclosing item. Each change is reported so the sync can be logged and the plugin fixed. Required
 * top-level data that cannot be repaired still rejects the sync, naming the fields.
 */
export function parseAgentDiagnostics(input: unknown): DiagnosticParseResult {
  const first = agentDiagnosticSchema.safeParse(input);
  if (first.success) return { success: true, data: first.data, repairs: [] };
  if (!isContainer(input) || Array.isArray(input)) return { success: false, fields: describeIssues(first.error.issues) };

  const draft = structuredClone(input) as Container;
  const repairs: DiagnosticRepair[] = [];
  let issues = first.error.issues;
  for (let pass = 0; pass < MAX_REPAIR_PASSES; pass += 1) {
    const touched = new Set<unknown[]>();
    let changed = false;
    for (const issue of issues) {
      const repair = repairIssue(draft, issue, touched);
      if (repair) { repairs.push(repair); changed = true; }
    }
    for (const list of touched) {
      const kept = list.filter((item) => item !== REMOVED);
      list.length = 0;
      list.push(...kept);
    }
    if (!changed) break;
    const next = agentDiagnosticSchema.safeParse(draft);
    if (next.success) {
      const seen = new Set<string>();
      return {
        success: true,
        data: next.data,
        repairs: repairs.filter((repair) => { const id = `${repair.action}:${repair.path}`; if (seen.has(id)) return false; seen.add(id); return true; }),
      };
    }
    issues = next.error.issues;
  }
  return { success: false, fields: describeIssues(first.error.issues) };
}

/** True when a repair dropped detected issues, so absent findings must not be treated as fixed. */
export function repairsDroppedIssues(repairs: readonly DiagnosticRepair[]): boolean {
  return repairs.some((repair) => /^issues(\[\d+\])?$/.test(repair.path) && (repair.action === "removed" || repair.action === "trimmed"));
}
