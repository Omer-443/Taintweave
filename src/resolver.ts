import fs from "node:fs";
import path from "node:path";

export interface ResolveResult {
  resolvedPath: string | null;
  isRelative: boolean;
  isUnresolved: boolean;
  reason?: string;
}

const TS_JS_EXTENSIONS = [".ts", ".tsx", ".js", ".jsx"];

interface TsConfigPaths {
  rootDir: string;
  baseUrl: string;
  paths: Record<string, string[]>;
}

const MAX_TSCONFIG_CACHE_SIZE = 256;
const tsconfigCache = new Map<string, TsConfigPaths | null>();

function setTsConfigCache(key: string, value: TsConfigPaths | null): void {
  if (tsconfigCache.size >= MAX_TSCONFIG_CACHE_SIZE) {
    const oldestKey = tsconfigCache.keys().next().value;
    if (oldestKey !== undefined) {
      tsconfigCache.delete(oldestKey);
    }
  }
  tsconfigCache.set(key, value);
}

function findTsConfig(startDir: string): TsConfigPaths | null {
  let dir = path.resolve(startDir);
  const visited: string[] = [];

  while (true) {
    if (tsconfigCache.has(dir)) {
      const cached = tsconfigCache.get(dir)!;
      for (const v of visited) setTsConfigCache(v, cached);
      return cached;
    }
    visited.push(dir);
    const candidate = path.join(dir, "tsconfig.json");
    const stat = fs.statSync(candidate, { throwIfNoEntry: false });
    if (stat?.isFile()) {
      try {
        const raw = fs
          .readFileSync(candidate, "utf8")
          .replace(/\/\*[\s\S]*?\*\//g, "")
          .replace(/^\s*\/\/.*$/gm, "")
          .replace(/,\s*([\]}])/g, "$1");
        const parsed = JSON.parse(raw) as {
          compilerOptions?: { baseUrl?: string; paths?: Record<string, string[]> };
        };
        const co = parsed.compilerOptions ?? {};
        const baseUrl = path.resolve(dir, co.baseUrl ?? ".");
        const info: TsConfigPaths = {
          rootDir: dir,
          baseUrl,
          paths: co.paths ?? {}
        };
        for (const v of visited) setTsConfigCache(v, info);
        return info;
      } catch {
        for (const v of visited) setTsConfigCache(v, null);
        return null;
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      for (const v of visited) setTsConfigCache(v, null);
      return null;
    }
    dir = parent;
  }
}

function resolveTargetCandidate(rawTarget: string): string | null {
  const direct = tryResolveFile(rawTarget);
  if (direct) return direct;

  const ext = path.extname(rawTarget);
  if (ext === ".js" || ext === ".jsx") {
    const stem = rawTarget.slice(0, -ext.length);
    const candidates = ext === ".js" ? [".ts", ".tsx", ".js"] : [".tsx", ".ts", ".jsx"];
    for (const nextExt of candidates) {
      const found = tryResolveFile(`${stem}${nextExt}`);
      if (found) return found;
    }
  }

  if (!ext) {
    for (const nextExt of TS_JS_EXTENSIONS) {
      const found = tryResolveFile(`${rawTarget}${nextExt}`);
      if (found) return found;
    }
    for (const nextExt of TS_JS_EXTENSIONS) {
      const found = tryResolveFile(path.join(rawTarget, `index${nextExt}`));
      if (found) return found;
    }
  }
  return null;
}

function tryResolveFile(candidate: string): string | null {
  const stat = fs.statSync(candidate, { throwIfNoEntry: false });
  if (stat?.isFile()) {
    return path.resolve(candidate);
  }
  return null;
}

export function resolveImport(fromFile: string, specifier: string): ResolveResult {
  const isRelative = specifier.startsWith("./") || specifier.startsWith("../");
  const isAlias =
    specifier.startsWith("@/") ||
    specifier.startsWith("~/") ||
    specifier.startsWith("#/");

  if (!isRelative) {
    const tsconfig = findTsConfig(path.dirname(fromFile));
    if (tsconfig) {
      for (const [pattern, targets] of Object.entries(tsconfig.paths)) {
        const starIdx = pattern.indexOf("*");
        if (starIdx !== -1) {
          const prefix = pattern.slice(0, starIdx);
          const suffix = pattern.slice(starIdx + 1);
          if (specifier.startsWith(prefix) && specifier.endsWith(suffix)) {
            const matched = specifier.slice(prefix.length, specifier.length - suffix.length);
            for (const targetPattern of targets) {
              const relTarget = targetPattern.replace("*", matched);
              const candidate = path.resolve(tsconfig.baseUrl, relTarget);
              const found = resolveTargetCandidate(candidate);
              if (found) {
                return { resolvedPath: found, isRelative: false, isUnresolved: false };
              }
            }
          }
        } else if (specifier === pattern) {
          for (const targetPattern of targets) {
            const candidate = path.resolve(tsconfig.baseUrl, targetPattern);
            const found = resolveTargetCandidate(candidate);
            if (found) {
              return { resolvedPath: found, isRelative: false, isUnresolved: false };
            }
          }
        }
      }
    }
    return {
      resolvedPath: null,
      isRelative: false,
      isUnresolved: isAlias,
      reason: isAlias ? `Path alias not resolved in 1-hop mode: ${specifier}` : undefined
    };
  }

  const baseDir = path.dirname(fromFile);
  const rawTarget = path.resolve(baseDir, specifier);
  const found = resolveTargetCandidate(rawTarget);
  if (found) {
    return { resolvedPath: found, isRelative: true, isUnresolved: false };
  }

  return {
    resolvedPath: null,
    isRelative: true,
    isUnresolved: true,
    reason: `Relative import target not found: ${specifier}`
  };
}
