/**
 * Distributed-ready Rate Limiter abstraction.
 * Supports:
 * - Default single-process sliding-window MemoryRateLimitStore
 * - Upstash / Redis REST-compatible RedisRestRateLimitStore (activated only when
 *   REDIS_REST_URL and REDIS_REST_TOKEN are set in server env)
 */

import type { NextFunction, Request, Response } from "express";
import { validateExternalHttpsUrl } from "./kms";

export interface RateLimitResult {
  allowed: boolean;
  count: number;
  limit: number;
  resetAtMs: number;
}

export interface RateLimitStore {
  readonly mode: "memory" | "redis_rest";
  check(key: string, maxRequests: number, windowMs: number): Promise<RateLimitResult>;
}

export class MemoryRateLimitStore implements RateLimitStore {
  readonly mode = "memory" as const;
  private hits = new Map<string, number[]>();

  async check(key: string, maxRequests: number, windowMs: number): Promise<RateLimitResult> {
    const now = Date.now();
    const recent = (this.hits.get(key) ?? []).filter((ts) => now - ts < windowMs);
    if (recent.length >= maxRequests) {
      return {
        allowed: false,
        count: recent.length,
        limit: maxRequests,
        resetAtMs: recent[0] + windowMs,
      };
    }
    recent.push(now);
    this.hits.set(key, recent);

    if (this.hits.size > 2000) {
      const oldestKey = this.hits.keys().next().value;
      if (oldestKey) this.hits.delete(oldestKey);
    }

    return {
      allowed: true,
      count: recent.length,
      limit: maxRequests,
      resetAtMs: now + windowMs,
    };
  }
}

export class RedisRestRateLimitStore implements RateLimitStore {
  readonly mode = "redis_rest" as const;
  private endpoint: string;
  private token: string;
  private fallback: MemoryRateLimitStore;
  private fetchImpl: typeof fetch;

  constructor(
    restUrl: string,
    restToken: string,
    options: { allowPrivateHostForTests?: boolean; allowHttpForTests?: boolean; fetchImpl?: typeof fetch } = {}
  ) {
    const checked = validateExternalHttpsUrl(restUrl, {
      allowPrivateHost: options.allowPrivateHostForTests,
      allowHttp: options.allowHttpForTests,
    });
    if (!checked.ok) {
      throw new Error(`Invalid REDIS_REST_URL: ${checked.error}`);
    }
    this.endpoint = checked.url.toString().replace(/\/+$/, "");
    this.token = restToken;
    this.fallback = new MemoryRateLimitStore();
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  async check(key: string, maxRequests: number, windowMs: number): Promise<RateLimitResult> {
    const now = Date.now();
    const bucket = Math.floor(now / windowMs);
    const redisKey = `techfile:rl:${key}:${bucket}`;
    const ttlSeconds = Math.max(1, Math.ceil(windowMs / 1000));

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1500);
    try {
      const res = await this.fetchImpl(`${this.endpoint}/pipeline`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify([
          ["INCR", redisKey],
          ["EXPIRE", redisKey, String(ttlSeconds), "NX"],
        ]),
        signal: controller.signal,
      });
      if (!res.ok) {
        return this.fallback.check(key, maxRequests, windowMs);
      }
      const data = (await res.json()) as Array<{ result?: unknown }>;
      const count = Number(data?.[0]?.result ?? 1);
      if (!Number.isFinite(count) || count < 1) {
        return this.fallback.check(key, maxRequests, windowMs);
      }
      return {
        allowed: count <= maxRequests,
        count,
        limit: maxRequests,
        resetAtMs: (bucket + 1) * windowMs,
      };
    } catch {
      return this.fallback.check(key, maxRequests, windowMs);
    } finally {
      clearTimeout(timer);
    }
  }
}

export function createDefaultRateLimitStore(): {
  store: RateLimitStore;
  configuredMode: "memory" | "redis_rest";
  warning?: string;
} {
  const url = process.env.REDIS_REST_URL?.trim();
  const token = process.env.REDIS_REST_TOKEN?.trim();
  if (url && token) {
    try {
      return {
        store: new RedisRestRateLimitStore(url, token),
        configuredMode: "redis_rest",
      };
    } catch (err) {
      return {
        store: new MemoryRateLimitStore(),
        configuredMode: "memory",
        warning: err instanceof Error ? err.message : "Invalid Redis REST configuration.",
      };
    }
  }
  return { store: new MemoryRateLimitStore(), configuredMode: "memory" };
}

export function createDistributedRateLimiter(
  store: RateLimitStore,
  maxRequests = 120,
  windowMs = 60_000
) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const ip = req.ip || req.socket.remoteAddress || "unknown";
    const result = await store.check(ip, maxRequests, windowMs);
    res.setHeader("X-RateLimit-Limit", String(result.limit));
    res.setHeader("X-RateLimit-Remaining", String(Math.max(0, result.limit - result.count)));
    res.setHeader("X-RateLimit-Mode", store.mode);
    if (!result.allowed) {
      res.status(429).json({ error: "Too many requests. Please wait a moment and try again." });
      return;
    }
    next();
  };
}
