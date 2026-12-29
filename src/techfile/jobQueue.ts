/**
 * Bounded async background export job queue for non-blocking large compliance reports.
 * Uses a clean in-memory FIFO queue with concurrency limit and automatic TTL pruning.
 */

import crypto from "node:crypto";

export type JobStatus = "queued" | "running" | "completed" | "failed";

export interface ExportJobInfo {
  job_id: string;
  format: string;
  status: JobStatus;
  filename?: string;
  content_type?: string;
  size_bytes?: number;
  error?: string;
  created_at: string;
  updated_at: string;
}

interface InternalJob extends ExportJobInfo {
  expiresAtMs: number;
  result?: Buffer;
  run: () => Promise<{ buffer: Buffer; filename: string; contentType: string }>;
}

const MAX_JOBS = 100;
const JOB_TTL_MS = 15 * 60 * 1000; // 15 minutes
const MAX_CONCURRENCY = 2;

export class ExportJobQueue {
  private jobs = new Map<string, InternalJob>();
  private queue: string[] = [];
  private activeCount = 0;

  enqueue(
    format: string,
    run: () => Promise<{ buffer: Buffer; filename: string; contentType: string }>
  ): ExportJobInfo {
    this.pruneExpired();
    if (this.jobs.size >= MAX_JOBS) {
      const oldestKey = this.jobs.keys().next().value;
      if (oldestKey) this.jobs.delete(oldestKey);
    }

    const nowIso = new Date().toISOString();
    const jobId = `JOB-${crypto.randomBytes(6).toString("hex").toUpperCase()}`;
    const job: InternalJob = {
      job_id: jobId,
      format,
      status: "queued",
      created_at: nowIso,
      updated_at: nowIso,
      expiresAtMs: Date.now() + JOB_TTL_MS,
      run,
    };
    this.jobs.set(jobId, job);
    this.queue.push(jobId);
    this.drain();
    return this.toPublicInfo(job);
  }

  getInfo(jobId: string): ExportJobInfo | null {
    this.pruneExpired();
    const job = this.jobs.get(jobId);
    return job ? this.toPublicInfo(job) : null;
  }

  getArtifact(jobId: string): {
    status: JobStatus;
    buffer?: Buffer;
    filename?: string;
    contentType?: string;
    error?: string;
  } | null {
    this.pruneExpired();
    const job = this.jobs.get(jobId);
    if (!job) return null;
    return {
      status: job.status,
      buffer: job.result,
      filename: job.filename,
      contentType: job.content_type,
      error: job.error,
    };
  }

  getStats(): { queued: number; running: number; total_cached: number; max_concurrency: number } {
    this.pruneExpired();
    let queued = 0;
    let running = 0;
    for (const j of this.jobs.values()) {
      if (j.status === "queued") queued += 1;
      if (j.status === "running") running += 1;
    }
    return {
      queued,
      running,
      total_cached: this.jobs.size,
      max_concurrency: MAX_CONCURRENCY,
    };
  }

  private toPublicInfo(job: InternalJob): ExportJobInfo {
    return {
      job_id: job.job_id,
      format: job.format,
      status: job.status,
      ...(job.filename ? { filename: job.filename } : {}),
      ...(job.content_type ? { content_type: job.content_type } : {}),
      ...(job.size_bytes !== undefined ? { size_bytes: job.size_bytes } : {}),
      ...(job.error ? { error: job.error } : {}),
      created_at: job.created_at,
      updated_at: job.updated_at,
    };
  }

  private pruneExpired(): void {
    const now = Date.now();
    for (const [id, job] of this.jobs.entries()) {
      if (job.expiresAtMs <= now && job.status !== "running") {
        this.jobs.delete(id);
      }
    }
  }

  private drain(): void {
    while (this.activeCount < MAX_CONCURRENCY && this.queue.length > 0) {
      const nextId = this.queue.shift();
      if (!nextId) break;
      const job = this.jobs.get(nextId);
      if (!job || job.status !== "queued") continue;

      this.activeCount += 1;
      job.status = "running";
      job.updated_at = new Date().toISOString();

      void job
        .run()
        .then(({ buffer, filename, contentType }) => {
          job.result = buffer;
          job.filename = filename;
          job.content_type = contentType;
          job.size_bytes = buffer.length;
          job.status = "completed";
          job.updated_at = new Date().toISOString();
          job.expiresAtMs = Date.now() + JOB_TTL_MS;
        })
        .catch((err) => {
          job.status = "failed";
          job.error = err instanceof Error ? err.message : "Background export failed.";
          job.updated_at = new Date().toISOString();
          job.expiresAtMs = Date.now() + JOB_TTL_MS;
        })
        .finally(() => {
          this.activeCount -= 1;
          this.drain();
        });
    }
  }
}
