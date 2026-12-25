const MAX_MAP_SIZE = 10_000

/**
 * Lightweight in-memory TTL store for rate limiting and webhook deduplication.
 * Note: state resets when a Render Free Tier instance spins down or redeploys.
 */
export class ExpiringTracker {
  constructor() {
    this.entries = new Map()
  }

  prune(nowMs) {
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt <= nowMs) {
        this.entries.delete(key)
      }
    }
    if (this.entries.size > MAX_MAP_SIZE) {
      const overflow = this.entries.size - MAX_MAP_SIZE
      let removed = 0
      for (const key of this.entries.keys()) {
        this.entries.delete(key)
        removed += 1
        if (removed >= overflow) break
      }
    }
  }

  /**
   * Returns `{ allowed: true }` if under limit, or `{ allowed: false, retryAfterSeconds }`.
   */
  consume(key, maxHits, windowMs, nowMs = Date.now()) {
    this.prune(nowMs)
    const existing = this.entries.get(key)

    if (!existing || existing.expiresAt <= nowMs) {
      this.entries.set(key, { count: 1, expiresAt: nowMs + windowMs })
      return { allowed: true, retryAfterSeconds: 0 }
    }

    if (existing.count >= maxHits) {
      const retryAfterSeconds = Math.max(1, Math.ceil((existing.expiresAt - nowMs) / 1000))
      return { allowed: false, retryAfterSeconds }
    }

    existing.count += 1
    return { allowed: true, retryAfterSeconds: 0 }
  }

  has(key, nowMs = Date.now()) {
    this.prune(nowMs)
    const existing = this.entries.get(key)
    return Boolean(existing && existing.expiresAt > nowMs)
  }

  mark(key, ttlMs, nowMs = Date.now()) {
    this.prune(nowMs)
    this.entries.set(key, { count: 1, expiresAt: nowMs + ttlMs })
  }
}
