/**
 * Rate Limiter — Token bucket implementation for AI API rate limiting.
 * Queues requests when limits are reached and processes them as capacity frees up.
 */

class RateLimiter {
  constructor(name, { maxRequests = 10, windowMs = 60000 } = {}) {
    this.name = name;
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.tokens = maxRequests;
    this.lastRefill = Date.now();
    this.queue = [];
    this.processing = false;
  }

  /** Refill tokens based on elapsed time */
  _refillTokens() {
    const now = Date.now();
    const elapsed = now - this.lastRefill;
    const refillRate = this.maxRequests / this.windowMs;
    const newTokens = elapsed * refillRate;
    this.tokens = Math.min(this.maxRequests, this.tokens + newTokens);
    this.lastRefill = now;
  }

  /** Execute a function with rate limiting */
  async execute(fn) {
    return new Promise((resolve, reject) => {
      this.queue.push({ fn, resolve, reject });
      this._processQueue();
    });
  }

  /** Process queued requests */
  async _processQueue() {
    if (this.processing) return;
    this.processing = true;

    while (this.queue.length > 0) {
      this._refillTokens();

      if (this.tokens >= 1) {
        this.tokens -= 1;
        const { fn, resolve, reject } = this.queue.shift();
        try {
          const result = await fn();
          resolve(result);
        } catch (error) {
          reject(error);
        }
      } else {
        // Wait for token refill
        const waitTime = Math.ceil(this.windowMs / this.maxRequests);
        await new Promise(r => setTimeout(r, waitTime));
      }
    }

    this.processing = false;
  }

  /** Get current status */
  getStatus() {
    this._refillTokens();
    return {
      name: this.name,
      availableTokens: Math.floor(this.tokens),
      maxRequests: this.maxRequests,
      queueLength: this.queue.length
    };
  }
}

module.exports = RateLimiter;
