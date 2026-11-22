class ResourceScheduler {
  constructor(capacity = { cpu: 4, memory: 4, io: 4 }) {
    this.capacity = { cpu: capacity.cpu ?? 4, memory: capacity.memory ?? 4, io: capacity.io ?? 4 };
    this.used = { cpu: 0, memory: 0, io: 0 };
    this.exclusive = new Set();
    this.reservations = new Map();
  }

  canReserve(resources = {}) {
    for (const key of ["cpu", "memory", "io"]) if (this.used[key] + (resources[key] || 0) > this.capacity[key]) return false;
    return !(resources.exclusive || []).some((key) => this.exclusive.has(key));
  }

  reserve(jobId, resources = {}) {
    if (this.reservations.has(jobId)) throw new Error("Job already has a resource reservation");
    if (!this.canReserve(resources)) return false;
    const normalized = { cpu: resources.cpu || 0, memory: resources.memory || 0, io: resources.io || 0, exclusive: [...(resources.exclusive || [])] };
    for (const key of ["cpu", "memory", "io"]) this.used[key] += normalized[key];
    for (const key of normalized.exclusive) this.exclusive.add(key);
    this.reservations.set(jobId, normalized);
    return true;
  }

  release(jobId) {
    const resources = this.reservations.get(jobId);
    if (!resources) return false;
    for (const key of ["cpu", "memory", "io"]) this.used[key] = Math.max(0, this.used[key] - resources[key]);
    for (const key of resources.exclusive) this.exclusive.delete(key);
    this.reservations.delete(jobId);
    return true;
  }

  snapshot() { return { capacity: { ...this.capacity }, used: { ...this.used }, exclusive: [...this.exclusive].sort() }; }
}

module.exports = { ResourceScheduler };
