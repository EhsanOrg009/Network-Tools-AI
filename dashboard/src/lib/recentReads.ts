/** A bounded cache owned by a single Agent workspace. */
export class RecentReads<T> {
  private readonly entries = new Map<string, { at: number; value: T }>();

  get(key: string) {
    return this.entries.get(key);
  }

  set(key: string, value: T) {
    this.entries.delete(key);
    this.entries.set(key, { at: Date.now(), value });
    const first = this.entries.keys().next();
    if (this.entries.size > 8 && !first.done) this.entries.delete(first.value);
  }

  delete(key: string) {
    this.entries.delete(key);
  }
}
