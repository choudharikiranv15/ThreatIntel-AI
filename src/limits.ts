/*
 * A counting semaphore with a wait limit, for outbound services: under a burst
 * of requests, calls queue in arrival order instead of all hitting a service
 * at once, and a caller that waits too long is told so instead of hanging.
 */

export class Semaphore {
    private active = 0;
    private readonly queue: Array<{ resolve: (ok: boolean) => void; timer: ReturnType<typeof setTimeout> }> = [];

    constructor(private readonly max: number) {}

    get inFlight(): number {
        return this.active;
    }

    get waiting(): number {
        return this.queue.length;
    }

    /** True once a slot is held; false if none came free within waitMs. */
    acquire(waitMs: number): Promise<boolean> {
        if (this.active < this.max) {
            this.active += 1;
            return Promise.resolve(true);
        }

        return new Promise<boolean>((resolve) => {
            const entry = {
                resolve,
                timer: setTimeout(() => {
                    const index = this.queue.indexOf(entry);

                    if (index !== -1) this.queue.splice(index, 1);
                    resolve(false);
                }, waitMs),
            };

            this.queue.push(entry);
        });
    }

    release(): void {
        const next = this.queue.shift();

        if (next) {
            // The slot passes straight to the next caller in line.
            clearTimeout(next.timer);
            next.resolve(true);
            return;
        }

        this.active = Math.max(0, this.active - 1);
    }

    /** Runs work in a slot; null when no slot came free in time. */
    async run<T>(waitMs: number, work: () => Promise<T>): Promise<T | null> {
        if (!(await this.acquire(waitMs))) return null;

        try {
            return await work();
        } finally {
            this.release();
        }
    }
}
