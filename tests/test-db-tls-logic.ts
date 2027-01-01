/*
 * Database TLS, offline (audit P1-H): the options resolveSsl gives pg are
 * used against a loopback TLS server with a throwaway self-signed
 * certificate, made for this run and deleted after it. The default must
 * refuse that server; the same server is accepted only when its CA is
 * configured. pg hands these options to Node's TLS client, which is what is
 * exercised here. No database and no outside server are contacted.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";

import { resolveSsl } from "../src/persistence/db.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const HOST = "db.test.invalid";

function handshake(port: number, options: tls.ConnectionOptions | undefined | false): Promise<{ ok: boolean; error?: string }> {
    return new Promise((resolve) => {
        const socket = tls.connect({ host: "127.0.0.1", port, servername: HOST, ...(options || {}) }, () => {
            socket.end();
            resolve({ ok: true });
        });
        socket.on("error", (error: NodeJS.ErrnoException) => resolve({ ok: false, error: error.code ?? error.message }));
    });
}

async function main(): Promise<void> {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ti-tls-"));
    const key = path.join(dir, "key.pem");
    const cert = path.join(dir, "cert.pem");

    try {
        execFileSync("openssl", [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "1",
            "-subj", `/CN=${HOST}`, "-addext", `subjectAltName=DNS:${HOST}`,
        ], { stdio: "ignore" });

        const server = tls.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (socket) => socket.end());
        await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
        const port = (server.address() as { port: number }).port;

        try {
            const byDefault = await handshake(port, resolveSsl(HOST, {}) as tls.ConnectionOptions);
            assert(!byDefault.ok && /SELF_SIGNED|UNABLE_TO_VERIFY|CERT/i.test(byDefault.error ?? ""), `the default refuses a server it cannot verify: ${JSON.stringify(byDefault)}`);

            const typo = await handshake(port, resolveSsl(HOST, { THREATINTEL_DB_SSL: "verify_full" }) as tls.ConnectionOptions);
            assert(!typo.ok, "a mistyped setting is verified too, never weaker");

            const withCa = await handshake(port, resolveSsl(HOST, { THREATINTEL_DB_SSL_CA: cert }) as tls.ConnectionOptions);
            assert(withCa.ok, `the same server is accepted once its CA is configured: ${JSON.stringify(withCa)}`);

            const wrongName = await new Promise<{ ok: boolean }>((resolve) => {
                const socket = tls.connect({ host: "127.0.0.1", port, servername: "other.test.invalid", ...(resolveSsl(HOST, { THREATINTEL_DB_SSL_CA: cert }) as tls.ConnectionOptions) }, () => { socket.end(); resolve({ ok: true }); });
                socket.on("error", () => resolve({ ok: false }));
            });
            assert(!wrongName.ok, "a trusted certificate for another name is refused");

            const optedOut = await handshake(port, resolveSsl(HOST, { THREATINTEL_DB_SSL: "require" }) as tls.ConnectionOptions);
            assert(optedOut.ok, "THREATINTEL_DB_SSL=require is the explicit, unverified opt-out (and is logged)");
        } finally {
            await new Promise<void>((resolve) => server.close(() => resolve()));
        }
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }

    console.log("✓ Database TLS refuses an unverifiable server by default and accepts it only with its CA");
    console.log("\nDatabase TLS logic tests PASSED");
}

main().catch((error) => {
    console.error("\nDatabase TLS logic tests FAILED");
    console.error(error);
    process.exit(1);
});
