/// <reference types="node" />
import {createHmac, pbkdf2Sync} from "crypto";
//
import {Hex, MD5, PBKDF2, SHA1, SHA256, SHA512, Utf8} from "../../src";
import {HasherConstructor} from "../../src/lib/hasher-constructor.type";
import {HMAC} from "../../src/lib/hmac.class";

/**
 * Safety net for any optimisation of HMAC / PBKDF2 / hashers:
 * results MUST be byte-identical to the ones produced by Node's native crypto.
 */
describe("HMAC and PBKDF2 equivalence with Node crypto", () => {

    const _hashers: {digest: string; hasher: HasherConstructor; name: string}[] = [
        {digest: "md5", hasher: MD5, name: "MD5"},
        {digest: "sha1", hasher: SHA1, name: "SHA1"},
        {digest: "sha256", hasher: SHA256, name: "SHA256"},
        {digest: "sha512", hasher: SHA512, name: "SHA512"}
    ];

    // Deterministic PRNG (mulberry32), so failures are reproducible
    const _prng = (seed: number) => () => {
        seed = seed + 0x6D2B79F5 | 0;
        let t = Math.imul(seed ^ seed >>> 15, 1 | seed);
        t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;

        return ((t ^ t >>> 14) >>> 0) / 4294967296;
    };
    const _randomAscii = (rnd: () => number, length: number): string => {
        return Array.from({length}, () => String.fromCharCode(33 + Math.floor(rnd() * 94))).join("");
    };
    const _randomHex = (rnd: () => number, bytes: number): string => {
        return Array.from({length: bytes}, () => Math.floor(rnd() * 256).toString(16).padStart(2, "0")).join("");
    };

    // Lengths chosen around the block sizes (64 bytes for MD5/SHA1/SHA256, 128 for SHA512), where keys get hashed or padded
    const _keyLengths = [0, 1, 8, 16, 63, 64, 65, 127, 128, 129, 200];
    const _messageLengths = [0, 1, 31, 32, 55, 56, 63, 64, 65, 119, 120, 128, 300];

    describe("HMAC", () => {
        for (const {digest, hasher, name} of _hashers) {
            it(`should match createHmac for ${name} across key and message lengths`, () => {
                const rnd = _prng(1);
                for (const keyLength of _keyLengths) {
                    for (const messageLength of _messageLengths) {
                        const key = _randomAscii(rnd, keyLength);
                        const message = _randomAscii(rnd, messageLength);

                        const actual = new HMAC(hasher, key).update(message).finalize().toString(Hex);
                        const expected = createHmac(digest, key).update(message).digest("hex");

                        expect({keyLength, messageLength, value: actual}).toEqual({keyLength, messageLength, value: expected});
                    }
                }
            });

            it(`should match createHmac for ${name} with a message split across multiple updates`, () => {
                const rnd = _prng(2);
                const key = _randomAscii(rnd, 20);
                const parts = [_randomAscii(rnd, 10), _randomAscii(rnd, 70), _randomAscii(rnd, 1), _randomAscii(rnd, 130)];

                const hmac = new HMAC(hasher, key);
                parts.forEach((part) => hmac.update(part));
                const actual = hmac.finalize().toString(Hex);
                const expected = createHmac(digest, key).update(parts.join("")).digest("hex");

                expect(actual).toEqual(expected);
            });

            // Guards any optimisation that caches/restores the hasher state between runs
            it(`should give the same result for ${name} when the same HMAC instance is reset and reused`, () => {
                const rnd = _prng(3);
                const key = _randomAscii(rnd, 40);
                const hmac = new HMAC(hasher, key);

                for (let i = 0; i < 5; i++) {
                    const message = _randomAscii(rnd, 10 + i * 37);
                    const actual = hmac.update(message).finalize().toString(Hex);
                    hmac.reset();

                    expect(actual).toEqual(createHmac(digest, key).update(message).digest("hex"));
                }
            });

            it(`should match createHmac for ${name} when finalize receives the last chunk directly (PBKDF2 style)`, () => {
                const rnd = _prng(4);
                const key = _randomAscii(rnd, 12);
                const hmac = new HMAC(hasher, key);

                for (let i = 0; i < 5; i++) {
                    const message = _randomAscii(rnd, 32);
                    const actual = hmac.finalize(Utf8.parse(message)).toString(Hex);
                    hmac.reset();

                    expect(actual).toEqual(createHmac(digest, key).update(message).digest("hex"));
                }
            });
        }

        it("should match createHmac for a key given as WordArray (hex-encoded)", () => {
            const rnd = _prng(5);
            const keyHex = _randomHex(rnd, 32);
            const message = _randomAscii(rnd, 50);

            const actual = new HMAC(SHA256, Hex.parse(keyHex)).update(message).finalize().toString(Hex);
            const expected = createHmac("sha256", Buffer.from(keyHex, "hex")).update(message).digest("hex");

            expect(actual).toEqual(expected);
        });
    });

    describe("PBKDF2", () => {
        for (const {digest, hasher, name} of _hashers) {
            // keySize is expressed in 32-bit words: 5 words (20 bytes) is shorter than every digest, 40 words (160 bytes) spans multiple blocks
            const keySizes = [1, 5, 8, 16, 40];
            const iterationsList = [1, 2, 3, 10, 1000];

            it(`should match pbkdf2Sync for ${name} across keySize, iterations, password and salt`, () => {
                const rnd = _prng(6);
                for (const keySize of keySizes) {
                    for (const iterations of iterationsList) {
                        const password = _randomAscii(rnd, 1 + Math.floor(rnd() * 100));
                        const saltHex = _randomHex(rnd, 1 + Math.floor(rnd() * 24));

                        const actual = PBKDF2.execute(password, Hex.parse(saltHex), {hasher, iterations, keySize}).toString(Hex);
                        const expected = pbkdf2Sync(password, Buffer.from(saltHex, "hex"), iterations, keySize * 4, digest).toString("hex");

                        expect({iterations, keySize, value: actual}).toEqual({iterations, keySize, value: expected});
                    }
                }
            });

            it(`should match pbkdf2Sync for ${name} with a password longer than the hasher block size`, () => {
                const rnd = _prng(7);
                const password = _randomAscii(rnd, 300);
                const saltHex = _randomHex(rnd, 8);

                const actual = PBKDF2.execute(password, Hex.parse(saltHex), {hasher, iterations: 50, keySize: 8}).toString(Hex);
                const expected = pbkdf2Sync(password, Buffer.from(saltHex, "hex"), 50, 32, digest).toString("hex");

                expect(actual).toEqual(expected);
            });

            it(`should match pbkdf2Sync for ${name} with a non-ASCII password`, () => {
                const password = "pässwörd-€-日本語-🔐";
                const saltHex = "0011223344556677";

                const actual = PBKDF2.execute(password, Hex.parse(saltHex), {hasher, iterations: 100, keySize: 8}).toString(Hex);
                const expected = pbkdf2Sync(password, Buffer.from(saltHex, "hex"), 100, 32, digest).toString("hex");

                expect(actual).toEqual(expected);
            });
        }

        // Same parameters as KikAesCryptV2 (common-fe) and as the benchmark
        it("should match pbkdf2Sync with the production parameters of KikAesCryptV2 (SHA256, 100000 iterations, 256 bit)", () => {
            const password = "local-dev-key";
            const saltHex = "0011223344556677";

            const actual = PBKDF2.execute(password, Hex.parse(saltHex), {hasher: SHA256, iterations: 100000, keySize: 256 / 32}).toString(Hex);
            const expected = pbkdf2Sync(password, Buffer.from(saltHex, "hex"), 100000, 32, "sha256").toString("hex");

            expect(actual).toEqual(expected);
        }, 30_000);

        it("should be deterministic when run twice with the same input", () => {
            const run = () => PBKDF2.execute("pwd", Hex.parse("aabbccdd"), {hasher: SHA256, iterations: 500, keySize: 8}).toString(Hex);

            expect(run()).toEqual(run());
        });
    });
});
