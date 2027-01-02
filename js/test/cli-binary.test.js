"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { main } = require("../src/cli");

const TITLE = "4D4D4D0000BC614E";
const COUNTER = "01234567";
const EK = "000102030405060708090A0B0C0D0E0F";
const AK = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF";
const APDU = "C0010000080000010000FF0200";
const ENCRYPTED = "411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B";
const GLO_ENCRYPTED = "C81E3001234567411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B";
const GLO_AUTHENTICATED = "C81E1001234567C0010000080000010000FF020006725D910F9221D263877516";

test("APDU commands read and write binary files", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "dlms-node-binary-"));
    try {
        const infile = path.join(directory, "input.bin");
        const outfile = path.join(directory, "output.bin");
        for (const [command, incoming, expected, checkCounter] of [
            ["encrypt", APDU, ENCRYPTED, false],
            ["decrypt", ENCRYPTED, APDU, false],
            ["encrypt-glo", APDU, GLO_ENCRYPTED, false],
            ["decrypt-glo", GLO_ENCRYPTED, APDU, true],
            ["authenticate-glo", APDU, GLO_AUTHENTICATED, false],
            ["verify-glo", GLO_AUTHENTICATED, APDU, true],
        ]) {
            fs.writeFileSync(infile, Buffer.from(incoming, "hex"));
            const args = [command, TITLE];
            if (["encrypt", "decrypt", "encrypt-glo", "authenticate-glo"].includes(command)) {
                args.push(COUNTER);
            }
            args.push(EK, AK, "--infile-bin", infile, "--outfile-bin", outfile);
            if (checkCounter) {
                args.push("--last-counter", "01234566");
            }
            assert.equal(main(args), 0, command);
            assert.deepEqual(fs.readFileSync(outfile), Buffer.from(expected, "hex"), command);
        }
    } finally {
        fs.rmSync(directory, { recursive: true, force: true });
    }
});

test("binary options reject conflicting input and output", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "dlms-node-options-"));
    try {
        const file = path.join(directory, "apdu.bin");
        fs.writeFileSync(file, Buffer.from(APDU, "hex"));
        const base = ["encrypt", TITLE, COUNTER, EK, AK];
        const originalError = console.error;
        console.error = () => {};
        try {
            assert.equal(main([...base, APDU, "--infile-bin", file]), 1);
            assert.equal(main([...base, "--infile", file, "--infile-bin", file]), 1);
            assert.equal(main([...base, APDU, "--outfile", file, "--outfile-bin", file]), 1);
        } finally {
            console.error = originalError;
        }
    } finally {
        fs.rmSync(directory, { recursive: true, force: true });
    }
});
