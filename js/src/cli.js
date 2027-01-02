#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const { parseArgs } = require("node:util");
const { version } = require("../package.json");
const { encryptAPDU, decryptAPDU, encryptGloAPDU, decryptGloAPDU, authenticateGloAPDU, verifyGloAPDU, authAPDU, verifyAuthAPDU } = require("./crypto");

function usage() {
    return [
        "Usage:",
        "  dlmscli key",
        "  dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]",
        "  dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]",
        "  dlmscli encrypt-glo <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]",
        "  dlmscli decrypt-glo <system_title> <encryption_key> <authentication_key> [ciphered_apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>] [--last-counter <hex>]",
        "  dlmscli authenticate-glo <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]",
        "  dlmscli verify-glo <system_title> <encryption_key> <authentication_key> [authenticated_apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>] [--last-counter <hex>]",
        "  dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]",
        "  dlmscli verify-auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> <tag>",
    ].join("\n");
}

function readInput(value, infile, infileBin) {
    if ([value, infile, infileBin].filter(source => source !== undefined).length !== 1) {
        throw new Error("provide exactly one of an APDU, --infile, or --infile-bin");
    }
    if (infileBin !== undefined) {
        return fs.readFileSync(infileBin).toString("hex");
    }
    if (infile !== undefined) {
        return fs.readFileSync(infile, "utf8").trim();
    }
    return value;
}

function main(argv = process.argv.slice(2)) {
    try {
        if (argv.includes("--help") || argv.includes("-h")) {
            console.log(usage());
            return 0;
        }

        if (argv.includes("--version") || argv.includes("-V")) {
            console.log(version);
            return 0;
        }

        const command = argv[0];
        const { values, positionals } = parseArgs({
            args: argv.slice(1),
            options: {
                infile: { type: "string" },
                "infile-bin": { type: "string" },
                outfile: { type: "string" },
                "outfile-bin": { type: "string" },
                "last-counter": { type: "string" },
            },
            allowPositionals: true,
            strict: true,
        });

        let result;
        const apduCommands = ["encrypt", "decrypt", "encrypt-glo", "decrypt-glo", "authenticate-glo", "verify-glo"];

        if ((values["infile-bin"] !== undefined || values["outfile-bin"] !== undefined) && !apduCommands.includes(command)) {
            throw new Error("binary file options are only supported by APDU commands");
        }
        if (values.outfile !== undefined && values["outfile-bin"] !== undefined) {
            throw new Error("provide either --outfile or --outfile-bin, not both");
        }

        if (values["last-counter"] !== undefined && command !== "decrypt-glo" && command !== "verify-glo") {
            throw new Error("--last-counter is only supported by decrypt-glo and verify-glo");
        }

        if (command === "key") {
            if (positionals.length !== 0 || values.infile || values.outfile) {
                throw new Error("key does not accept arguments or file options");
            }
            result = crypto.randomBytes(16).toString("hex");
        } else if (["encrypt", "decrypt", "encrypt-glo", "authenticate-glo"].includes(command)) {
            if (positionals.length < 4 || positionals.length > 5) {
                throw new Error(`${command} requires four parameters and an APDU or --infile`);
            }

            const [title, counter, encryptionKey, authenticationKey, value] = positionals;
            const input = readInput(value, values.infile, values["infile-bin"]);

            const operations = {
                encrypt: encryptAPDU,
                decrypt: decryptAPDU,
                "encrypt-glo": encryptGloAPDU,
                "authenticate-glo": authenticateGloAPDU,
            };
            result = operations[command](title, counter, encryptionKey, authenticationKey, input);
        } else if (command === "decrypt-glo" || command === "verify-glo") {
            if (positionals.length < 3 || positionals.length > 4) {
                throw new Error(`${command} requires three parameters and an APDU or --infile`);
            }
            const [title, encryptionKey, authenticationKey, value] = positionals;
            const operation = command === "decrypt-glo" ? decryptGloAPDU : verifyGloAPDU;
            result = operation(title, encryptionKey, authenticationKey, readInput(value, values.infile, values["infile-bin"]), values["last-counter"]).apdu;
        } else if (command === "auth") {
            if (positionals.length !== 5 || values.infile) {
                throw new Error("auth requires four parameters and a challenge");
            }

            result = authAPDU(...positionals);
        } else if (command === "verify-auth") {
            if (positionals.length !== 6 || values.infile !== undefined || values.outfile !== undefined) {
                throw new Error("verify-auth requires four parameters, a challenge, and a tag");
            }
            const valid = verifyAuthAPDU(...positionals);
            console.log(valid ? "valid" : "invalid");
            return valid ? 0 : 1;
        } else {
            throw new Error(`unknown command: ${command ?? "(none)"}`);
        }

        if (values["outfile-bin"] !== undefined) {
            fs.writeFileSync(values["outfile-bin"], Buffer.from(result, "hex"));
        } else if (values.outfile !== undefined) {
            fs.writeFileSync(values.outfile, `${result}\n`, "utf8");
        } else {
            console.log(result);
        }

        return 0;
    } catch (error) {
        console.error(`Error: ${error.message}`);
        return 1;
    }
}

if (require.main === module) {
    process.exitCode = main();
}

module.exports = { main };
