"use strict";

const crypto = require("node:crypto");

const TAG_LENGTH = 12;
const SECURITY_HEADER = Object.freeze({
    auth: "10",
    data: "30",
});

function decodeHex(value, name, expectedBytes) {
    if (typeof value !== "string") {
        throw new TypeError(`${name} must be a hexadecimal string`);
    }

    if (value.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(value)) {
        throw new RangeError(`${name} must contain an even number of hexadecimal digits`);
    }

    const bytes = Buffer.from(value, "hex");

    if (expectedBytes !== undefined && bytes.length !== expectedBytes) {
        throw new RangeError(`${name} must contain exactly ${expectedBytes} bytes`);
    }

    return bytes;
}

function createIV(systemTitle, frameCounter) {
    return Buffer.concat([
        decodeHex(systemTitle, "systemTitle", 8),
        decodeHex(frameCounter, "frameCounter", 4),
    ]);
}

function parameters(systemTitle, frameCounter, encryptionKey, authenticationKey) {
    return {
        iv: createIV(systemTitle, frameCounter),
        key: decodeHex(encryptionKey, "encryptionKey", 16),
        authKey: decodeHex(authenticationKey, "authenticationKey", 16),
    };
}

function encryptAPDU(systemTitle, frameCounter, encryptionKey, authenticationKey, plaintext) {
    const { iv, key, authKey } = parameters(
        systemTitle, frameCounter, encryptionKey, authenticationKey
    );
    const apdu = decodeHex(plaintext, "plaintext");
    const cipher = crypto.createCipheriv("aes-128-gcm", key, iv, {
        authTagLength: TAG_LENGTH,
    });

    cipher.setAAD(Buffer.concat([
        Buffer.from(SECURITY_HEADER.data, "hex"),
        authKey,
    ]));

    const ciphertext = Buffer.concat([cipher.update(apdu), cipher.final()]);
    return Buffer.concat([ciphertext, cipher.getAuthTag()]).toString("hex");
}

function decryptAPDU(systemTitle, frameCounter, encryptionKey, authenticationKey, ciphertextWithTag) {
    const { iv, key, authKey } = parameters(
        systemTitle, frameCounter, encryptionKey, authenticationKey
    );
    const encrypted = decodeHex(ciphertextWithTag, "ciphertextWithTag");

    if (encrypted.length < TAG_LENGTH) {
        throw new RangeError("ciphertextWithTag must include a 12-byte tag");
    }

    const ciphertext = encrypted.subarray(0, encrypted.length - TAG_LENGTH);
    const tag = encrypted.subarray(encrypted.length - TAG_LENGTH);
    const decipher = crypto.createDecipheriv("aes-128-gcm", key, iv, {
        authTagLength: TAG_LENGTH,
    });

    decipher.setAAD(Buffer.concat([
        Buffer.from(SECURITY_HEADER.data, "hex"),
        authKey,
    ]));
    decipher.setAuthTag(tag);

    // final() verifies the tag before plaintext is returned.
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("hex");
}

function authAPDU(systemTitle, frameCounter, encryptionKey, authenticationKey, challenge) {
    const { iv, key, authKey } = parameters(
        systemTitle, frameCounter, encryptionKey, authenticationKey
    );
    const challengeBytes = decodeHex(challenge, "challenge");

    if (challengeBytes.length < 8 || challengeBytes.length > 64) {
        throw new RangeError("challenge must contain between 8 and 64 bytes");
    }

    const cipher = crypto.createCipheriv("aes-128-gcm", key, iv, {
        authTagLength: TAG_LENGTH,
    });

    cipher.setAAD(Buffer.concat([
        Buffer.from(SECURITY_HEADER.auth, "hex"),
        authKey,
        challengeBytes,
    ]));
    cipher.final();

    return cipher.getAuthTag().toString("hex");
}

function verifyAuthAPDU(systemTitle, frameCounter, encryptionKey, authenticationKey, challenge, tag) {
    const { iv, key, authKey } = parameters(
        systemTitle, frameCounter, encryptionKey, authenticationKey
    );
    const challengeBytes = decodeHex(challenge, "challenge");

    if (challengeBytes.length < 8 || challengeBytes.length > 64) {
        throw new RangeError("challenge must contain between 8 and 64 bytes");
    }

    const tagBytes = decodeHex(tag, "tag", TAG_LENGTH);
    const decipher = crypto.createDecipheriv("aes-128-gcm", key, iv, {
        authTagLength: TAG_LENGTH,
    });
    decipher.setAAD(Buffer.concat([
        Buffer.from(SECURITY_HEADER.auth, "hex"),
        authKey,
        challengeBytes,
    ]));
    decipher.setAuthTag(tagBytes);

    try {
        decipher.final();
        return true;
    } catch {
        return false;
    }
}

module.exports = {
    TAG_LENGTH,
    SECURITY_HEADER,
    createIV,
    encryptAPDU,
    decryptAPDU,
    authAPDU,
    verifyAuthAPDU,
};
