"use strict";

const crypto = require("node:crypto");

const TAG_LENGTH = 12;
const GLO_TAGS = new Map([
    [0xc0, 0xc8], [0xc1, 0xc9], [0xc2, 0xca], [0xc3, 0xcb],
    [0xc4, 0xcc], [0xc5, 0xcd], [0xc7, 0xcf],
]);
const PLAIN_TAGS = new Map([...GLO_TAGS].map(([plain, ciphered]) => [ciphered, plain]));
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

function encodeAxdrLength(length) {
    if (length < 0x80) return Buffer.from([length]);
    if (length > 0xffffffff) throw new RangeError("ciphered APDU is too long");
    let remaining = length;
    const bytes = [];
    while (remaining > 0) {
        bytes.unshift(remaining & 0xff);
        remaining = Math.floor(remaining / 256);
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function decodeAxdrLength(data) {
    if (data.length < 2) throw new RangeError("ciphered APDU is missing its length");
    const first = data[1];
    if (first < 0x80) return { length: first, offset: 2 };
    const count = first & 0x7f;
    if (count === 0 || count > 4 || data.length < 2 + count) {
        throw new RangeError("ciphered APDU has an invalid A-XDR length");
    }
    const length = data.readUIntBE(2, count);
    if (length < 0x80 || data[2] === 0 || length <= 2 ** (8 * (count - 1)) - 1) {
        throw new RangeError("ciphered APDU has a noncanonical A-XDR length");
    }
    return { length, offset: 2 + count };
}

function encryptGloAPDU(systemTitle, frameCounter, encryptionKey, authenticationKey, plaintext) {
    const apdu = decodeHex(plaintext, "plaintext");
    if (!apdu.length || !GLO_TAGS.has(apdu[0])) {
        throw new RangeError("unsupported plaintext APDU tag for global ciphering");
    }
    const counter = decodeHex(frameCounter, "frameCounter", 4);
    const encrypted = Buffer.from(encryptAPDU(
        systemTitle, frameCounter, encryptionKey, authenticationKey, plaintext
    ), "hex");
    const body = Buffer.concat([Buffer.from([0x30]), counter, encrypted]);
    return Buffer.concat([
        Buffer.from([GLO_TAGS.get(apdu[0])]), encodeAxdrLength(body.length), body,
    ]).toString("hex");
}

function checkLastCounter(frameCounter, lastCounter) {
    if (lastCounter !== undefined) {
        const previous = decodeHex(lastCounter, "lastCounter", 4);
        if (Buffer.compare(Buffer.from(frameCounter, "hex"), previous) <= 0) {
            throw new RangeError("frame counter must exceed lastCounter");
        }
    }
}

function decryptGloAPDU(systemTitle, encryptionKey, authenticationKey, cipheredApdu, lastCounter) {
    const data = decodeHex(cipheredApdu, "cipheredApdu");
    if (!data.length || !PLAIN_TAGS.has(data[0])) {
        throw new RangeError("unsupported global ciphering APDU tag");
    }
    const { length, offset } = decodeAxdrLength(data);
    if (length !== data.length - offset || length < 18) {
        throw new RangeError("ciphered APDU has an invalid body length");
    }
    if (data[offset] !== 0x30) {
        throw new RangeError("only security suite 0 authenticated encryption (0x30) is supported");
    }
    const frameCounter = data.subarray(offset + 1, offset + 5).toString("hex");
    const apdu = decryptAPDU(
        systemTitle, frameCounter, encryptionKey, authenticationKey,
        data.subarray(offset + 5).toString("hex")
    );
    if (Buffer.from(apdu, "hex")[0] !== PLAIN_TAGS.get(data[0])) {
        throw new RangeError("ciphered APDU tag does not match plaintext service");
    }
    checkLastCounter(frameCounter, lastCounter);
    return { frameCounter, apdu };
}

function authenticateGloAPDU(systemTitle, frameCounter, encryptionKey, authenticationKey, plaintext) {
    const { iv, key, authKey } = parameters(
        systemTitle, frameCounter, encryptionKey, authenticationKey
    );
    const apdu = decodeHex(plaintext, "plaintext");
    if (!apdu.length || !GLO_TAGS.has(apdu[0])) {
        throw new RangeError("unsupported plaintext APDU tag for global ciphering");
    }
    const cipher = crypto.createCipheriv("aes-128-gcm", key, iv, {
        authTagLength: TAG_LENGTH,
    });
    cipher.setAAD(Buffer.concat([Buffer.from(SECURITY_HEADER.auth, "hex"), authKey, apdu]));
    cipher.final();
    const body = Buffer.concat([
        Buffer.from([0x10]), iv.subarray(8), apdu, cipher.getAuthTag(),
    ]);
    return Buffer.concat([
        Buffer.from([GLO_TAGS.get(apdu[0])]), encodeAxdrLength(body.length), body,
    ]).toString("hex");
}

function verifyGloAPDU(systemTitle, encryptionKey, authenticationKey, authenticatedApdu, lastCounter) {
    const data = decodeHex(authenticatedApdu, "authenticatedApdu");
    if (!data.length || !PLAIN_TAGS.has(data[0])) {
        throw new RangeError("unsupported global ciphering APDU tag");
    }
    const { length, offset } = decodeAxdrLength(data);
    if (length !== data.length - offset || length < 18) {
        throw new RangeError("authenticated APDU has an invalid body length");
    }
    if (data[offset] !== 0x10) {
        throw new RangeError("only security suite 0 authentication-only (0x10) is supported");
    }
    const frameCounter = data.subarray(offset + 1, offset + 5).toString("hex");
    const apdu = data.subarray(offset + 5, data.length - TAG_LENGTH);
    const tag = data.subarray(data.length - TAG_LENGTH);
    const { iv, key, authKey } = parameters(
        systemTitle, frameCounter, encryptionKey, authenticationKey
    );
    const decipher = crypto.createDecipheriv("aes-128-gcm", key, iv, {
        authTagLength: TAG_LENGTH,
    });
    decipher.setAAD(Buffer.concat([Buffer.from(SECURITY_HEADER.auth, "hex"), authKey, apdu]));
    decipher.setAuthTag(tag);
    decipher.final();
    if (apdu[0] !== PLAIN_TAGS.get(data[0])) {
        throw new RangeError("authenticated APDU tag does not match plaintext service");
    }
    checkLastCounter(frameCounter, lastCounter);
    return { frameCounter, apdu: apdu.toString("hex") };
}

module.exports = {
    TAG_LENGTH,
    SECURITY_HEADER,
    createIV,
    encryptAPDU,
    decryptAPDU,
    authAPDU,
    verifyAuthAPDU,
    encryptGloAPDU,
    decryptGloAPDU,
    authenticateGloAPDU,
    verifyGloAPDU,
};
