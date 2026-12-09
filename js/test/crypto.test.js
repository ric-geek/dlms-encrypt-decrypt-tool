"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { encryptAPDU, decryptAPDU, authAPDU, verifyAuthAPDU } = require("../src/crypto");

const EK = "000102030405060708090A0B0C0D0E0F";
const AK = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF";

test("Green Book Table 40: authenticated encryption and decryption", () => {
    const title = "4D4D4D0000BC614E";
    const counter = "01234567";
    const apdu = "C0010000080000010000FF0200";
    const expected = "411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B";

    const encrypted = encryptAPDU(title, counter, EK, AK, apdu);
    assert.equal(encrypted.toUpperCase(), expected);
    assert.equal(
        decryptAPDU(title, counter, EK, AK, encrypted).toUpperCase(),
        apdu
    );
});

test("Green Book Table 43: client HLS-GMAC", () => {
    const tag = authAPDU(
        "4D4D4D0000000001", "00000001", EK, AK, "503677524A323146"
    );
    assert.equal(tag.toUpperCase(), "1A52FE7DD3E72748973C1E28");
});

test("Green Book Table 43: server HLS-GMAC", () => {
    const tag = authAPDU(
        "4D4D4D0000BC614E", "01234567", EK, AK, "4B35366956616759"
    );
    assert.equal(tag.toUpperCase(), "FE1466AFB3DBCD4F9389E2B7");
});

test("Table 43: verifies HLS-GMAC and rejects modified inputs", () => {
    const title = "4D4D4D0000000001";
    const counter = "00000001";
    const challenge = "503677524A323146";
    const tag = "1A52FE7DD3E72748973C1E28";

    assert.equal(verifyAuthAPDU(title, counter, EK, AK, challenge, tag), true);
    assert.equal(verifyAuthAPDU("4D4D4D0000BC614E", "01234567", EK, AK, "4B35366956616759", "FE1466AFB3DBCD4F9389E2B7"), true);
    assert.equal(verifyAuthAPDU(title, counter, EK, AK, challenge, "1A52FE7DD3E72748973C1E20"), false);
    assert.equal(verifyAuthAPDU(title, counter, EK, AK, "503677524A323147", tag), false);
    assert.throws(() => verifyAuthAPDU(title, counter, EK, AK, challenge, "ABCD"), RangeError);
});

test("Table 40: rejects a modified authentication tag", () => {
    const title = "4D4D4D0000BC614E";
    const counter = "01234567";
    const encrypted = encryptAPDU(
        title, counter, EK, AK, "C0010000080000010000FF0200"
    );
    const replacement = encrypted.at(-1) === "0" ? "1" : "0";
    const tampered = encrypted.slice(0, -1) + replacement;

    assert.throws(() => decryptAPDU(title, counter, EK, AK, tampered));
});
