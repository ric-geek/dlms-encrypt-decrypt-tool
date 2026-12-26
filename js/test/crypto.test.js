"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { encryptAPDU, decryptAPDU, encryptGloAPDU, decryptGloAPDU, authenticateGloAPDU, verifyGloAPDU, authAPDU, verifyAuthAPDU } = require("../src/crypto");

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

test("Green Book Table 40: complete glo-get-request", () => {
    const title = "4D4D4D0000BC614E";
    const counter = "01234567";
    const apdu = "C0010000080000010000FF0200";
    const complete = "C81E3001234567411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B";
    assert.equal(encryptGloAPDU(title, counter, EK, AK, apdu).toUpperCase(), complete);
    assert.deepEqual(decryptGloAPDU(title, EK, AK, complete), {
        frameCounter: counter,
        apdu: apdu.toLowerCase(),
    });
});

test("glo envelope rejects malformed fields and altered tag", () => {
    const title = "4D4D4D0000BC614E";
    const complete = "C81E3001234567411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B";
    for (const value of [
        "C81D" + complete.slice(4),
        "C880" + complete.slice(4),
        "C8811E" + complete.slice(4),
        "C81E20" + complete.slice(6),
        "C91E" + complete.slice(4),
        complete.slice(0, -2),
        complete + "00",
    ]) {
        assert.throws(() => decryptGloAPDU(title, EK, AK, value));
    }
    assert.throws(() => decryptGloAPDU(title, EK, AK, complete.slice(0, -2) + "00"));
    assert.throws(() => decryptGloAPDU(title, EK, AK, complete.slice(0, 12) + "66" + complete.slice(14)));
    assert.throws(() => encryptGloAPDU(title, "01234567", EK, AK, "D001"), RangeError);
});

test("glo envelope encodes long A-XDR lengths", () => {
    const title = "4D4D4D0000BC614E";
    const apdu = "C0" + "00".repeat(127);
    const complete = encryptGloAPDU(title, "01234567", EK, AK, apdu);
    assert.ok(complete.startsWith("c881913001234567"));
    assert.deepEqual(decryptGloAPDU(title, EK, AK, complete), {
        frameCounter: "01234567", apdu: apdu.toLowerCase(),
    });
    const largerApdu = "C4" + "00".repeat(239);
    const larger = encryptGloAPDU(title, "01234568", EK, AK, largerApdu);
    assert.ok(larger.startsWith("cc8201013001234568"));
    assert.deepEqual(decryptGloAPDU(title, EK, AK, larger), {
        frameCounter: "01234568", apdu: largerApdu.toLowerCase(),
    });
});

test("Green Book Table 40: authentication-only complete glo-get-request", () => {
    const title = "4D4D4D0000BC614E";
    const counter = "01234567";
    const apdu = "C0010000080000010000FF0200";
    const complete = "C81E1001234567C0010000080000010000FF020006725D910F9221D263877516";
    assert.equal(authenticateGloAPDU(title, counter, EK, AK, apdu).toUpperCase(), complete);
    assert.deepEqual(verifyGloAPDU(title, EK, AK, complete), { frameCounter: counter, apdu: apdu.toLowerCase() });
    assert.throws(() => decryptGloAPDU(title, EK, AK, complete));
});

test("authentication-only glo rejects tampering and malformed envelopes", () => {
    const title = "4D4D4D0000BC614E";
    const complete = "C81E1001234567C0010000080000010000FF020006725D910F9221D263877516";
    for (const value of [
        "C81D" + complete.slice(4), "C880" + complete.slice(4),
        "C8811E" + complete.slice(4), "C81E30" + complete.slice(6),
        "C91E" + complete.slice(4), complete.slice(0, -2), complete + "00",
        complete.slice(0, 16) + "02" + complete.slice(18),
        complete.slice(0, -2) + "00", complete.slice(0, 12) + "66" + complete.slice(14),
    ]) {
        assert.throws(() => verifyGloAPDU(title, EK, AK, value));
    }
    assert.throws(() => authenticateGloAPDU(title, "01234567", EK, AK, "D001"), RangeError);
});

test("authentication-only glo encodes long A-XDR lengths", () => {
    const title = "4D4D4D0000BC614E";
    for (const [counter, apdu, prefix] of [
        ["01234567", "C0" + "00".repeat(127), "c881911001234567"],
        ["01234568", "C4" + "00".repeat(239), "cc8201011001234568"],
    ]) {
        const complete = authenticateGloAPDU(title, counter, EK, AK, apdu);
        assert.ok(complete.startsWith(prefix));
        assert.deepEqual(verifyGloAPDU(title, EK, AK, complete), { frameCounter: counter, apdu: apdu.toLowerCase() });
    }
});

test("glo receivers reject replayed and out-of-order frame counters", () => {
    const title = "4D4D4D0000BC614E";
    const counter = "01234567";
    const apdu = "C0010000080000010000FF0200";
    for (const [create, receive] of [
        [encryptGloAPDU, decryptGloAPDU],
        [authenticateGloAPDU, verifyGloAPDU],
    ]) {
        const complete = create(title, counter, EK, AK, apdu);
        assert.deepEqual(receive(title, EK, AK, complete, "01234566"), {
            frameCounter: counter, apdu: apdu.toLowerCase(),
        });
        for (const last of [counter, "01234568"]) {
            assert.throws(() => receive(title, EK, AK, complete, last), /frame counter must exceed lastCounter/);
        }
        for (const last of ["012345", "not-hex"]) {
            assert.throws(() => receive(title, EK, AK, complete, last));
        }
        assert.throws(() => receive(title, EK, AK, complete.slice(0, -2) + "00", counter));
    }
});
