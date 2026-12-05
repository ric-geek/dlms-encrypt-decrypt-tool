package io.github.ricgeek.dlmscrypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.GeneralSecurityException;
import org.junit.jupiter.api.Test;

class GreenBookTest {
    private static final String SYSTEM_TITLE = "4D4D4D0000BC614E";
    private static final String FRAME_COUNTER = "01234567";
    private static final String ENCRYPTION_KEY = "000102030405060708090A0B0C0D0E0F";
    private static final String AUTHENTICATION_KEY = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF";
    private static final String PLAINTEXT = "C0010000080000010000FF0200";
    private static final String CIPHERTEXT_WITH_TAG =
            "411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b";

    @Test
    void table40EncryptsApdu() throws GeneralSecurityException {
        assertEquals(CIPHERTEXT_WITH_TAG, DlmsCrypto.encryptApdu(
                SYSTEM_TITLE, FRAME_COUNTER, ENCRYPTION_KEY,
                AUTHENTICATION_KEY, PLAINTEXT));
    }

    @Test
    void table40DecryptsApdu() throws GeneralSecurityException {
        assertEquals(PLAINTEXT.toLowerCase(), DlmsCrypto.decryptApdu(
                SYSTEM_TITLE, FRAME_COUNTER, ENCRYPTION_KEY,
                AUTHENTICATION_KEY, CIPHERTEXT_WITH_TAG));
    }

    @Test
    void table43ClientHlsGmac() throws GeneralSecurityException {
        assertEquals("1a52fe7dd3e72748973c1e28", DlmsCrypto.authApdu(
                "4D4D4D0000000001", "00000001",
                ENCRYPTION_KEY, AUTHENTICATION_KEY, "503677524A323146"));
    }

    @Test
    void table43ServerHlsGmac() throws GeneralSecurityException {
        assertEquals("fe1466afb3dbcd4f9389e2b7", DlmsCrypto.authApdu(
                SYSTEM_TITLE, FRAME_COUNTER,
                ENCRYPTION_KEY, AUTHENTICATION_KEY, "4B35366956616759"));
    }

    @Test
    void table40RejectsModifiedTag() {
        String modified = CIPHERTEXT_WITH_TAG.substring(
                0, CIPHERTEXT_WITH_TAG.length() - 1) + "0";

        assertThrows(GeneralSecurityException.class, () -> DlmsCrypto.decryptApdu(
                SYSTEM_TITLE, FRAME_COUNTER, ENCRYPTION_KEY,
                AUTHENTICATION_KEY, modified));
    }
}