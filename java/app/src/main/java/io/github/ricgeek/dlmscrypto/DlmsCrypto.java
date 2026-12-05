package io.github.ricgeek.dlmscrypto;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class DlmsCrypto {
    private static final int TAG_BYTES = 12;
    private static final HexFormat HEX = HexFormat.of();
    private static final SecureRandom RANDOM = new SecureRandom();

    private DlmsCrypto() {
    }

    public static String generateKey() {
        byte[] key = new byte[16];
        RANDOM.nextBytes(key);
        return HEX.formatHex(key);
    }

    public static String encryptApdu(
            String systemTitle, String frameCounter,
            String encryptionKey, String authenticationKey,
            String plaintext) throws GeneralSecurityException {
        Parameters parameters = readParameters(
                systemTitle, frameCounter, encryptionKey, authenticationKey);
        byte[] aad = makeAad((byte) 0x30, parameters.authenticationKey(), new byte[0]);
        byte[] input = parseHex(plaintext, "plaintext", -1);
        return HEX.formatHex(runGcm(Cipher.ENCRYPT_MODE, parameters, aad, input));
    }

    public static String decryptApdu(
            String systemTitle, String frameCounter,
            String encryptionKey, String authenticationKey,
            String ciphertextWithTag) throws GeneralSecurityException {
        Parameters parameters = readParameters(
                systemTitle, frameCounter, encryptionKey, authenticationKey);
        byte[] input = parseHex(ciphertextWithTag, "ciphertextWithTag", -1);
        if (input.length < TAG_BYTES) {
            throw new IllegalArgumentException(
                    "Ciphertext must include a 12-byte authentication tag.");
        }
        byte[] aad = makeAad((byte) 0x30, parameters.authenticationKey(), new byte[0]);
        return HEX.formatHex(runGcm(Cipher.DECRYPT_MODE, parameters, aad, input));
    }

    public static String authApdu(
            String systemTitle, String frameCounter,
            String encryptionKey, String authenticationKey,
            String challenge) throws GeneralSecurityException {
        Parameters parameters = readParameters(
                systemTitle, frameCounter, encryptionKey, authenticationKey);
        byte[] challengeBytes = parseHex(challenge, "challenge", -1);
        if (challengeBytes.length < 8 || challengeBytes.length > 64) {
            throw new IllegalArgumentException(
                    "Challenge must contain between 8 and 64 bytes.");
        }
        byte[] aad = makeAad((byte) 0x10, parameters.authenticationKey(), challengeBytes);
        return HEX.formatHex(runGcm(Cipher.ENCRYPT_MODE, parameters, aad, new byte[0]));
    }

    private static byte[] runGcm(
            int mode, Parameters parameters, byte[] aad, byte[] input)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
                mode,
                new SecretKeySpec(parameters.encryptionKey(), "AES"),
                new GCMParameterSpec(TAG_BYTES * 8, parameters.iv()));
        cipher.updateAAD(aad);
        return cipher.doFinal(input);
    }

    private static Parameters readParameters(
            String systemTitle, String frameCounter,
            String encryptionKey, String authenticationKey) {
        byte[] title = parseHex(systemTitle, "systemTitle", 8);
        byte[] counter = parseHex(frameCounter, "frameCounter", 4);
        byte[] key = parseHex(encryptionKey, "encryptionKey", 16);
        byte[] authKey = parseHex(authenticationKey, "authenticationKey", 16);

        byte[] iv = new byte[12];
        System.arraycopy(title, 0, iv, 0, title.length);
        System.arraycopy(counter, 0, iv, title.length, counter.length);
        return new Parameters(iv, key, authKey);
    }

    private static byte[] makeAad(byte control, byte[] authKey, byte[] extra) {
        byte[] aad = new byte[1 + authKey.length + extra.length];
        aad[0] = control;
        System.arraycopy(authKey, 0, aad, 1, authKey.length);
        System.arraycopy(extra, 0, aad, 1 + authKey.length, extra.length);
        return aad;
    }

    private static byte[] parseHex(String value, String name, int expectedBytes) {
        if (value == null) {
            throw new IllegalArgumentException(name + " is required.");
        }

        byte[] bytes;
        try {
            bytes = HEX.parseHex(value);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                    name + " must contain hexadecimal bytes.", exception);
        }

        if (expectedBytes >= 0 && bytes.length != expectedBytes) {
            throw new IllegalArgumentException(
                    name + " must contain exactly " + expectedBytes + " bytes.");
        }
        return bytes;
    }

    private record Parameters(
            byte[] iv, byte[] encryptionKey, byte[] authenticationKey) {
    }
}