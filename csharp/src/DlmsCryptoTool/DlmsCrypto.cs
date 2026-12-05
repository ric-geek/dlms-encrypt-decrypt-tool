using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace DlmsCryptoTool;

public static class DlmsCrypto
{
    private const int TagLength = 12;

    public static string GenerateKey()
    {
        return ToHex(RandomNumberGenerator.GetBytes(16));
    }

    public static string EncryptApdu(
        string systemTitle,
        string frameCounter,
        string encryptionKey,
        string authenticationKey,
        string plaintext)
    {
        var (iv, key, authKey) = ReadParameters(
            systemTitle, frameCounter, encryptionKey, authenticationKey);

        byte[] input = ParseHex(plaintext, nameof(plaintext));
        byte[] aad = MakeAad(0x30, authKey, Array.Empty<byte>());

        return ToHex(RunGcm(true, iv, key, aad, input));
    }

    public static string DecryptApdu(
        string systemTitle,
        string frameCounter,
        string encryptionKey,
        string authenticationKey,
        string ciphertextWithTag)
    {
        var (iv, key, authKey) = ReadParameters(
            systemTitle, frameCounter, encryptionKey, authenticationKey);

        byte[] input = ParseHex(ciphertextWithTag, nameof(ciphertextWithTag));
        if (input.Length < TagLength)
        {
            throw new ArgumentException(
                "Ciphertext must include a 12-byte authentication tag.",
                nameof(ciphertextWithTag));
        }

        byte[] aad = MakeAad(0x30, authKey, Array.Empty<byte>());
        return ToHex(RunGcm(false, iv, key, aad, input));
    }

    public static string AuthApdu(
        string systemTitle,
        string frameCounter,
        string encryptionKey,
        string authenticationKey,
        string challenge)
    {
        var (iv, key, authKey) = ReadParameters(
            systemTitle, frameCounter, encryptionKey, authenticationKey);

        byte[] challengeBytes = ParseHex(challenge, nameof(challenge));
        if (challengeBytes.Length is < 8 or > 64)
        {
            throw new ArgumentException(
                "Challenge must contain between 8 and 64 bytes.",
                nameof(challenge));
        }

        byte[] aad = MakeAad(0x10, authKey, challengeBytes);
        return ToHex(RunGcm(true, iv, key, aad, Array.Empty<byte>()));
    }

    private static byte[] RunGcm(
        bool encrypt,
        byte[] iv,
        byte[] key,
        byte[] aad,
        byte[] input)
    {
        var gcm = new GcmBlockCipher(AesUtilities.CreateEngine());
        gcm.Init(
            encrypt,
            new AeadParameters(
                new KeyParameter(key),
                TagLength * 8,
                iv,
                aad));

        byte[] output = new byte[gcm.GetOutputSize(input.Length)];
        int length = gcm.ProcessBytes(input, 0, input.Length, output, 0);
        length += gcm.DoFinal(output, length);

        return output.AsSpan(0, length).ToArray();
    }

    private static (
        byte[] Iv,
        byte[] EncryptionKey,
        byte[] AuthenticationKey) ReadParameters(
            string systemTitle,
            string frameCounter,
            string encryptionKey,
            string authenticationKey)
    {
        byte[] title = ParseHex(systemTitle, nameof(systemTitle), 8);
        byte[] counter = ParseHex(frameCounter, nameof(frameCounter), 4);
        byte[] key = ParseHex(encryptionKey, nameof(encryptionKey), 16);
        byte[] authKey = ParseHex(authenticationKey, nameof(authenticationKey), 16);

        byte[] iv = new byte[12];
        Buffer.BlockCopy(title, 0, iv, 0, title.Length);
        Buffer.BlockCopy(counter, 0, iv, title.Length, counter.Length);

        return (iv, key, authKey);
    }

    private static byte[] MakeAad(
        byte securityControl,
        byte[] authenticationKey,
        byte[] extra)
    {
        byte[] aad = new byte[1 + authenticationKey.Length + extra.Length];
        aad[0] = securityControl;

        Buffer.BlockCopy(
            authenticationKey, 0, aad, 1, authenticationKey.Length);
        Buffer.BlockCopy(
            extra, 0, aad, 1 + authenticationKey.Length, extra.Length);

        return aad;
    }

    private static byte[] ParseHex(
        string value,
        string name,
        int? expectedBytes = null)
    {
        ArgumentNullException.ThrowIfNull(value);

        byte[] bytes;
        try
        {
            bytes = Convert.FromHexString(value);
        }
        catch (FormatException exception)
        {
            throw new ArgumentException(
                $"{name} must contain hexadecimal bytes.",
                name,
                exception);
        }

        if (expectedBytes is int length && bytes.Length != length)
        {
            throw new ArgumentException(
                $"{name} must contain exactly {length} bytes.",
                name);
        }

        return bytes;
    }

    private static string ToHex(byte[] bytes)
    {
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}