using Org.BouncyCastle.Crypto;

namespace DlmsCryptoTool.Tests;

[TestClass]
public sealed class GreenBookTests
{
    private const string EncryptionKey =
        "000102030405060708090A0B0C0D0E0F";
    private const string AuthenticationKey =
        "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF";
    private const string SystemTitle =
        "4D4D4D0000BC614E";
    private const string FrameCounter =
        "01234567";
    private const string Plaintext =
        "C0010000080000010000FF0200";
    private const string CiphertextWithTag =
        "411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b";

    [TestMethod]
    public void Table40_EncryptsApdu()
    {
        string actual = DlmsCrypto.EncryptApdu(
            SystemTitle, FrameCounter, EncryptionKey,
            AuthenticationKey, Plaintext);

        Assert.AreEqual(CiphertextWithTag, actual);
    }

    [TestMethod]
    public void Table40_DecryptsApdu()
    {
        string actual = DlmsCrypto.DecryptApdu(
            SystemTitle, FrameCounter, EncryptionKey,
            AuthenticationKey, CiphertextWithTag);

        Assert.AreEqual(Plaintext.ToLowerInvariant(), actual);
    }

    [TestMethod]
    public void Table43_ClientHlsGmac()
    {
        string actual = DlmsCrypto.AuthApdu(
            "4D4D4D0000000001", "00000001",
            EncryptionKey, AuthenticationKey,
            "503677524A323146");

        Assert.AreEqual("1a52fe7dd3e72748973c1e28", actual);
    }

    [TestMethod]
    public void Table43_ServerHlsGmac()
    {
        string actual = DlmsCrypto.AuthApdu(
            SystemTitle, FrameCounter,
            EncryptionKey, AuthenticationKey,
            "4B35366956616759");

        Assert.AreEqual("fe1466afb3dbcd4f9389e2b7", actual);
    }

    [TestMethod]
    public void Table40_RejectsModifiedTag()
    {
        string modified = CiphertextWithTag[..^1] + "0";

        Assert.Throws<InvalidCipherTextException>(() =>
        {
            DlmsCrypto.DecryptApdu(
                SystemTitle, FrameCounter, EncryptionKey,
                AuthenticationKey, modified);
        });
    }
}