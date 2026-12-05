using DlmsCryptoTool;

namespace DlmsCli;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            PrintUsage();
            return 1;
        }

        string command = args[0];
        if (command is "--help" or "-h")
        {
            PrintUsage();
            return 0;
        }

        try
        {
            var positional = new List<string>();
            string? infile = null;
            string? outfile = null;

            for (int i = 1; i < args.Length; i++)
            {
                string item = args[i];

                if (item is "--infile" or "--outfile")
                {
                    if (i + 1 >= args.Length)
                        throw new ArgumentException($"{item} requires a path.");

                    string path = args[++i];

                    if (item == "--infile")
                    {
                        if (infile is not null)
                            throw new ArgumentException("--infile specified more than once.");
                        infile = path;
                    }
                    else
                    {
                        if (outfile is not null)
                            throw new ArgumentException("--outfile specified more than once.");
                        outfile = path;
                    }
                }
                else if (item.StartsWith('-'))
                {
                    throw new ArgumentException($"Unknown option: {item}");
                }
                else
                {
                    positional.Add(item);
                }
            }

            string result;

            switch (command)
            {
                case "key":
                    if (positional.Count != 0 || infile is not null || outfile is not null)
                        throw new ArgumentException(
                            "key does not accept arguments or file options.");

                    result = DlmsCrypto.GenerateKey();
                    break;

                case "encrypt":
                case "decrypt":
                    if (positional.Count is < 4 or > 5)
                        throw new ArgumentException(
                            $"{command} requires four parameters and an APDU or --infile.");

                    string input = ReadInput(
                        positional.Count == 5 ? positional[4] : null,
                        infile);

                    result = command == "encrypt"
                        ? DlmsCrypto.EncryptApdu(
                            positional[0], positional[1], positional[2],
                            positional[3], input)
                        : DlmsCrypto.DecryptApdu(
                            positional[0], positional[1], positional[2],
                            positional[3], input);
                    break;

                case "auth":
                    if (positional.Count != 5 || infile is not null)
                        throw new ArgumentException(
                            "auth requires four parameters and a challenge.");

                    result = DlmsCrypto.AuthApdu(
                        positional[0], positional[1], positional[2],
                        positional[3], positional[4]);
                    break;

                default:
                    throw new ArgumentException($"Unknown command: {command}");
            }

            if (outfile is null)
                Console.WriteLine(result);
            else
                File.WriteAllText(outfile, result + Environment.NewLine);

            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine($"Error: {exception.Message}");
            return 1;
        }
    }

    private static string ReadInput(string? value, string? infile)
    {
        if (value is not null && infile is not null)
            throw new ArgumentException("Provide either an APDU or --infile, not both.");

        if (value is null && infile is null)
            throw new ArgumentException("Provide an APDU or --infile.");

        return infile is null
            ? value!
            : File.ReadAllText(infile).Trim();
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Usage:");
        Console.WriteLine("  dlmscli key");
        Console.WriteLine(
            "  dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path>] [--outfile <path>]");
        Console.WriteLine(
            "  dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path>] [--outfile <path>]");
        Console.WriteLine(
            "  dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]");
    }
}