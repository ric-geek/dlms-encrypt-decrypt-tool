package io.github.ricgeek.dlmscrypto;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public final class DlmsCli {
    private DlmsCli() {
    }

    public static void main(String[] args) {
        int exitCode = run(args);
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    private static int run(String[] args) {
        if (args.length == 0) {
            printUsage();
            return 1;
        }
        if (args[0].equals("--help") || args[0].equals("-h")) {
            printUsage();
            return 0;
        }

        try {
            String command = args[0];
            List<String> positional = new ArrayList<>();
            String infile = null;
            String outfile = null;

            for (int i = 1; i < args.length; i++) {
                String item = args[i];

                if (item.equals("--infile") || item.equals("--outfile")) {
                    if (i + 1 >= args.length) {
                        throw new IllegalArgumentException(item + " requires a path.");
                    }
                    String path = args[++i];

                    if (item.equals("--infile")) {
                        if (infile != null) {
                            throw new IllegalArgumentException(
                                    "--infile specified more than once.");
                        }
                        infile = path;
                    } else {
                        if (outfile != null) {
                            throw new IllegalArgumentException(
                                    "--outfile specified more than once.");
                        }
                        outfile = path;
                    }
                } else if (item.startsWith("-")) {
                    throw new IllegalArgumentException("Unknown option: " + item);
                } else {
                    positional.add(item);
                }
            }

            String result = switch (command) {
                case "key" -> {
                    if (!positional.isEmpty() || infile != null || outfile != null) {
                        throw new IllegalArgumentException(
                                "key does not accept arguments or file options.");
                    }
                    yield DlmsCrypto.generateKey();
                }
                case "encrypt", "decrypt" -> {
                    if (positional.size() < 4 || positional.size() > 5) {
                        throw new IllegalArgumentException(
                                command + " requires four parameters and an APDU or --infile.");
                    }
                    String value = positional.size() == 5 ? positional.get(4) : null;
                    String input = readInput(value, infile);

                    yield command.equals("encrypt")
                            ? DlmsCrypto.encryptApdu(
                            positional.get(0), positional.get(1),
                            positional.get(2), positional.get(3), input)
                            : DlmsCrypto.decryptApdu(
                            positional.get(0), positional.get(1),
                            positional.get(2), positional.get(3), input);
                }
                case "auth" -> {
                    if (positional.size() != 5 || infile != null) {
                        throw new IllegalArgumentException(
                                "auth requires four parameters and a challenge.");
                    }
                    yield DlmsCrypto.authApdu(
                            positional.get(0), positional.get(1),
                            positional.get(2), positional.get(3),
                            positional.get(4));
                }
                default -> throw new IllegalArgumentException(
                        "Unknown command: " + command);
            };

            if (outfile == null) {
                System.out.println(result);
            } else {
                Files.writeString(
                        Path.of(outfile), result + System.lineSeparator(),
                        StandardCharsets.UTF_8);
            }
            return 0;
        } catch (Exception exception) {
            System.err.println("Error: " + exception.getMessage());
            return 1;
        }
    }

    private static String readInput(String value, String infile) throws IOException {
        if (value != null && infile != null) {
            throw new IllegalArgumentException(
                    "Provide either an APDU or --infile, not both.");
        }
        if (value == null && infile == null) {
            throw new IllegalArgumentException("Provide an APDU or --infile.");
        }
        return infile == null
                ? value
                : Files.readString(Path.of(infile), StandardCharsets.UTF_8).strip();
    }

    private static void printUsage() {
        System.out.println("Usage:");
        System.out.println("  java -jar <jar> key");
        System.out.println(
                "  java -jar <jar> encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path>] [--outfile <path>]");
        System.out.println(
                "  java -jar <jar> decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path>] [--outfile <path>]");
        System.out.println(
                "  java -jar <jar> auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]");
    }
}