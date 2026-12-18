package pl.honeypot.server;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;
import pl.honeypot.server.alert.AlertConfig;

// Server settings loaded from a .properties file.
//
// The receiver speaks HTTPS only: the C agent verifies the TLS chain and the
// receiver IP in the certificate SAN, and that verification cannot be turned
// off agent-side. So a keystore is mandatory.
public record ServerConfig(
        String bindAddress,
        int port,
        Path dataDir,
        Path keystore,
        String keystorePassword,
        Path dashboardDir,
        Set<String> confirmAccounts,
        Set<String> trustedAccounts,
        String breadcrumbMarker,
        AlertConfig alert,
        int cleanupContactDays,
        String ingestToken) {   // "" = agents need no secret

    public static ServerConfig load(Path file) throws IOException {
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(file)) {
            p.load(r);
        }

        String keystore = p.getProperty("server.keystore");
        if (keystore == null || keystore.isBlank()) {
            throw new IOException("server.keystore is required (PKCS12 with the TLS cert/key); "
                    + "run scripts/gen-certs.sh to create one");
        }

        String password = p.getProperty("server.keystore.password", "");
        if (password.isEmpty()) {
            throw new IOException("server.keystore.password must not be empty");
        }
        if (!Files.isRegularFile(Path.of(keystore))) {
            throw new IOException("keystore file not found: " + keystore);
        }

        Set<String> confirmAccounts = list(p.getProperty("detection.confirm.accounts", "backup_srv"));
        // Accounts allowed to log in without an alarm (the admin's key-only account); any other successful login is hostile.
        Set<String> trustedAccounts = list(p.getProperty("detection.trusted.accounts", "svc-admin"));
        String marker = p.getProperty("detection.breadcrumb.marker", "kopia_zapasowa.sh").trim();

        int cleanupDays = wholeNumber(p, "cleanup.contact_days", "7");   // 0 turns cleanup off
        // Optional shared secret for POST /events: a file with one line. Set but unreadable or empty is an error,
        // never a silent "no check".
        String ingestToken = "";
        String tokenFile = p.getProperty("server.ingest_token_file", "").trim();
        if (!tokenFile.isEmpty()) {
            try {
                ingestToken = Files.readString(Path.of(tokenFile)).trim();
            } catch (IOException e) {
                throw new IOException("server.ingest_token_file " + tokenFile + " cannot be read: " + e.getMessage());
            }
            if (ingestToken.length() < 16) {
                throw new IOException("server.ingest_token_file " + tokenFile + " must hold a secret of 16+ characters");
            }
        }

        return new ServerConfig(
                p.getProperty("server.bind", "127.0.0.1"),
                wholeNumber(p, "server.port", "8443"),
                Path.of(p.getProperty("data.dir", "data")),
                Path.of(keystore),
                p.getProperty("server.keystore.password", ""),
                Path.of(p.getProperty("dashboard.dir", "../dashboard")),
                confirmAccounts,
                trustedAccounts,
                marker,
                AlertConfig.from(p),
                cleanupDays,
                ingestToken);
    }

    private static Set<String> list(String csv) {
        return Arrays.stream(csv.split(",")).map(String::trim).filter(x -> !x.isEmpty()).collect(Collectors.toSet());
    }

    // A non-negative integer setting; a bad value names the key instead of dying with a bare NumberFormatException.
    private static int wholeNumber(Properties p, String key, String fallback) throws IOException {
        try {
            int n = Integer.parseInt(p.getProperty(key, fallback).trim());
            if (n >= 0) {
                return n;
            }
        } catch (NumberFormatException e) {
            // falls through to the message below
        }
        throw new IOException(key + " must be a whole number (>= 0)");
    }
}
