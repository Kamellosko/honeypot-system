package pl.honeypot.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ServerConfigTest {

    @TempDir
    Path dir;

    private Path props(String text) throws Exception {
        return Files.writeString(dir.resolve("c.properties"), text);
    }

    private String ks() throws Exception {
        return Files.writeString(dir.resolve("ks.p12"), "x").toString();   // load() only checks that the file exists
    }

    @Test
    void keystoreIsRequired() throws Exception {
        IOException e = assertThrows(IOException.class, () -> ServerConfig.load(props("server.keystore.password=x\n")));
        assertTrue(e.getMessage().contains("server.keystore is required"), e.getMessage());
    }

    @Test
    void keystorePasswordMustNotBeEmpty() throws Exception {
        String k = ks();
        assertThrows(IOException.class, () -> ServerConfig.load(props("server.keystore=" + k + "\n")));
        assertThrows(IOException.class,
                () -> ServerConfig.load(props("server.keystore=" + k + "\nserver.keystore.password=\n")));
    }

    @Test
    void missingKeystoreFileIsReported() throws Exception {
        IOException e = assertThrows(IOException.class, () -> ServerConfig.load(
                props("server.keystore=" + dir.resolve("nope.p12") + "\nserver.keystore.password=x\n")));
        assertTrue(e.getMessage().contains("not found"), e.getMessage());
    }

    @Test
    void defaultsApplyWhenOnlyTheKeystoreIsGiven() throws Exception {
        ServerConfig c = ServerConfig.load(props("server.keystore=" + ks() + "\nserver.keystore.password=x\n"));
        assertEquals("127.0.0.1", c.bindAddress());
        assertEquals(8443, c.port());
        assertEquals(Path.of("data"), c.dataDir());
        assertEquals(Set.of("backup_srv"), c.confirmAccounts());
        assertEquals(Set.of("svc-admin"), c.trustedAccounts());
        assertEquals("kopia_zapasowa.sh", c.breadcrumbMarker());
    }

    @Test
    void confirmAccountsAreTrimmedAndEmptyItemsDropped() throws Exception {
        ServerConfig c = ServerConfig.load(props("server.keystore=" + ks() + "\nserver.keystore.password=x\n"
                + "detection.confirm.accounts= a , ,b ,\ndetection.trusted.accounts= admin1 ,\ndetection.breadcrumb.marker= m.sh \n"));
        assertEquals(Set.of("a", "b"), c.confirmAccounts());
        assertEquals(Set.of("admin1"), c.trustedAccounts());
        assertEquals("m.sh", c.breadcrumbMarker());
    }

    @Test
    void nonNumericPortNamesTheKey() throws Exception {
        IOException e = assertThrows(IOException.class, () -> ServerConfig.load(
                props("server.keystore=" + ks() + "\nserver.keystore.password=x\nserver.port=abc\n")));
        assertTrue(e.getMessage().contains("server.port"), e.getMessage());
    }

    @Test
    void cleanupDaysDefaultsToSevenAndIsConfigurable() throws Exception {
        String base = "server.keystore=" + ks() + "\nserver.keystore.password=x\n";
        assertEquals(7, ServerConfig.load(props(base)).cleanupContactDays());
        assertEquals(0, ServerConfig.load(props(base + "cleanup.contact_days=0\n")).cleanupContactDays());
        assertEquals(30, ServerConfig.load(props(base + "cleanup.contact_days=30\n")).cleanupContactDays());
    }

    @Test
    void badCleanupDaysNamesTheKey() throws Exception {
        String base = "server.keystore=" + ks() + "\nserver.keystore.password=x\n";
        for (String bad : new String[] {"abc", "-1"}) {
            IOException e = assertThrows(IOException.class,
                    () -> ServerConfig.load(props(base + "cleanup.contact_days=" + bad + "\n")));
            assertTrue(e.getMessage().contains("cleanup.contact_days"), e.getMessage());
        }
    }

    @Test
    void ingestTokenIsReadFromItsFileAndRefusedWhenWeak() throws Exception {
        String k = ks();
        assertEquals("", ServerConfig.load(props("server.keystore=" + k + "\nserver.keystore.password=x\n")).ingestToken());
        Path tf = Files.writeString(dir.resolve("t"), "0123456789abcdef0123\n");
        assertEquals("0123456789abcdef0123", ServerConfig.load(props(
                "server.keystore=" + k + "\nserver.keystore.password=x\nserver.ingest_token_file=" + tf + "\n")).ingestToken());
        Path weak = Files.writeString(dir.resolve("w"), "short\n");
        assertThrows(IOException.class, () -> ServerConfig.load(props(
                "server.keystore=" + k + "\nserver.keystore.password=x\nserver.ingest_token_file=" + weak + "\n")));
        assertThrows(IOException.class, () -> ServerConfig.load(props(
                "server.keystore=" + k + "\nserver.keystore.password=x\nserver.ingest_token_file=" + dir.resolve("missing") + "\n")));
    }
}
