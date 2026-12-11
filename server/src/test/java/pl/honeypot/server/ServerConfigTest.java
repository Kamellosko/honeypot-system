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
        assertEquals("kopia_zapasowa.sh", c.breadcrumbMarker());
    }

    @Test
    void confirmAccountsAreTrimmedAndEmptyItemsDropped() throws Exception {
        ServerConfig c = ServerConfig.load(props("server.keystore=" + ks() + "\nserver.keystore.password=x\n"
                + "detection.confirm.accounts= a , ,b ,\ndetection.breadcrumb.marker= m.sh \n"));
        assertEquals(Set.of("a", "b"), c.confirmAccounts());
        assertEquals("m.sh", c.breadcrumbMarker());
    }

    @Test
    void nonNumericPortFailsLoudly() throws Exception {
        // Today this is a NumberFormatException, not an IOException with a hint about the key; see the report.
        assertThrows(Exception.class, () -> ServerConfig.load(
                props("server.keystore=" + ks() + "\nserver.keystore.password=x\nserver.port=abc\n")));
    }
}
