package pl.honeypot.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class VersionTest {
    @Test
    void pomVersionMatchesVersionFile() throws Exception {
        String file = Files.readString(Path.of("../VERSION")).trim();
        Matcher m = Pattern.compile("<artifactId>honeypot-server</artifactId>\\s*<version>([^<]+)</version>")
                .matcher(Files.readString(Path.of("pom.xml")));
        assertTrue(m.find());
        assertEquals(file, m.group(1));
    }
}
