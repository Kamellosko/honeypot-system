package pl.honeypot.server.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class JsonlLogTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @TempDir
    Path dir;

    private List<Long> ids(JsonlLog log) {
        List<Long> out = new ArrayList<>();
        log.forEach(n -> out.add(n.get("id").asLong()));
        return out;
    }

    @Test
    void idsSurviveRestart() throws Exception {
        Path f = dir.resolve("l.jsonl");
        JsonlLog a = new JsonlLog(f, mapper, "id");
        a.append(Map.of("x", 1));
        a.append(Map.of("x", 2));
        JsonlLog b = new JsonlLog(f, mapper, "id");
        assertEquals(3, b.append(Map.of("x", 3)).get("id").asLong());
        assertEquals(List.of(1L, 2L, 3L), ids(b));
    }

    @Test
    void truncatedTailIsRepairedSoNextRecordIsNotGlued() throws Exception {
        Path f = dir.resolve("l.jsonl");
        new JsonlLog(f, mapper, "id").append(Map.of("x", 1));
        Files.write(f, "{\"id\":2,\"x\"".getBytes(StandardCharsets.UTF_8),
                java.nio.file.StandardOpenOption.APPEND);
        JsonlLog log = new JsonlLog(f, mapper, "id");
        log.append(Map.of("x", 3));
        assertEquals(List.of(1L, 2L), ids(log), "fragment dropped, new record readable");
    }

    @Test
    void garbageAndBlankLinesAreSkipped() throws Exception {
        Path f = dir.resolve("l.jsonl");
        Files.writeString(f, "{\"id\":1}\n\nnot json\n{\"id\":4}\n");
        assertEquals(List.of(1L, 4L), ids(new JsonlLog(f, mapper, "id")));
    }

    @Test
    void newestFirstStopsWhenVisitorReturnsFalse() throws Exception {
        JsonlLog log = new JsonlLog(dir.resolve("l.jsonl"), mapper, "id");
        for (int i = 0; i < 5; i++) {
            log.append(Map.of("x", i));
        }
        List<Long> seen = new ArrayList<>();
        log.readNewestFirst(n -> {
            seen.add(n.get("id").asLong());
            return seen.size() < 2;
        });
        assertEquals(List.of(5L, 4L), seen);
    }

    @Test
    void concurrentAppendsGiveUniqueIdsAndWholeLines() throws Exception {
        Path f = dir.resolve("l.jsonl");
        JsonlLog log = new JsonlLog(f, mapper, "id");
        var pool = Executors.newFixedThreadPool(8);
        for (int i = 0; i < 200; i++) {
            int n = i;
            pool.submit(() -> log.append(Map.of("x", n, "pad", "y".repeat(2000))));
        }
        pool.shutdown();
        assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS));
        List<Long> ids = ids(log);
        assertEquals(200, ids.size());
        assertEquals(200, ids.stream().distinct().count());
        for (String line : Files.readAllLines(f)) {
            JsonNode n = mapper.readTree(line);
            assertEquals(2000, n.get("pad").asText().length());
        }
    }
}
