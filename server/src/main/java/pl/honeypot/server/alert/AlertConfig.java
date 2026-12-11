package pl.honeypot.server.alert;

import java.util.Arrays;
import java.util.List;
import java.util.Properties;

// The alert.* keys of collector.properties. Disabled unless alert.enabled=true; when enabled,
// a missing host, sender or recipient fails startup instead of silently sending nothing.
public record AlertConfig(boolean enabled, String host, int port, boolean starttls, String user, String password,
                          String from, List<String> to, int maxPerHour, int cooldownMinutes,
                          int agentSilenceMinutes) {

    public static AlertConfig from(Properties p) {
        boolean enabled = Boolean.parseBoolean(p.getProperty("alert.enabled", "false").trim());
        String host = p.getProperty("alert.smtp.host", "").trim();
        String from = p.getProperty("alert.from", "").trim();
        List<String> to = Arrays.stream(p.getProperty("alert.to", "").split(","))
                .map(String::trim).filter(s -> !s.isEmpty()).toList();
        AlertConfig c = new AlertConfig(enabled, host,
                wholeNumber(p, "alert.smtp.port", "25"),
                Boolean.parseBoolean(p.getProperty("alert.smtp.starttls", "false").trim()),
                p.getProperty("alert.smtp.user", "").trim(),
                p.getProperty("alert.smtp.password", ""),
                from, to,
                wholeNumber(p, "alert.max_per_hour", "60"),
                wholeNumber(p, "alert.cooldown_minutes", "10"),
                wholeNumber(p, "alert.agent_silence_minutes", "5"));
        if (enabled) {
            require(!host.isEmpty(), "alert.smtp.host");
            require(!from.isEmpty(), "alert.from");
            require(!to.isEmpty(), "alert.to");
            require(c.maxPerHour() > 0, "alert.max_per_hour");
            require(c.cooldownMinutes() >= 0, "alert.cooldown_minutes");
            require(c.agentSilenceMinutes() >= 0, "alert.agent_silence_minutes");
            require(c.user().isEmpty() || c.starttls(), "alert.smtp.starttls (a login would send the password in the clear)");
        }
        return c;
    }

    private static int wholeNumber(Properties p, String key, String fallback) {
        try {
            return Integer.parseInt(p.getProperty(key, fallback).trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be a whole number");
        }
    }

    private static void require(boolean ok, String key) {
        if (!ok) {
            throw new IllegalArgumentException(key + " is required when alert.enabled=true");
        }
    }
}
