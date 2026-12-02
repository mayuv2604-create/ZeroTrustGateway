package telemetry;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public class TelemetryLogger {

    private final AtomicInteger allowedCount = new AtomicInteger(0);
    private final AtomicInteger blockedCount = new AtomicInteger(0);
    private final List<String> recentEvents = Collections.synchronizedList(new ArrayList<>());
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    public void record(String path, String status, String reason) {
        if ("ALLOWED".equals(status)) {
            allowedCount.incrementAndGet();
        } else {
            blockedCount.incrementAndGet();
        }

        String time = LocalTime.now().format(TIME_FMT);
        String entry = String.format(
            "{\"time\": \"%s\", \"path\": \"%s\", \"status\": \"%s\", \"reason\": \"%s\"}",
            time, escape(path), escape(status), escape(reason)
        );

        synchronized (recentEvents) {
            recentEvents.add(0, entry);
            if (recentEvents.size() > 30) {
                recentEvents.remove(recentEvents.size() - 1);
            }
        }
    }

    public String toJson() {
        StringBuilder eventsJson = new StringBuilder("[");
        synchronized (recentEvents) {
            for (int i = 0; i < recentEvents.size(); i++) {
                if (i > 0) eventsJson.append(", ");
                eventsJson.append(recentEvents.get(i));
            }
        }
        eventsJson.append("]");

        return String.format(
            "{\"allowed\": %d, \"blocked\": %d, \"total\": %d, \"events\": %s}",
            allowedCount.get(),
            blockedCount.get(),
            allowedCount.get() + blockedCount.get(),
            eventsJson.toString()
        );
    }

    private String escape(String value) {
        if (value == null) return "";
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}