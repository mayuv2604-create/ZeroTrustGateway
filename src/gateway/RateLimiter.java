package gateway;

import java.util.Deque;
import java.util.LinkedList;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

public class RateLimiter {

    private static final int DEFAULT_MAX_TRACKED_KEYS = 10_000;

    private final int maxRequests;
    private final long windowMillis;
    private final int maxTrackedKeys;
    private final Map<String, Deque<Long>> requestLogs = new ConcurrentHashMap<>();
    private final AtomicLong lastSweepMs = new AtomicLong(0);

    public RateLimiter(int maxRequests, long windowSeconds) {
        this(maxRequests, windowSeconds, DEFAULT_MAX_TRACKED_KEYS);
    }

    public RateLimiter(int maxRequests, long windowSeconds, int maxTrackedKeys) {
        this.maxRequests = maxRequests;
        this.windowMillis = Math.max(1L, windowSeconds * 1000L);
        this.maxTrackedKeys = Math.max(1, maxTrackedKeys);
    }

    // Sliding window check: allows up to `maxRequests` per `windowSeconds` per client IP
    public boolean isAllowed(String clientKey) {
        if (clientKey == null || clientKey.isBlank()) {
            return false;
        }
        long now = System.currentTimeMillis();

        if (!requestLogs.containsKey(clientKey)) {
            if (requestLogs.size() >= maxTrackedKeys) {
                pruneExpired(now);
                if (requestLogs.size() >= maxTrackedKeys) {
                    return false; // Fail-closed under IP-flood capacity exhaustion
                }
            }
        } else if (now - lastSweepMs.get() > windowMillis && requestLogs.size() > maxTrackedKeys / 2) {
            pruneExpired(now);
        }

        Deque<Long> timestamps = requestLogs.computeIfAbsent(clientKey, k -> new LinkedList<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && (now - timestamps.peekFirst()) > windowMillis) {
                timestamps.pollFirst();
            }
            if (timestamps.size() >= maxRequests) {
                return false;
            }
            timestamps.addLast(now);
            return true;
        }
    }

    public int getTrackedKeyCount() {
        return requestLogs.size();
    }

    private void pruneExpired(long now) {
        lastSweepMs.set(now);
        var it = requestLogs.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Deque<Long>> entry = it.next();
            Deque<Long> q = entry.getValue();
            synchronized (q) {
                while (!q.isEmpty() && (now - q.peekFirst()) > windowMillis) {
                    q.pollFirst();
                }
                if (q.isEmpty()) {
                    it.remove();
                }
            }
        }
    }
}