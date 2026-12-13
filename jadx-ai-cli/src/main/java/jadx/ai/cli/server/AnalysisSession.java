package jadx.ai.cli.server;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.ai.cli.daemon.DaemonCache;

/**
 * An isolated analysis session for a single APK.
 * Each session holds its own JadxDecompiler and cache — no cross-session interference.
 */
public class AnalysisSession {

	private final String sessionId;
	private final String inputPath;
	private final JadxDecompiler decompiler;
	private final DaemonCache cache;
	private final long createdAt;
	private final boolean ownsDecompiler;
	private long lastAccessedAt;

	public AnalysisSession(String sessionId, String inputPath, JadxArgs jadxArgs) throws Exception {
		this(sessionId, inputPath, new JadxDecompiler(jadxArgs), true);
		this.decompiler.load();
	}

	/**
	 * Wrap an already-loaded decompiler owned by someone else (the JADX GUI's live
	 * {@code JadxDecompiler}). The caller keeps ownership: {@link #close()} must not close a
	 * decompiler this session did not create, or stopping the analysis server would tear down
	 * the GUI the user is working in.
	 */
	public AnalysisSession(String sessionId, String inputPath, JadxDecompiler external) {
		this(sessionId, inputPath, external, false);
	}

	private AnalysisSession(String sessionId, String inputPath, JadxDecompiler decompiler, boolean ownsDecompiler) {
		this.sessionId = sessionId;
		this.inputPath = inputPath;
		this.decompiler = decompiler;
		this.ownsDecompiler = ownsDecompiler;
		this.cache = new DaemonCache(5 * 60_000, 500); // 5min TTL, 500 entries
		this.createdAt = System.currentTimeMillis();
		this.lastAccessedAt = this.createdAt;
	}

	/** Whether this session created (and therefore must close) its decompiler. */
	public boolean isOwnsDecompiler() {
		return ownsDecompiler;
	}

	public String getSessionId() {
		return sessionId;
	}

	public String getInputPath() {
		return inputPath;
	}

	public JadxDecompiler getDecompiler() {
		touch();
		return decompiler;
	}

	public DaemonCache getCache() {
		touch();
		return cache;
	}

	public long getCreatedAt() {
		return createdAt;
	}

	public long getLastAccessedAt() {
		return lastAccessedAt;
	}

	public int getClassCount() {
		return decompiler.getClasses().size();
	}

	public long getMemoryEstimateMB() {
		return (Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()) / (1024 * 1024);
	}

	public void touch() {
		this.lastAccessedAt = System.currentTimeMillis();
	}

	public Map<String, Object> toStatusMap() {
		Map<String, Object> status = new HashMap<>();
		status.put("sessionId", sessionId);
		status.put("inputPath", inputPath);
		status.put("classCount", getClassCount());
		status.put("createdAt", createdAt);
		status.put("lastAccessedAt", lastAccessedAt);
		DaemonCache.CacheStats cacheStats = cache.getStats();
		status.put("cacheSize", cacheStats.size);
		status.put("cacheHitRate", String.format("%.2f%%", cacheStats.hitRate * 100));
		return status;
	}

	public void close() {
		if (ownsDecompiler) {
			try {
				decompiler.close();
			} catch (Exception ignored) {
			}
		}
		cache.invalidateAll();
	}
}
