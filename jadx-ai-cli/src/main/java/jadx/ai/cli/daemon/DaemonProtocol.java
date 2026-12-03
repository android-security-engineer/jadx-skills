package jadx.ai.cli.daemon;

import java.util.Map;

public class DaemonProtocol {

	/** Single-APK daemon. Deliberately distinct from the multi-APK server port. */
	public static final int DEFAULT_PORT = 17530;

	/**
	 * Multi-APK {@code server} port. It used to share {@link #DEFAULT_PORT} with the daemon, and
	 * because both speak the same wire protocol the two modes were indistinguishable from the
	 * client side: starting a daemon first made {@code server status} report "running" (the
	 * daemon was answering) while {@code server session-list} failed with "Unknown command".
	 */
	public static final int SERVER_PORT = 17540;

	public static final String HOST = "127.0.0.1";

	/**
	 * Address the daemon/server listens on. Loopback by default: these services expose an entire
	 * decompiled application and accept commands over a plain, unauthenticated socket, so being
	 * reachable from the network would be a remote-code-ish exposure. An operator who really wants
	 * that must say so explicitly with {@code -Djadx.listen.bind}.
	 */
	public static String listenAddress() {
		String bind = System.getProperty("jadx.listen.bind");
		return bind == null || bind.isBlank() ? HOST : bind;
	}
	public static final String PROTOCOL_VERSION = "1.0";
	public static final String MAGIC = "JADX-AI-DAEMON";

	/** Service identity reported by {@code status}, so a client can tell which one answered. */
	public static final String SERVICE_DAEMON = "daemon";
	public static final String SERVICE_SERVER = "server";

	public static class Request {
		public String magic = MAGIC;
		public String version = PROTOCOL_VERSION;
		public String command;
		public Map<String, Object> args;
	}

	public static class Response {
		public boolean success;
		public Object data;
		public String error;
		public long latencyMs;
	}

	public static class CommandRequest extends Request {
		public CommandRequest(String cmd, Map<String, Object> args) {
			this.command = cmd;
			this.args = args;
		}
	}

	public static class StatusResponse {
		/** {@link #SERVICE_DAEMON} or {@link #SERVICE_SERVER}. */
		public String service;
		public String status;
		public String inputFile;
		public int classCount;
		public int methodCount;
		public long uptimeMs;
		public long memoryUsedMB;
	}
}
