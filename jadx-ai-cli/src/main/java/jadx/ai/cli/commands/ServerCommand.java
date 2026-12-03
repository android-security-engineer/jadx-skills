package jadx.ai.cli.commands;

import java.io.File;
import java.util.HashMap;
import java.util.Map;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import jadx.ai.cli.daemon.DaemonClient;
import jadx.ai.cli.daemon.DaemonProtocol;
import jadx.ai.cli.output.JsonOutput;
import jadx.ai.cli.server.ServerCore;
import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;

/**
 * Manage the unified JADX analysis server with multi-APK support.
 *
 * Usage:
 *   jadx-ai server start app1.apk              # Start server, load app1.apk
 *   jadx-ai server start app2.apk --port 17531 # Start on different port, load app2.apk
 *   jadx-ai server start app.apk --http 8666   # ...and serve the HTTP/JSON API too
 *   jadx-ai server stop                         # Stop server
 *   jadx-ai server status                       # Check server status
 *   jadx-ai server session-open /path/to/apk    # Load additional APK into running server
 *   jadx-ai server session-list                 # List all loaded APKs
 *   jadx-ai server session-close <sessionId>    # Unload an APK
 */
@Command(name = "server", description = "Manage the JADX analysis server (multi-APK, persistent)")
public class ServerCommand extends AbstractCommand {

	/**
	 * The action is bound from the FIRST positional token ({@code daemon start app.apk}); the APK
	 * path is inherited from {@link AbstractCommand#inputFile}, which picocli binds after it. This
	 * is a manual positional bind rather than {@code @Parameters(index=0)} because the inherited
	 * {@code inputFile} already claims index 0 — two index-0 parameters make picocli reject the
	 * whole command line, which is exactly the bug that broke {@code daemon start}.
	 */
	protected String action = "status";

	/**
	 * The multi-APK server listens here, NOT on the daemon's 17530. Both speak the same wire
	 * protocol, so sharing a port made the two modes indistinguishable: a daemon already bound
	 * made {@code server status} report "running" while {@code server session-list} failed.
	 */
	@Option(names = {"-p", "--port"}, description = "Server TCP port (multi-APK server; the daemon uses 17530)",
			defaultValue = "17540")
	protected int port;

	@Option(names = {"--background"}, description = "Run server in background (fork process)")
	protected boolean background;

	/**
	 * HTTP/JSON transport port. Off unless set, because the API binds a second port and the
	 * default deployment is TCP-only. Without this flag {@code server start --background} forks
	 * a TCP-only process and the documented {@code /execute} endpoint never comes up.
	 */
	@Option(names = {"--http"}, description = "Also serve the HTTP/JSON API on this port (e.g. 8666)")
	protected Integer httpPort;

	// --deobfuscation is inherited from AbstractCommand.

	/**
	 * These are control commands: {@code daemon start <apk>} loads nothing itself (it forks a
	 * process), and {@code stop}/{@code status} talk to an already-running one. Requiring a loaded
	 * decompiler made the input path collide with the positional {@code action} argument, so
	 * {@code daemon start} was parsed as "open the file named 'start'".
	 */
	private static boolean isAction(String token) {
		return token != null && java.util.Set.of("start", "stop", "status", "session-open", "session-list", "session-close").contains(token.toLowerCase(java.util.Locale.ROOT));
	}

	@Override
	protected boolean requiresDecompiler() {
		return false;
	}

	/** Bare tokens picocli could not attach ({@code action [input]} or {@code action input}). */
	@picocli.CommandLine.Parameters(index = "1", arity = "0..2", hidden = true)
	protected String[] restPositional;


	@Override
	public void run() {
		resolvePositionals();
		super.run();
	}

	/**
	 * Moves the action word out of the input-file slot and back into {@link #action}.
	 *
	 * <p>{@code inputFile} is inherited from {@link AbstractCommand} and owns positional index 0,
	 * so picocli binds the first bare token to it: {@code server start app.apk} arrives as
	 * {@code inputFile="start"} and {@code rest=["app.apk"]}. Package-visible so the parsing can
	 * be unit-tested without running the command.
	 */
	void resolvePositionals() {
		if (restPositional != null && restPositional.length > 0) {
			action = restPositional[0];
			if (restPositional.length > 1) {
				inputFile = new File(restPositional[1]);
			}
		}
		if (inputFile != null && !inputFile.exists() && isAction(inputFile.getName())) {
			String swapped = inputFile.getName();
			inputFile = null;
			if (restPositional != null && restPositional.length > 0) {
				inputFile = new File(restPositional[0]);
				if (restPositional.length > 1) {
					// more tokens than expected: keep the first file, drop the rest
					restPositional = null;
				}
			}
			action = swapped;
		}
		if (restPositional != null && restPositional.length > 0 && inputFile == null) {
			inputFile = new File(restPositional[0]);
		}
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		DaemonClient client = new DaemonClient();
		switch (action.toLowerCase()) {
			case "start":
				return handleStart(client);
			case "stop":
				return handleStop(client);
			case "status":
				return handleStatus(client);
			case "session-open":
				return handleSessionOpen(client);
			case "session-list":
				return handleSessionList(client);
			case "session-close":
				return handleSessionClose(client);
			default:
				return JsonOutput.error("InvalidAction",
						"Unknown action: " + action + ". Use: start, stop, status, session-open, session-list, session-close");
		}
	}

	private Object handleStart(DaemonClient client) throws Exception {
		if (client.isDaemonRunning(port)) {
			// Something is already listening. It may be the daemon on a port this server was
			// pointed at by mistake — refuse rather than pretending a server is up.
			Object identity = serviceIdentity(client);
			if (identity != null && !DaemonProtocol.SERVICE_SERVER.equals(identity)) {
				return JsonOutput.error("PortInUseByOtherService",
						"Port " + port + " is served by the " + identity
								+ ", not the multi-APK server. The daemon uses "
								+ DaemonProtocol.DEFAULT_PORT + " by default; the server uses "
								+ DaemonProtocol.SERVER_PORT + ". Start the server with its own port.");
			}
			// Server already running — if an inputFile was provided, open a new session
			if (inputFile != null) {
				return handleSessionOpen(client);
			}
			return JsonOutput.error("ServerAlreadyRunning",
					"Server is already running on port " + port + ". Use 'session-open' to load additional APKs.");
		}

		if (inputFile == null) {
			return JsonOutput.error("MissingInput",
					"Input file required for server start. Usage: jadx-ai server start <apk>");
		}

		if (background) {
			String javaHome = System.getProperty("java.home");
			String javaBin = javaHome + File.separator + "bin" + File.separator + "java";
			String classpath = System.getProperty("java.class.path");

			java.util.List<String> cmd = new java.util.ArrayList<>();
			cmd.add(javaBin);
			cmd.add("-cp");
			cmd.add(classpath);
			cmd.add("-Djadx.server.port=" + port);
			cmd.add("-Djadx.server.input=" + inputFile.getAbsolutePath());
			if (httpPort != null) {
				cmd.add("-Djadx.server.http=" + httpPort);
			}
			cmd.add("jadx.ai.cli.server.JadxServer");

			ProcessBuilder pb = new ProcessBuilder(cmd);
			pb.redirectErrorStream(true);
			pb.start();

			// Wait for the TCP port to accept; the HTTP port, when asked for, binds in the same
			// startup path, so a reachable TCP socket implies both are up.
			for (int i = 0; i < 20; i++) {
				Thread.sleep(500);
				if (client.isDaemonRunning(port)) {
					String httpNote = httpPort == null ? ""
							: " HTTP API on http://127.0.0.1:" + httpPort;
					return JsonOutput.ok("Server started on port " + port + " with "
							+ inputFile.getName() + " loaded." + httpNote);
				}
			}
			return JsonOutput.error("ServerStartFailed", "Server failed to start within 10 seconds");
		}

		return JsonOutput.ok("Use --background to start server in background. Foreground: run JadxServer directly.");
	}

	private Object handleStop(DaemonClient client) {
		if (!client.isDaemonRunning(port)) {
			return JsonOutput.ok("Server is not running");
		}
		DaemonProtocol.Response resp = client.shutdown(port);
		if (resp.success) {
			return JsonOutput.ok("Server stopped");
		}
		return JsonOutput.error("ShutdownFailed", resp.error);
	}

	private Object handleStatus(DaemonClient client) {
		if (!client.isDaemonRunning(port)) {
			return JsonOutput.ok(Map.of("status", "not running", "service", DaemonProtocol.SERVICE_SERVER,
					"port", port));
		}

		Object identity = serviceIdentity(client);
		if (identity != null && !DaemonProtocol.SERVICE_SERVER.equals(identity)) {
			// Something answers here, but it is not this module's server. Reporting its status as
			// a server status is exactly the confusion this port split exists to prevent.
			return JsonOutput.error("WrongServiceOnPort",
					"Port " + port + " is served by the " + identity + ", not the multi-APK server. "
							+ "Use 'jadx-ai " + identity + " status' or start the server on "
							+ DaemonProtocol.SERVER_PORT + ".");
		}

		// Query server status via TCP
		try {
			Map<String, Object> args = new HashMap<>();
			DaemonProtocol.Response resp = client.sendCommand("status", args, port);
			if (resp.success) {
				return resp.data;
			}
		} catch (Exception ignored) {
		}

		DaemonProtocol.StatusResponse status = client.status(port);
		if (status == null) {
			return JsonOutput.ok(Map.of("status", "running", "service", DaemonProtocol.SERVICE_SERVER,
					"port", port));
		}
		return JsonOutput.ok(status);
	}

	/**
	 * @return the {@code service} field reported by {@code status} on this port, or {@code null}
	 *         when the port does not answer or an older build without the field answered.
	 */
	private Object serviceIdentity(DaemonClient client) {
		try {
			DaemonProtocol.Response resp = client.sendCommand("status", new HashMap<>(), port);
			if (resp.success && resp.data instanceof Map) {
				return ((Map<?, ?>) resp.data).get("service");
			}
		} catch (Exception ignored) {
		}
		return null;
	}

	private Object handleSessionOpen(DaemonClient client) throws Exception {
		if (inputFile == null) {
			return JsonOutput.error("MissingInput", "Input file required. Usage: jadx-ai server session-open <apk>");
		}
		if (!client.isDaemonRunning(port)) {
			// Start server first, then load
			return handleStart(client);
		}

		Map<String, Object> args = new HashMap<>();
		args.put("inputPath", inputFile.getAbsolutePath());
		args.put("deobfuscation", deobfuscation);

		DaemonProtocol.Response resp = client.sendCommand("session-open", args, port);
		if (resp.success) {
			return resp.data;
		}
		return JsonOutput.error("SessionOpenFailed", resp.error);
	}

	private Object handleSessionList(DaemonClient client) throws Exception {
		if (!client.isDaemonRunning(port)) {
			return JsonOutput.ok("Server is not running");
		}
		DaemonProtocol.Response resp = client.sendCommand("session-list", null, port);
		if (resp.success) {
			return resp.data;
		}
		return JsonOutput.error("SessionListFailed", resp.error);
	}

	private Object handleSessionClose(DaemonClient client) throws Exception {
		if (!client.isDaemonRunning(port)) {
			return JsonOutput.ok("Server is not running");
		}
		// Need sessionId — for now use input path to resolve
		Map<String, Object> args = new HashMap<>();
		if (inputFile != null) {
			args.put("inputPath", inputFile.getAbsolutePath());
		}
		DaemonProtocol.Response resp = client.sendCommand("session-close", args, port);
		if (resp.success) {
			return resp.data;
		}
		return JsonOutput.error("SessionCloseFailed", resp.error);
	}

	@Override
	protected boolean isDaemonCommand() {
		return true;
	}
}
