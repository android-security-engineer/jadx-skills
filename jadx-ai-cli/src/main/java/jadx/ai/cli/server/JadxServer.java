package jadx.ai.cli.server;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import jadx.api.JadxArgs;
import jadx.ai.cli.daemon.DaemonProtocol;

/**
 * Main entry point for the JADX server (multi-APK mode).
 *
 * Starts the ServerCore, loads an initial APK (if provided),
 * and listens for TCP connections using the same DaemonProtocol.
 *
 * The key difference from the old DaemonServer:
 * - Supports multiple APKs via SessionManager
 * - Project persistence via ProjectManager
 * - All commands are session-scoped
 */
public class JadxServer {

	private static final int MAX_THREADS = 10;
	private final ServerCore core;
	private final int port;
	private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();
	private volatile boolean running = true;
	private ServerSocket serverSocket;
	private HttpApiServer httpApiServer;
	private final ExecutorService executor = Executors.newFixedThreadPool(MAX_THREADS);

	public JadxServer(int port) {
		this.port = port;
		this.core = new ServerCore();
	}

	public void start(String initialInputPath) throws Exception {
		core.start();

		// Load initial APK if provided
		if (initialInputPath != null) {
			java.io.File inputFile = new java.io.File(initialInputPath);
			if (inputFile.exists()) {
				JadxArgs args = new JadxArgs();
				args.setInputFile(inputFile);
				args.setSkipResources(false);
				core.loadApk(initialInputPath, args);
				System.out.println("Loaded initial APK: " + initialInputPath
						+ " (" + core.getSessionManager().getSessionCount() + " session(s))");
			}
		}

		// Write PID file
		core.writePidFile(port);

		// Optional HTTP/JSON transport (headless API), off by default.
		startHttpIfEnabled();

		// Register shutdown hook
		Runtime.getRuntime().addShutdownHook(new Thread(() -> {
			running = false;
			core.stop();
		}));

		// Start TCP listener
		serverSocket = new ServerSocket(port, 50,
				java.net.InetAddress.getByName(DaemonProtocol.listenAddress()));
		System.out.println("JADX Server started on " + DaemonProtocol.listenAddress() + ":" + port
				+ " (multi-APK mode, " + MAX_THREADS + " worker threads)");

		while (running) {
			try {
				Socket client = serverSocket.accept();
				executor.submit(() -> handleClient(client));
			} catch (java.net.SocketException e) {
				if (running) throw e;
				break;
			}
		}
	}

	private void handleClient(Socket client) {
		try (BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream()));
				OutputStream out = client.getOutputStream()) {
			String line = in.readLine();
			if (line == null) return;

			DaemonProtocol.Request request = gson.fromJson(line, DaemonProtocol.Request.class);
			if (!DaemonProtocol.MAGIC.equals(request.magic)) {
				sendError(out, "Invalid magic header");
				return;
			}

			DaemonProtocol.Response response = dispatch(request);
			String json = gson.toJson(response);
			out.write((json + "\n").getBytes("UTF-8"));
			out.flush();
		} catch (Exception e) {
			System.err.println("Error handling client: " + e.getMessage());
		} finally {
			try { client.close(); } catch (IOException ignored) {}
		}
	}

	private DaemonProtocol.Response dispatch(DaemonProtocol.Request request) {
		long start = System.currentTimeMillis();
		DaemonProtocol.Response response = new DaemonProtocol.Response();

		// System commands handled directly
		if ("shutdown".equals(request.command)) {
			response.success = true;
			response.data = "shutting down";
			new Thread(() -> {
				try { Thread.sleep(100); stop(); } catch (Exception ignored) {}
			}).start();
			return response;
		}

		// All other commands go through ServerCore
		CommandResult result = core.executeCommand(request.command, request.args);
		response.success = result.isSuccess();
		if (result.isSuccess()) {
			response.data = result.getData();
		} else {
			response.error = result.getError();
		}
		response.latencyMs = System.currentTimeMillis() - start;
		return response;
	}

	private void sendError(OutputStream out, String message) throws IOException {
		DaemonProtocol.Response resp = new DaemonProtocol.Response();
		resp.success = false;
		resp.error = message;
		out.write((gson.toJson(resp) + "\n").getBytes("UTF-8"));
		out.flush();
	}

	private void startHttpIfEnabled() {
		String httpPort = System.getProperty("jadx.server.http");
		String httpPort2 = System.getProperty("jadx.server.http.port");
		int http = 0;
		if (httpPort != null && !httpPort.isBlank()) {
			try {
				http = "true".equalsIgnoreCase(httpPort) ? 8666 : Integer.parseInt(httpPort);
			} catch (NumberFormatException e) {
				http = 8666;
			}
		} else if (httpPort2 != null && !httpPort2.isBlank()) {
			try {
				http = Integer.parseInt(httpPort2);
			} catch (NumberFormatException e) {
				http = 8666;
			}
		}
		if (http <= 0) {
			return;
		}
		try {
			httpApiServer = new HttpApiServer(core, http);
			httpApiServer.start();
			System.out.println("JADX HTTP API started on http://127.0.0.1:" + http
					+ "  (GET /health, GET /capabilities, GET /openapi.json, POST /execute)");
		} catch (Exception e) {
			System.err.println("Failed to start JADX HTTP API: " + e.getMessage());
		}
	}

	public void stop() {
		running = false;
		// Stop the core before releasing the listening socket. Closing the socket first lets the
		// accept loop exit while core.stop() has not run yet, so an observer (or a shutdown
		// waiter) can see "no longer listening" paired with "core still running".
		core.stop();
		if (httpApiServer != null) {
			httpApiServer.stop();
		}
		try { if (serverSocket != null) serverSocket.close(); } catch (IOException ignored) {}
		executor.shutdownNow();
	}

	public static void main(String[] args) throws Exception {
		String portStr = System.getProperty("jadx.server.port", String.valueOf(DaemonProtocol.SERVER_PORT));
		String inputPath = System.getProperty("jadx.server.input");
		if (inputPath == null && args.length > 0) {
			inputPath = args[0];
		}

		int port = Integer.parseInt(portStr);
		JadxServer server = new JadxServer(port);
		server.start(inputPath);
	}
}
