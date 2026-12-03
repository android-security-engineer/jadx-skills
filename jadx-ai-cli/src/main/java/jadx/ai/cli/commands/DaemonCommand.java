package jadx.ai.cli.commands;

import java.io.File;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import jadx.ai.cli.daemon.DaemonClient;
import jadx.ai.cli.daemon.DaemonProtocol;
import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;

@Command(name = "daemon", description = "Manage the JADX AI daemon for index reuse")
public class DaemonCommand extends AbstractCommand {

	/**
	 * The action is bound from the FIRST positional token ({@code daemon start app.apk}); the APK
	 * path is inherited from {@link AbstractCommand#inputFile}, which picocli binds after it. This
	 * is a manual positional bind rather than {@code @Parameters(index=0)} because the inherited
	 * {@code inputFile} already claims index 0 — two index-0 parameters make picocli reject the
	 * whole command line, which is exactly the bug that broke {@code daemon start}.
	 */
	protected String action = "status";

	@Option(names = { "-p", "--port" }, description = "Daemon port", defaultValue = "17530")
	protected int port;

	@Option(names = { "--background" }, description = "Run daemon in background (fork a new process)")
	protected boolean background;

	/**
	 * These are control commands: {@code daemon start <apk>} loads nothing itself (it forks a
	 * process), and {@code stop}/{@code status} talk to an already-running one. Requiring a loaded
	 * decompiler made the input path collide with the positional {@code action} argument, so
	 * {@code daemon start} was parsed as "open the file named 'start'".
	 */
	private static boolean isAction(String token) {
		return token != null && java.util.Set.of("start", "stop", "status").contains(token.toLowerCase(java.util.Locale.ROOT));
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
		// Resolve `action [input]` before the generic run(): the inherited inputFile owns
		// positional index 0, so the action word arrives here as a bare token instead.
		if (restPositional != null && restPositional.length > 0) {
			action = restPositional[0];
			if (restPositional.length > 1) {
				inputFile = new File(restPositional[1]);
			}
		}
		// picocli binds the first bare token to inputFile (it owns index 0), so
		// `daemon start app.apk` arrives as inputFile="start", rest=["app.apk"]. Swap when the
		// token that clearly names an action is sitting in the file slot.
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

		super.run();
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
			default:
				return JsonOutput.error("InvalidAction",
						"Unknown action: " + action + ". Use: start, stop, status");
		}
	}

	private Object handleStart(DaemonClient client) throws Exception {
		if (client.isDaemonRunning(port)) {
			return JsonOutput.error("DaemonAlreadyRunning",
					"Daemon is already running on port " + port);
		}
		if (background) {
			String javaHome = System.getProperty("java.home");
			String javaBin = javaHome + File.separator + "bin" + File.separator + "java";
			String classpath = System.getProperty("java.class.path");
			ProcessBuilder pb = new ProcessBuilder(javaBin, "-cp", classpath,
					"-Djadx.daemon.port=" + port,
					"-Djadx.daemon.input=" + inputFile.getAbsolutePath(),
					"jadx.ai.cli.daemon.DaemonServer");
			pb.redirectErrorStream(true);
			pb.start();
			for (int i = 0; i < 10; i++) {
				Thread.sleep(500);
				if (client.isDaemonRunning(port)) {
					DaemonProtocol.StatusResponse status = client.status(port);
					return JsonOutput.ok("Daemon started: " + status.classCount + " classes loaded on port " + port);
				}
			}
			return JsonOutput.error("DaemonStartFailed", "Daemon failed to start within 5 seconds");
		}
		return JsonOutput.ok("Use --background to start daemon in background. Foreground mode: run DaemonServer directly.");
	}

	private Object handleStop(DaemonClient client) {
		if (!client.isDaemonRunning(port)) {
			return JsonOutput.ok("Daemon is not running");
		}
		DaemonProtocol.Response resp = client.shutdown(port);
		if (resp.success) {
			return JsonOutput.ok("Daemon stopped");
		}
		return JsonOutput.error("ShutdownFailed", resp.error);
	}

	private Object handleStatus(DaemonClient client) {
		DaemonProtocol.StatusResponse status = client.status(port);
		if (status == null) {
			return JsonOutput.ok("Daemon is not running");
		}
		return JsonOutput.ok(status);
	}
}
