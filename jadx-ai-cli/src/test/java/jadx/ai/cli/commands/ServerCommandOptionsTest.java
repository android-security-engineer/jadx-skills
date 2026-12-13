package jadx.ai.cli.commands;

import java.util.List;

import org.junit.jupiter.api.Test;

import picocli.CommandLine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the CLI surface of {@code jadx-ai server}: the action word arrives as a bare token that
 * picocli would otherwise bind to the inherited input file, and the HTTP transport is opt-in.
 */
class ServerCommandOptionsTest {

	/**
	 * {@code server start app.apk} puts "start" in the input-file slot; the command must move it
	 * to {@code action} and keep "app.apk" as the file. Getting this wrong made
	 * {@code daemon start} try to open a file literally named "start".
	 */
	@Test
	void startIsParsedAsActionNotInputFile() {
		ServerCommand cmd = new ServerCommand();
		new CommandLine(cmd).parseArgs("start", "app.apk");
		cmd.resolvePositionals();
		assertEquals("start", cmd.action);
		assertEquals("app.apk", cmd.inputFile.getName());
	}

	/**
	 * The HTTP transport must stay opt-in: {@code server start --background} forks a TCP-only
	 * process, and binding a second port unasked would change behaviour for existing deployments.
	 */
	@Test
	void httpPortDefaultsToNull() {
		ServerCommand cmd = new ServerCommand();
		new CommandLine(cmd).parseArgs("status");
		assertEquals("status", cmd.action);
		assertNull(cmd.httpPort);
	}

	@Test
	void httpFlagIsParsed() {
		ServerCommand cmd = new ServerCommand();
		new CommandLine(cmd).parseArgs("start", "app.apk", "--background", "--http", "8666");
		cmd.resolvePositionals();
		assertEquals("start", cmd.action);
		assertTrue(cmd.background);
		assertEquals(Integer.valueOf(8666), cmd.httpPort);
		assertEquals("app.apk", cmd.inputFile.getName());
	}

	@Test
	void controlActionsAreRecognised() {
		List<String> actions = List.of("start", "stop", "status", "session-open", "session-list", "session-close");
		for (String action : actions) {
			ServerCommand cmd = new ServerCommand();
			new CommandLine(cmd).parseArgs(action);
			cmd.resolvePositionals();
			assertEquals(action, cmd.action);
			// The action word must not be left behind as a phantom input file.
			assertTrue(cmd.inputFile == null || !action.equals(cmd.inputFile.getName()),
					"action " + action + " leaked into the input-file slot");
		}
	}
}
