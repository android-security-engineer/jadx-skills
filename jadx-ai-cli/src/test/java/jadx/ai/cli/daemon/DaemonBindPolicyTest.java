package jadx.ai.cli.daemon;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * Guards the daemon's exposure policy. The daemon offers an unauthenticated socket that runs
 * arbitrary analysis commands against a whole decompiled application, so it must not be
 * reachable from the network unless an operator deliberately opts in.
 */
class DaemonBindPolicyTest {

	@Test
	void defaultBindIsLoopback() {
		System.clearProperty("jadx.listen.bind");
		assertEquals("127.0.0.1", DaemonProtocol.listenAddress());
		assertEquals(DaemonProtocol.HOST, DaemonProtocol.listenAddress());
	}

	@Test
	void blankAndMissingPropertyBothMeanLoopback() {
		System.setProperty("jadx.listen.bind", "   ");
		try {
			assertEquals("127.0.0.1", DaemonProtocol.listenAddress());
		} finally {
			System.clearProperty("jadx.listen.bind");
		}
	}

	@Test
	void explicitOverrideIsHonouredOnlyWhenSet() {
		System.setProperty("jadx.listen.bind", "0.0.0.0");
		try {
			assertEquals("0.0.0.0", DaemonProtocol.listenAddress());
			assertNotEquals(DaemonProtocol.HOST, DaemonProtocol.listenAddress(),
					"an explicit override is the only way to expose the daemon");
		} finally {
			System.clearProperty("jadx.listen.bind");
		}
	}
}
