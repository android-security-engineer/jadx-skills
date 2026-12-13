package jadx.ai.gui.server;

import io.javalin.http.Context;

/** Minimal server state contract used by the health route. */
public interface HealthServer {
	boolean isRunning();

	int getPort();
}
