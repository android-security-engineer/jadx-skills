package jadx.ai.gui.server.routes;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.javalin.http.Context;

/** Pure request parsing and text helpers shared by the semantic GUI bridge. */
final class GuiRequestUtils {
	private GuiRequestUtils() {
	}

	static JsonNode readRequest(Context ctx, ObjectMapper mapper) {
		String body = ctx.body();
		if (body == null || body.isBlank()) {
			throw new IllegalArgumentException("JSON request body is required");
		}
		try {
			JsonNode request = mapper.readTree(body);
			if (request == null || !request.isObject()) {
				throw new IllegalArgumentException("JSON request body must be an object");
			}
			return request;
		} catch (IllegalArgumentException e) {
			throw e;
		} catch (Exception e) {
			throw new IllegalArgumentException("Invalid JSON request body: " + e.getMessage(), e);
		}
	}

	static String requiredText(JsonNode object, String field) {
		String value = optionalText(object, field);
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException(field + " is required");
		}
		return value;
	}

	static String optionalText(JsonNode object, String field) {
		JsonNode value = object.get(field);
		return value == null || value.isNull() ? null : value.asText();
	}

	static int requiredInt(JsonNode object, String field) {
		JsonNode value = object.get(field);
		if (value == null || !value.isIntegralNumber()) {
			throw new IllegalArgumentException(field + " must be an integer");
		}
		return value.intValue();
	}

	static int optionalInt(JsonNode object, String field, int defaultValue) {
		return object.has(field) ? requiredInt(object, field) : defaultValue;
	}

	static boolean optionalBoolean(JsonNode object, String field, boolean defaultValue) {
		JsonNode value = object.get(field);
		if (value == null || value.isNull()) {
			return defaultValue;
		}
		if (!value.isBoolean()) {
			throw new IllegalArgumentException(field + " must be a boolean");
		}
		return value.booleanValue();
	}

	static boolean booleanQuery(Context ctx, String name, boolean defaultValue) {
		String value = ctx.queryParam(name);
		if (value == null || value.isBlank()) {
			return defaultValue;
		}
		if ("true".equalsIgnoreCase(value)) {
			return true;
		}
		if ("false".equalsIgnoreCase(value)) {
			return false;
		}
		throw new IllegalArgumentException(name + " must be true or false");
	}

	static int intQuery(Context ctx, String name, int defaultValue, int min, int max) {
		String value = ctx.queryParam(name);
		if (value == null || value.isBlank()) {
			return defaultValue;
		}
		try {
			int parsed = Integer.parseInt(value);
			if (parsed < min || parsed > max) {
				throw new IllegalArgumentException(name + " must be between " + min + " and " + max);
			}
			return parsed;
		} catch (NumberFormatException e) {
			throw new IllegalArgumentException(name + " must be an integer", e);
		}
	}

	static int findText(String text, String query, int from, boolean caseSensitive) {
		if (caseSensitive) {
			return text.indexOf(query, from);
		}
		for (int i = from; i <= text.length() - query.length(); i++) {
			if (text.regionMatches(true, i, query, 0, query.length())) {
				return i;
			}
		}
		return -1;
	}

	static String rootMessage(Throwable error) {
		Throwable current = error;
		while (current.getCause() != null) {
			current = current.getCause();
		}
		return current.getMessage() == null ? current.getClass().getSimpleName() : current.getMessage();
	}
}
