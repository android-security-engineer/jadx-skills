package jadx.staticanalysis.model;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A bounded slice of a list plus the true total. Callers (MCP tools especially) must be able to
 * tell "there are 4000 results, here are the first 50" apart from "there are 50 results".
 */
public final class PagedResult<T> {

	private final List<T> items;
	private final int total;
	private final boolean truncated;
	private final int offset;

	private PagedResult(List<T> items, int total, boolean truncated, int offset) {
		this.items = items;
		this.total = total;
		this.truncated = truncated;
		this.offset = offset;
	}

	public static <T> PagedResult<T> of(List<T> items, int total, boolean truncated) {
		return new PagedResult<>(items, total, truncated, 0);
	}

	public static <T> PagedResult<T> of(List<T> items) {
		return new PagedResult<>(items, items.size(), false, 0);
	}

	/** Cut a full list down to {@code limit} entries, keeping the true total. */
	public static <T> PagedResult<T> limit(List<T> all, int limit) {
		if (limit <= 0 || all.size() <= limit) {
			return new PagedResult<>(all, all.size(), false, 0);
		}
		return new PagedResult<>(all.subList(0, limit), all.size(), true, 0);
	}

	public List<T> items() {
		return items;
	}

	public int total() {
		return total;
	}

	public boolean truncated() {
		return truncated;
	}

	public int offset() {
		return offset;
	}

	public Map<String, Object> toMap(String fieldName) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put(fieldName, items);
		m.put("count", items.size());
		if (truncated || total != items.size()) {
			m.put("totalCount", total);
			m.put("truncated", true);
		}
		return m;
	}

	public PagedResult<T> withExtraPageFields() {
		return this;
	}

	public static <T> List<T> emptyList() {
		return new ArrayList<>();
	}
}
