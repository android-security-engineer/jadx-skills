package jadx.ai.gui.server;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import jadx.api.JavaClass;
import jadx.core.utils.ListUtils;
import jadx.gui.jobs.ITaskInfo;
import jadx.gui.search.SearchSettings;
import jadx.gui.search.SearchTask;
import jadx.gui.search.providers.ClassSearchProvider;
import jadx.gui.search.providers.CodeSearchProvider;
import jadx.gui.search.providers.CommentSearchProvider;
import jadx.gui.search.providers.FieldSearchProvider;
import jadx.gui.search.providers.MergedSearchProvider;
import jadx.gui.search.providers.MethodSearchProvider;
import jadx.gui.treemodel.JNode;
import jadx.gui.ui.MainWindow;

/**
 * Runs the Search dialog's engine headlessly (no dialog, no window) so an agent can issue a
 * global search and get the results back as JSON in one call.
 *
 * <p>It reuses {@link SearchTask} and the same providers the dialog builds, so results match
 * what a person would see — class / method / field / code / comment searches, with optional
 * ignore-case and regex.
 */
public final class GuiSearchService {

	public static final class Request {
		public String query;
		public boolean searchClass;
		public boolean searchMethod;
		public boolean searchField;
		public boolean searchCode;
		public boolean searchComment;
		public boolean ignoreCase;
		public boolean regex;
		public String packageFilter;
		public int limit = 500;
		public long timeoutMs = 120_000L;
	}

	private final MainWindow mainWindow;

	public GuiSearchService(MainWindow mainWindow) {
		this.mainWindow = mainWindow;
	}

	/** Run the search synchronously (caller is a worker thread; UI providers marshal themselves). */
	public Map<String, Object> run(Request request) throws Exception {
		if (request.query == null || request.query.isEmpty()) {
			throw new IllegalArgumentException("query is required");
		}
		SearchSettings settings = new SearchSettings(request.query);
		settings.setIgnoreCase(request.ignoreCase);
		settings.setUseRegex(request.regex);
		settings.setSearchPkgStr(request.packageFilter == null ? "" : request.packageFilter);
		settings.setResFilterStr("");
		settings.setResSizeLimit(0);
		String error = settings.prepare(mainWindow);
		if (error != null) {
			throw new IllegalArgumentException(error);
		}

		List<JavaClass> classes = mainWindow.getWrapper().getIncludedClassesWithInners();
		if (settings.getSearchPackage() != null) {
			classes = ListUtils.filter(classes, settings::isInSearchPkg);
		}

		List<Map<String, Object>> results = Collections.synchronizedList(new ArrayList<>());
		AtomicInteger truncated = new AtomicInteger(0);
		CompletableFuture<Boolean> finished = new CompletableFuture<>();

		SearchTask task = new SearchTask(mainWindow,
				node -> {
					if (results.size() >= request.limit) {
						truncated.incrementAndGet();
						return;
					}
					results.add(describe(node));
				},
				(info, complete) -> finished.complete(complete));

		if (!buildProviders(task, settings, classes, request)) {
			throw new IllegalArgumentException(
					"None of class/method/field/code/comment was selected for the search");
		}
		task.setResultsLimit(request.limit);
		task.fetchResults();
		try {
			finished.get(request.timeoutMs, TimeUnit.MILLISECONDS);
		} catch (TimeoutException e) {
			task.cancel();
			task.waitTask();
			// Return what we have rather than failing; callers can look at "complete".
			finished.complete(false);
		} catch (ExecutionException e) {
			throw new RuntimeException(e.getCause());
		}

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("query", request.query);
		out.put("complete", finished.isDone() && finished.get());
		out.put("truncated", truncated.get() > 0);
		out.put("results", results);
		out.put("count", results.size());
		return out;
	}

	private boolean buildProviders(SearchTask task, SearchSettings settings, List<JavaClass> classes, Request request) {
		MergedSearchProvider merged = new MergedSearchProvider();
		if (request.searchClass) {
			merged.add(new ClassSearchProvider(mainWindow, settings, classes));
		}
		if (request.searchMethod) {
			merged.add(new MethodSearchProvider(mainWindow, settings, classes));
		}
		if (request.searchField) {
			merged.add(new FieldSearchProvider(mainWindow, settings, classes));
		}
		if (!merged.isEmpty()) {
			merged.prepare();
			task.addProviderJob(merged);
		}
		if (request.searchCode) {
			if (classes.size() == 1) {
				task.addProviderJob(new CodeSearchProvider(mainWindow, settings, classes, null));
			} else if (!classes.isEmpty()) {
				List<JavaClass> topClasses = ListUtils.filter(classes, c -> !c.isInner());
				List<List<JavaClass>> batches = mainWindow.getWrapper().buildDecompileBatches(topClasses);
				Set<JavaClass> includedClasses = new HashSet<>(topClasses);
				for (List<JavaClass> batch : batches) {
					task.addProviderJob(new CodeSearchProvider(mainWindow, settings, batch, includedClasses));
				}
			}
		}
		if (request.searchComment) {
			task.addProviderJob(new CommentSearchProvider(mainWindow, settings, classes));
		}
		return !merged.isEmpty() || request.searchCode || request.searchComment;
	}

	private static Map<String, Object> describe(JNode node) {
		Map<String, Object> item = new LinkedHashMap<>();
		item.put("kind", node.getClass().getSimpleName());
		item.put("id", node.getID());
		item.put("name", node.getName());
		item.put("label", node.makeLongString());
		if (node.getRootClass() != null) {
			item.put("root_class", node.getRootClass().getFullName());
		}
		if (node.hasDescString()) {
			item.put("line", node.makeDescString());
		}
		item.put("pos", node.getPos());
		return item;
	}
}
