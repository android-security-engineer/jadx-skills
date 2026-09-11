package jadx.ai.gui.server.routes;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.javalin.http.Context;
import jadx.api.JavaClass;
import jadx.api.JavaField;
import jadx.api.JavaMethod;
import jadx.gui.treemodel.JField;
import jadx.gui.treemodel.JClass;
import jadx.gui.treemodel.JNode;
import jadx.gui.treemodel.JMethod;
import jadx.gui.ui.MainWindow;
import jadx.gui.ui.codearea.AbstractCodeArea;
import jadx.gui.ui.codearea.ClassCodeContentPanel;
import jadx.gui.ui.codearea.CodePanel;
import jadx.gui.ui.panel.ContentPanel;
import jadx.gui.ui.tab.TabBlueprint;
import jadx.gui.ui.tab.TabsController;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.swing.JTree;
import javax.swing.SwingUtilities;
import javax.swing.tree.TreePath;
import java.awt.Point;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;

import jadx.ai.gui.utils.JadxAIMCPPluginError;

/**
 * Semantic GUI bridge for agents.  It deliberately exposes the parts of the
 * JADX UI that are useful for navigation instead of serializing Swing's
 * implementation-specific component tree.
 */
public class GuiRoutes {
    private static final Logger logger = LoggerFactory.getLogger(GuiRoutes.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final int DEFAULT_MAX_TEXT_CHARS = 100_000;
    private static final int MAX_TEXT_CHARS = 1_000_000;

    private final MainWindow mainWindow;

    public GuiRoutes(MainWindow mainWindow) {
        this.mainWindow = mainWindow;
    }

    public void handleState(Context ctx) {
        try {
            boolean includeCode = booleanQuery(ctx, "include_code", false);
            int maxTextChars = intQuery(ctx, "max_text_chars", DEFAULT_MAX_TEXT_CHARS, 0, MAX_TEXT_CHARS);
            ctx.json(runOnEdt(() -> buildState(includeCode, maxTextChars)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            JadxAIMCPPluginError.handleError(ctx, "Failed to read JADX GUI state: " + rootMessage(e), e, logger);
        }
    }

    public void handleAction(Context ctx) {
        try {
            JsonNode request = readRequest(ctx);
            String action = requiredText(request, "action");
            Map<String, Object> result = runOnEdt(() -> executeAction(action, request));
            ctx.json(result);
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            JadxAIMCPPluginError.handleError(ctx, "Failed to perform JADX GUI action: " + rootMessage(e), e, logger);
        }
    }

    private Map<String, Object> executeAction(String action, JsonNode request) {
        String normalizedAction = action.trim().toLowerCase(Locale.ROOT);
        String className = optionalText(request, "class_name");
        JClass node;
        switch (normalizedAction) {
            case "open_class":
                node = requireClass(className);
                mainWindow.getTabsController().selectTab(node);
                mainWindow.selectNodeInTree(attachedTreeNode(node));
                break;
            case "select_tab":
                node = requireClass(className);
                mainWindow.getTabsController().selectTab(node);
                break;
            case "close_tab":
                node = requireClass(className);
                mainWindow.getTabsController().closeTab(node, true);
                break;
            case "select_tree_node":
                node = requireClass(className);
                mainWindow.selectNodeInTree(attachedTreeNode(node));
                break;
            case "select_method":
                JMethod method = requireMethod(request);
                mainWindow.getTabsController().selectTab(method.getJParent());
                mainWindow.selectNodeInTree(attachedTreeNode(method));
                mainWindow.getTabsController().codeJump(method);
                break;
            case "select_field":
                JField field = requireField(request);
                mainWindow.getTabsController().selectTab(field.getJParent());
                mainWindow.selectNodeInTree(attachedTreeNode(field));
                mainWindow.getTabsController().codeJump(field);
                break;
            case "show_smali":
                selectClassIfProvided(className);
                setCodeMode("smali", optionalText(request, "side"));
                break;
            case "show_java":
                selectClassIfProvided(className);
                setCodeMode("java", optionalText(request, "side"));
                break;
            case "set_editor_mode":
                selectClassIfProvided(className);
                setCodeMode(requiredText(request, "mode"), optionalText(request, "side"));
                break;
            case "toggle_split_view":
                selectClassIfProvided(className);
                setSplitView(optionalBoolean(request, "enabled", !isSplitView()));
                break;
            case "goto_location":
                selectClassIfProvided(className);
                gotoLocation(request);
                break;
            case "set_selection":
                selectClassIfProvided(className);
                setSelection(request);
                break;
            case "search":
                selectClassIfProvided(className);
                search(request);
                break;
            case "expand_tree":
                mainWindow.getTree().expandPath(treePathFor(resolveTreeNode(request)));
                break;
            case "collapse_tree":
                mainWindow.getTree().collapsePath(treePathFor(resolveTreeNode(request)));
                break;
            default:
                throw new IllegalArgumentException("Unknown GUI action: " + action
                        + ". Supported actions: open_class, select_tab, close_tab, show_smali, show_java, "
                        + "set_editor_mode, toggle_split_view, select_tree_node, select_method, select_field, "
                        + "goto_location, set_selection, search, expand_tree, collapse_tree");
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("action", normalizedAction);
        result.put("state", buildState(false, DEFAULT_MAX_TEXT_CHARS));
        return result;
    }

    private Map<String, Object> buildState(boolean includeCode, int maxTextChars) {
        TabsController tabsController = mainWindow.getTabsController();
        TabBlueprint selectedTab = tabsController.getSelectedTab();

        List<Map<String, Object>> openTabs = new ArrayList<>();
        for (TabBlueprint tab : tabsController.getTabs()) {
            Map<String, Object> tabState = nodeState(tab.getNode());
            tabState.put("selected", tab == selectedTab);
            tabState.put("created", tab.isCreated());
            tabState.put("pinned", tab.isPinned());
            tabState.put("bookmarked", tab.isBookmarked());
            tabState.put("hidden", tab.isHidden());
            tabState.put("preview", tab.isPreviewTab());
            openTabs.add(tabState);
        }

        ContentPanel selectedPanel = mainWindow.getTabbedPane().getSelectedContentPanel();
        Map<String, Object> state = new LinkedHashMap<>();
        state.put("schema_version", 1);
        state.put("timestamp", System.currentTimeMillis());
        state.put("selected_node", selectedTreeNodeState());
        state.put("selected_tab_node", selectedTab == null ? null : nodeState(selectedTab.getNode()));
        state.put("selected_tab", selectedTab == null ? null : nodeState(selectedTab.getNode()));
        state.put("open_tabs", openTabs);
        state.put("expanded_tree_nodes", expandedTreeNodes());
        state.put("current_panel", panelState(selectedPanel, includeCode, maxTextChars));
        state.put("available_actions", List.of(
                "open_class", "select_tab", "close_tab", "show_smali", "show_java", "set_editor_mode",
                "toggle_split_view", "select_tree_node",
                "select_method", "select_field", "goto_location", "set_selection", "search",
                "expand_tree", "collapse_tree"));
        return state;
    }

    private Map<String, Object> panelState(ContentPanel panel, boolean includeCode, int maxTextChars) {
        if (panel == null) {
            return Map.of("type", "none");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("type", panel.getClass().getSimpleName());
        result.put("node", nodeState(panel.getNode()));

        if (!(panel instanceof ClassCodeContentPanel)) {
            return result;
        }

        ClassCodeContentPanel codePanel = (ClassCodeContentPanel) panel;
        boolean splitView = codePanel.isSplitView();
        result.put("split_view", splitView);
        if (splitView) {
            result.put("left_mode", codePanel.getCurrentMode("left"));
            result.put("right_mode", codePanel.getCurrentMode("right"));
        }
        AbstractCodeArea codeArea = codePanel.getCurrentCodeArea();
        String mode = splitView ? codePanel.getCurrentMode(null) : (codeArea == codePanel.getSmaliCodeArea() ? "smali" : "java");
        result.put("mode", mode);
        if (codeArea == null) {
            return result;
        }

        Map<String, Object> editor = new LinkedHashMap<>();
        editor.put("caret_position", codeArea.getCaretPosition());
        editor.put("selection_start", codeArea.getSelectionStart());
        editor.put("selection_end", codeArea.getSelectionEnd());
        editor.put("selected_text", codeArea.getSelectedText() == null ? "" : codeArea.getSelectedText());
        CodePanel currentCodePanel = codePanel.getCurrentCodePanel();
        Point viewPosition = currentCodePanel.getCodeScrollPane().getViewport().getViewPosition();
        editor.put("viewport", Map.of("x", viewPosition.x, "y", viewPosition.y));
        String text = codeArea.getText();
        editor.put("text_length", text == null ? 0 : text.length());
        if (includeCode && text != null) {
            boolean truncated = text.length() > maxTextChars;
            editor.put("text", truncated ? text.substring(0, maxTextChars) : text);
            editor.put("text_truncated", truncated);
        }
        result.put("editor", editor);
        return result;
    }

    private Map<String, Object> selectedTreeNodeState() {
        JTree tree = mainWindow.getTree();
        if (tree == null) {
            return nodeState(null);
        }
        TreePath path = tree.getSelectionPath();
        Object selected = path == null ? null : path.getLastPathComponent();
        return nodeState(selected instanceof JNode ? (JNode) selected : null);
    }

    private List<Map<String, Object>> expandedTreeNodes() {
        List<Map<String, Object>> expanded = new ArrayList<>();
        JTree tree = mainWindow.getTree();
        JNode root = mainWindow.getTreeRoot();
        if (tree == null || root == null) {
            return expanded;
        }
        Enumeration<TreePath> paths = tree.getExpandedDescendants(new TreePath(root.getPath()));
        if (paths == null) {
            return expanded;
        }
        while (paths.hasMoreElements()) {
            TreePath path = paths.nextElement();
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("node", nodeState(path.getLastPathComponent() instanceof JNode
                    ? (JNode) path.getLastPathComponent() : null));
            List<Map<String, Object>> pathNodes = new ArrayList<>();
            for (Object value : path.getPath()) {
                if (value instanceof JNode) {
                    pathNodes.add(nodeState((JNode) value));
                }
            }
            item.put("path", pathNodes);
            expanded.add(item);
        }
        return expanded;
    }

    private void gotoLocation(JsonNode request) {
        AbstractCodeArea codeArea = requireCurrentCodeArea();
        int length = codeArea.getDocument().getLength();
        int offset;
        if (request.has("offset")) {
            offset = requiredInt(request, "offset");
        } else {
            int line = requiredInt(request, "line");
            int column = optionalInt(request, "column", 0);
            if (line < 1 || column < 0) {
                throw new IllegalArgumentException("line must be >= 1 and column must be >= 0");
            }
            try {
                int lineStart = codeArea.getLineStartOffset(line - 1);
                int lineEnd = codeArea.getLineEndOffset(line - 1);
                if (column > lineEnd - lineStart) {
                    throw new IllegalArgumentException("column is outside the requested line");
                }
                offset = lineStart + column;
            } catch (javax.swing.text.BadLocationException e) {
                throw new IllegalArgumentException("line is outside the editor", e);
            }
        }
        if (offset < 0 || offset > length) {
            throw new IllegalArgumentException("offset must be between 0 and " + length);
        }
        codeArea.setCaretPosition(offset);
        codeArea.scrollToPos(offset);
    }

    private void setSelection(JsonNode request) {
        AbstractCodeArea codeArea = requireCurrentCodeArea();
        int start = requiredInt(request, "start");
        int end = requiredInt(request, "end");
        int length = codeArea.getDocument().getLength();
        if (start < 0 || end < start || end > length) {
            throw new IllegalArgumentException("selection must satisfy 0 <= start <= end <= " + length);
        }
        codeArea.select(start, end);
        codeArea.requestFocusInWindow();
    }

    private void search(JsonNode request) {
        AbstractCodeArea codeArea = requireCurrentCodeArea();
        String query = requiredText(request, "query");
        boolean caseSensitive = optionalBoolean(request, "case_sensitive", false);
        String text = codeArea.getText();
        int start = Math.min(codeArea.getCaretPosition(), text.length());
        int match = findText(text, query, start, caseSensitive);
        if (match < 0 && start > 0) {
            match = findText(text, query, 0, caseSensitive);
        }
        if (match < 0) {
            throw new IllegalArgumentException("Text not found: " + query);
        }
        codeArea.scrollToPos(match);
        codeArea.select(match, match + query.length());
        codeArea.requestFocusInWindow();
    }

    private static int findText(String text, String query, int from, boolean caseSensitive) {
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

    private AbstractCodeArea requireCurrentCodeArea() {
        ContentPanel panel = mainWindow.getTabbedPane().getSelectedContentPanel();
        if (!(panel instanceof ClassCodeContentPanel)) {
            throw new IllegalArgumentException("The selected tab does not contain a class code editor");
        }
        AbstractCodeArea codeArea = ((ClassCodeContentPanel) panel).getCurrentCodeArea();
        if (codeArea == null) {
            throw new IllegalArgumentException("The selected class has no active code editor");
        }
        return codeArea;
    }

    private JMethod requireMethod(JsonNode request) {
        JClass cls = requireClass(optionalText(request, "class_name"));
        String methodName = requiredText(request, "method_name");
        String methodSignature = optionalText(request, "method_signature");
        int signatureStart = methodName.indexOf('(');
        if (signatureStart >= 0 && methodSignature == null) {
            methodSignature = methodName.substring(signatureStart);
            methodName = methodName.substring(0, signatureStart);
        }
        cls.update();
        List<JavaMethod> matches = new ArrayList<>();
        for (JavaMethod method : cls.getCls().getMethods()) {
            if (!method.getName().equals(methodName)) {
                continue;
            }
            if (methodSignature != null && !method.getMethodNode().getMethodInfo().getShortId().contains(methodSignature)) {
                continue;
            }
            matches.add(method);
        }
        if (matches.isEmpty()) {
            throw new IllegalArgumentException("Method not found: " + methodName + " in " + cls.getFullName());
        }
        if (matches.size() > 1) {
            throw new IllegalArgumentException("Method is overloaded; method_signature is required: " + methodName);
        }
        return (JMethod) mainWindow.getCacheObject().getNodeCache().makeFrom(matches.get(0));
    }

    private JField requireField(JsonNode request) {
        JClass cls = requireClass(optionalText(request, "class_name"));
        String fieldName = requiredText(request, "field_name");
        cls.update();
        for (JavaField field : cls.getCls().getFields()) {
            if (fieldName.equals(field.getName()) || fieldName.equals(field.getFullName())) {
                return (JField) mainWindow.getCacheObject().getNodeCache().makeFrom(field);
            }
        }
        throw new IllegalArgumentException("Field not found: " + fieldName + " in " + cls.getFullName());
    }

    private JNode resolveTreeNode(JsonNode request) {
        if (optionalText(request, "method_name") != null) {
            return requireMethod(request);
        }
        if (optionalText(request, "field_name") != null) {
            return requireField(request);
        }
        return requireClass(optionalText(request, "class_name"));
    }

    private TreePath treePathFor(JNode node) {
        node = attachedTreeNode(node);
        if (node.getParent() == null) {
            throw new IllegalArgumentException("Node is not currently present in the JADX tree: " + node.getID());
        }
        return new TreePath(node.getPath());
    }

    private JNode attachedTreeNode(JNode node) {
        JNode attached = findAttachedNode(node);
        return attached == null ? node : attached;
    }

    private JNode findAttachedNode(JNode node) {
        JNode root = mainWindow.getTreeRoot();
        if (root == null) {
            return null;
        }
        return root.searchDepthNode(candidate -> candidate == node || candidate.getID().equals(node.getID()));
    }

    private Map<String, Object> nodeState(JNode node) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (node == null) {
            result.put("kind", "none");
            return result;
        }
        result.put("kind", node.getClass().getSimpleName());
        result.put("id", node.getID());
        result.put("name", node.getName());
        result.put("label", node.makeLongString());
        if (node instanceof JClass) {
            JClass cls = (JClass) node;
            result.put("class_name", cls.getFullName());
        }
        return result;
    }

    private JClass requireClass(String className) {
        if (className == null || className.isBlank()) {
            throw new IllegalArgumentException("class_name is required for this GUI action");
        }
        JClass node = findClass(className);
        if (node == null) {
            throw new IllegalArgumentException("Class not found: " + className);
        }
        return node;
    }

    private JClass findClass(String className) {
        for (JavaClass cls : mainWindow.getWrapper().getIncludedClassesWithInners()) {
            if (className.equals(cls.getFullName())) {
                return mainWindow.getCacheObject().getNodeCache().makeFrom(cls);
            }
        }
        return null;
    }

    private void selectClassIfProvided(String className) {
        if (className != null && !className.isBlank()) {
            mainWindow.getTabsController().selectTab(requireClass(className));
        }
    }

    private void setCodeMode(String mode, String side) {
        ContentPanel panel = mainWindow.getTabbedPane().getSelectedContentPanel();
        if (!(panel instanceof ClassCodeContentPanel)) {
            throw new IllegalArgumentException("The selected tab does not contain a class code editor");
        }
        ClassCodeContentPanel codePanel = (ClassCodeContentPanel) panel;
        if ("smali".equals(mode)) {
            codePanel.showSmaliPane(side);
        } else if ("java".equals(mode)) {
            codePanel.showJavaPane(side);
        } else {
            throw new IllegalArgumentException("mode must be 'java' or 'smali', got: " + mode);
        }
    }

    private boolean isSplitView() {
        ContentPanel panel = mainWindow.getTabbedPane().getSelectedContentPanel();
        return panel instanceof ClassCodeContentPanel && ((ClassCodeContentPanel) panel).isSplitView();
    }

    private void setSplitView(boolean enabled) {
        ContentPanel panel = mainWindow.getTabbedPane().getSelectedContentPanel();
        if (!(panel instanceof ClassCodeContentPanel)) {
            throw new IllegalArgumentException("The selected tab does not contain a class code editor");
        }
        ((ClassCodeContentPanel) panel).setSplitView(enabled);
    }

    private JsonNode readRequest(Context ctx) {
        String body = ctx.body();
        if (body == null || body.isBlank()) {
            throw new IllegalArgumentException("JSON request body is required");
        }
        try {
            JsonNode request = OBJECT_MAPPER.readTree(body);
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

    private static String requiredText(JsonNode object, String field) {
        String value = optionalText(object, field);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " is required");
        }
        return value;
    }

    private static String optionalText(JsonNode object, String field) {
        JsonNode value = object.get(field);
        return value == null || value.isNull() ? null : value.asText();
    }

    private static int requiredInt(JsonNode object, String field) {
        JsonNode value = object.get(field);
        if (value == null || !value.isIntegralNumber()) {
            throw new IllegalArgumentException(field + " must be an integer");
        }
        return value.intValue();
    }

    private static int optionalInt(JsonNode object, String field, int defaultValue) {
        return object.has(field) ? requiredInt(object, field) : defaultValue;
    }

    private static boolean optionalBoolean(JsonNode object, String field, boolean defaultValue) {
        JsonNode value = object.get(field);
        if (value == null || value.isNull()) {
            return defaultValue;
        }
        if (!value.isBoolean()) {
            throw new IllegalArgumentException(field + " must be a boolean");
        }
        return value.booleanValue();
    }

    private static boolean booleanQuery(Context ctx, String name, boolean defaultValue) {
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

    private static int intQuery(Context ctx, String name, int defaultValue, int min, int max) {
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

    private static <T> T runOnEdt(Callable<T> callable) throws Exception {
        if (SwingUtilities.isEventDispatchThread()) {
            return callable.call();
        }
        FutureTask<T> task = new FutureTask<>(callable);
        SwingUtilities.invokeAndWait(task);
        try {
            return task.get();
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Exception) {
                throw (Exception) cause;
            }
            if (cause instanceof Error) {
                throw (Error) cause;
            }
            throw new RuntimeException("GUI operation failed", cause);
        }
    }

    private static String rootMessage(Throwable error) {
        Throwable current = error;
        while (current.getCause() != null) {
            current = current.getCause();
        }
        return current.getMessage() == null ? current.getClass().getSimpleName() : current.getMessage();
    }
}
