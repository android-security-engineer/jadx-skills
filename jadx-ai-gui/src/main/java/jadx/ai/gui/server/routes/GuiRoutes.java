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
    /** Default row budget for {@code expand_all_tree}; each class adds one lazy decompile. */
    private static final int DEFAULT_EXPAND_ALL_MAX_NODES = 500;

    private final MainWindow mainWindow;

    public GuiRoutes(MainWindow mainWindow) {
        this.mainWindow = mainWindow;
    }

    public void handleState(Context ctx) {
        try {
            boolean includeCode = GuiRequestUtils.booleanQuery(ctx, "include_code", false);
            int maxTextChars = GuiRequestUtils.intQuery(ctx, "max_text_chars", DEFAULT_MAX_TEXT_CHARS, 0, MAX_TEXT_CHARS);
            ctx.json(runOnEdt(() -> buildState(includeCode, maxTextChars)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            JadxAIMCPPluginError.handleError(ctx, "Failed to read JADX GUI state: " + GuiRequestUtils.rootMessage(e), e, logger);
        }
    }

    public void handleAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            Map<String, Object> result = runOnEdt(() -> executeAction(action, request));
            ctx.json(result);
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            JadxAIMCPPluginError.handleError(ctx, "Failed to perform JADX GUI action: " + GuiRequestUtils.rootMessage(e), e, logger);
        }
    }

    private Map<String, Object> executeAction(String action, JsonNode request) {
        String normalizedAction = action.trim().toLowerCase(Locale.ROOT);
        String className = GuiRequestUtils.optionalText(request, "class_name");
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
                setCodeMode("smali", GuiRequestUtils.optionalText(request, "side"));
                break;
            case "show_java":
                selectClassIfProvided(className);
                setCodeMode("java", GuiRequestUtils.optionalText(request, "side"));
                break;
            case "set_editor_mode":
                selectClassIfProvided(className);
                setCodeMode(GuiRequestUtils.requiredText(request, "mode"), GuiRequestUtils.optionalText(request, "side"));
                break;
            case "toggle_split_view":
                selectClassIfProvided(className);
                setSplitView(GuiRequestUtils.optionalBoolean(request, "enabled", !isSplitView()));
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
            case "expand_all_tree":
                expandAllTreeNodes(GuiRequestUtils.optionalInt(request, "max_nodes", DEFAULT_EXPAND_ALL_MAX_NODES));
                break;
            case "collapse_all_tree":
                mainWindow.getTree().collapseRow(0);
                // Collapsing the root leaves every descendant path collapsed with it, but the
                // selection and scroll position were still pointing at a now-invisible row.
                mainWindow.getTree().setSelectionRow(0);
                break;
            case "select_tree_row": {
                int row = GuiRequestUtils.requiredInt(request, "row");
                JTree tree = mainWindow.getTree();
                if (row < 0 || row >= tree.getRowCount()) {
                    throw new IllegalArgumentException("row must be between 0 and " + (tree.getRowCount() - 1));
                }
                tree.setSelectionRow(row);
                tree.scrollRowToVisible(row);
                break;
            }
            case "locate_class_in_tree": {
                node = requireClass(className);
                mainWindow.selectNodeInTree(attachedTreeNode(node));
                mainWindow.getTree().scrollPathToVisible(new TreePath(attachedTreeNode(node).getPath()));
                break;
            }
            case "hide_tab": {
                node = requireClass(className);
                mainWindow.getTabsController().setTabHidden(node, GuiRequestUtils.optionalBoolean(request, "hidden", true));
                break;
            }
            case "preview_tab": {
                node = requireClass(className);
                mainWindow.getTabsController().previewTab(node);
                break;
            }
            case "open_in_background": {
                node = requireClass(className);
                mainWindow.getTabsController().openTab(node, true, false);
                break;
            }
            case "scroll_to_offset": {
                selectClassIfProvided(className);
                AbstractCodeArea area = requireCurrentCodeArea();
                int offset = GuiRequestUtils.requiredInt(request, "offset");
                int length = area.getDocument().getLength();
                if (offset < 0 || offset > length) {
                    throw new IllegalArgumentException("offset must be between 0 and " + length);
                }
                area.setCaretPosition(offset);
                area.scrollToPos(offset);
                break;
            }
            case "select_method_under_caret": {
                AbstractCodeArea area = requireCurrentCodeArea();
                if (!(area instanceof jadx.gui.ui.codearea.CodeArea)) {
                    throw new IllegalArgumentException("Selected tab is not a Java editor");
                }
                jadx.gui.treemodel.JNode under = ((jadx.gui.ui.codearea.CodeArea) area).getEnclosingNodeUnderCaret();
                if (under == null) {
                    throw new IllegalArgumentException("No method/field node under the caret");
                }
                mainWindow.getTabsController().codeJump(under);
                break;
            }
            case "fold_at_caret": {
                AbstractCodeArea area = requireCurrentCodeArea();
                if (!(area instanceof org.fife.ui.rsyntaxtextarea.RSyntaxTextArea)) {
                    throw new IllegalArgumentException("Selected tab has no code folding support");
                }
                org.fife.ui.rsyntaxtextarea.RSyntaxTextArea rsta =
                        (org.fife.ui.rsyntaxtextarea.RSyntaxTextArea) area;
                org.fife.ui.rsyntaxtextarea.folding.FoldManager folds = rsta.getFoldManager();
                if (folds == null || !folds.isCodeFoldingSupportedAndEnabled()) {
                    throw new IllegalArgumentException("Code folding is disabled in this editor");
                }
                int line = rsta.getCaretLineNumber();
                org.fife.ui.rsyntaxtextarea.folding.Fold fold = folds.getFoldForLine(line);
                if (fold == null) {
                    // A caret inside a collapsed region belongs to the enclosing fold, not to a
                    // fold that starts on this line; fall back to the deepest containing fold.
                    fold = folds.getDeepestFoldContaining(rsta.getCaretPosition());
                }
                if (fold == null) {
                    throw new IllegalArgumentException("No foldable region at line " + (line + 1));
                }
                fold.toggleCollapsedState();
                break;
            }
            case "unfold_all": {
                AbstractCodeArea area = requireCurrentCodeArea();
                if (!(area instanceof org.fife.ui.rsyntaxtextarea.RSyntaxTextArea)) {
                    throw new IllegalArgumentException("Selected tab has no code folding support");
                }
                org.fife.ui.rsyntaxtextarea.RSyntaxTextArea rsta =
                        (org.fife.ui.rsyntaxtextarea.RSyntaxTextArea) area;
                unfoldAll(rsta);
                break;
            }
            case "fold_all": {
                AbstractCodeArea area = requireCurrentCodeArea();
                if (!(area instanceof org.fife.ui.rsyntaxtextarea.RSyntaxTextArea)) {
                    throw new IllegalArgumentException("Selected tab has no code folding support");
                }
                org.fife.ui.rsyntaxtextarea.RSyntaxTextArea rsta =
                        (org.fife.ui.rsyntaxtextarea.RSyntaxTextArea) area;
                foldAll(rsta);
                break;
            }
            case "undo": {
                AbstractCodeArea area = requireCurrentCodeArea();
                if (!(area instanceof org.fife.ui.rtextarea.RTextArea)) {
                    throw new IllegalArgumentException("Selected tab does not support undo");
                }
                org.fife.ui.rtextarea.RTextArea rtext = (org.fife.ui.rtextarea.RTextArea) area;
                if (!rtext.canUndo()) {
                    throw new IllegalArgumentException("Nothing to undo");
                }
                rtext.undoLastAction();
                break;
            }
            case "redo": {
                AbstractCodeArea area = requireCurrentCodeArea();
                if (!(area instanceof org.fife.ui.rtextarea.RTextArea)) {
                    throw new IllegalArgumentException("Selected tab does not support redo");
                }
                org.fife.ui.rtextarea.RTextArea rtext = (org.fife.ui.rtextarea.RTextArea) area;
                if (!rtext.canRedo()) {
                    throw new IllegalArgumentException("Nothing to redo");
                }
                rtext.redoLastAction();
                break;
            }
            case "reset_layout":
                mainWindow.getDocking().resetLayout();
                break;
            default:
                throw new IllegalArgumentException("Unknown GUI action: " + action
                        + ". Supported actions: open_class, select_tab, close_tab, show_smali, show_java, "
                        + "set_editor_mode, toggle_split_view, select_tree_node, select_method, select_field, "
                        + "goto_location, set_selection, search, expand_tree, collapse_tree, hide_tab, "
                        + "preview_tab, open_in_background, scroll_to_offset, select_method_under_caret, reset_layout, "
                        + "expand_all_tree, collapse_all_tree, select_tree_row, locate_class_in_tree, "
                        + "fold_at_caret, fold_all, unfold_all, undo, redo");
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
                "expand_tree", "collapse_tree", "hide_tab", "preview_tab", "open_in_background",
                "scroll_to_offset", "select_method_under_caret", "reset_layout",
                "expand_all_tree", "collapse_all_tree", "select_tree_row", "locate_class_in_tree",
                "fold_at_caret", "fold_all", "unfold_all", "undo", "redo"));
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
            offset = GuiRequestUtils.requiredInt(request, "offset");
        } else {
            int line = GuiRequestUtils.requiredInt(request, "line");
            int column = GuiRequestUtils.optionalInt(request, "column", 0);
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
        int start = GuiRequestUtils.requiredInt(request, "start");
        int end = GuiRequestUtils.requiredInt(request, "end");
        int length = codeArea.getDocument().getLength();
        if (start < 0 || end < start || end > length) {
            throw new IllegalArgumentException("selection must satisfy 0 <= start <= end <= " + length);
        }
        codeArea.select(start, end);
        codeArea.requestFocusInWindow();
    }

    private void search(JsonNode request) {
        AbstractCodeArea codeArea = requireCurrentCodeArea();
        String query = GuiRequestUtils.requiredText(request, "query");
        boolean caseSensitive = GuiRequestUtils.optionalBoolean(request, "case_sensitive", false);
        String text = codeArea.getText();
        int start = Math.min(codeArea.getCaretPosition(), text.length());
        int match = GuiRequestUtils.findText(text, query, start, caseSensitive);
        if (match < 0 && start > 0) {
            match = GuiRequestUtils.findText(text, query, 0, caseSensitive);
        }
        if (match < 0) {
            throw new IllegalArgumentException("Text not found: " + query);
        }
        codeArea.scrollToPos(match);
        codeArea.select(match, match + query.length());
        codeArea.requestFocusInWindow();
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
        JClass cls = requireClass(GuiRequestUtils.optionalText(request, "class_name"));
        String methodName = GuiRequestUtils.requiredText(request, "method_name");
        String methodSignature = GuiRequestUtils.optionalText(request, "method_signature");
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
        JClass cls = requireClass(GuiRequestUtils.optionalText(request, "class_name"));
        String fieldName = GuiRequestUtils.requiredText(request, "field_name");
        cls.update();
        for (JavaField field : cls.getCls().getFields()) {
            if (fieldName.equals(field.getName()) || fieldName.equals(field.getFullName())) {
                return (JField) mainWindow.getCacheObject().getNodeCache().makeFrom(field);
            }
        }
        throw new IllegalArgumentException("Field not found: " + fieldName + " in " + cls.getFullName());
    }

    private JNode resolveTreeNode(JsonNode request) {
        if (GuiRequestUtils.optionalText(request, "method_name") != null) {
            return requireMethod(request);
        }
        if (GuiRequestUtils.optionalText(request, "field_name") != null) {
            return requireField(request);
        }
        return requireClass(GuiRequestUtils.optionalText(request, "class_name"));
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

    /**
     * Expand the tree breadth-first over the rows that exist as expansion proceeds.
     *
     * <p>{@code JTree.expandRow(0)} expands only the root, which is what this action used to do
     * and why a caller saw "3 expanded nodes" before and after. Classes are {@link JLoadableNode}
     * and only gain members after decompilation, so each path is passed through
     * {@code fireTreeWillExpand} first — that is what schedules the lazy load, exactly like
     * clicking a node's expander in the UI. Newly created rows are appended to the walk, so the
     * expansion reaches members as they materialize. {@code max_nodes} bounds the walk because a
     * real APK can hold tens of thousands of nodes and each class load is a decompile.
     */
    private void expandAllTreeNodes(int maxNodes) {
        JTree tree = mainWindow.getTree();
        int limit = Math.max(1, maxNodes);
        int expanded = 0;
        for (int row = 0; row < tree.getRowCount() && expanded < limit; row++) {
            TreePath path = tree.getPathForRow(row);
            if (path == null) {
                continue;
            }
            Object node = path.getLastPathComponent();
            if (node instanceof jadx.gui.treemodel.JLoadableNode) {
                try {
                    tree.fireTreeWillExpand(path);
                } catch (javax.swing.tree.ExpandVetoException e) {
                    // A listener declined to expand; keep walking the rest of the tree.
                    continue;
                }
            }
            tree.expandPath(path);
            expanded++;
        }
    }

    private static void unfoldAll(org.fife.ui.rsyntaxtextarea.RSyntaxTextArea area) {
        org.fife.ui.rsyntaxtextarea.folding.FoldManager folds = area.getFoldManager();
        if (folds == null) {
            throw new IllegalArgumentException("Code folding is disabled in this editor");
        }
        for (int line = 0; line < area.getLineCount(); line++) {
            org.fife.ui.rsyntaxtextarea.folding.Fold fold = folds.getFoldForLine(line);
            if (fold != null) {
                setFoldCollapsed(fold, false);
            }
        }
    }

    private static void foldAll(org.fife.ui.rsyntaxtextarea.RSyntaxTextArea area) {
        org.fife.ui.rsyntaxtextarea.folding.FoldManager folds = area.getFoldManager();
        if (folds == null) {
            throw new IllegalArgumentException("Code folding is disabled in this editor");
        }
        for (int line = 0; line < area.getLineCount(); line++) {
            org.fife.ui.rsyntaxtextarea.folding.Fold fold = folds.getFoldForLine(line);
            if (fold != null && fold.getHasChildFolds()) {
                // Collapsing the outermost fold hides its children; collapsing leaves here would
                // produce one visible line per nested fold instead of one per top-level body.
                setFoldCollapsed(fold, true);
            }
        }
    }

    private static void setFoldCollapsed(org.fife.ui.rsyntaxtextarea.folding.Fold fold, boolean collapsed) {
        if (fold.isCollapsed() != collapsed && !fold.isOnSingleLine()) {
            fold.setCollapsed(collapsed);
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

}
