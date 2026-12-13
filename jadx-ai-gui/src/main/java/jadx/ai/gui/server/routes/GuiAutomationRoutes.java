package jadx.ai.gui.server.routes;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.javalin.http.Context;

import jadx.api.ICodeInfo;
import jadx.api.JavaClass;
import jadx.api.JavaField;
import jadx.api.JavaMethod;
import jadx.api.JavaNode;
import jadx.api.data.CommentStyle;
import jadx.api.data.ICodeComment;
import jadx.api.data.impl.JadxCodeComment;
import jadx.api.data.impl.JadxCodeData;
import jadx.api.data.impl.JadxCodeRef;
import jadx.api.data.impl.JadxNodeRef;
import jadx.core.dex.instructions.args.ArgType;
import jadx.core.dex.nodes.MethodNode;
import jadx.gui.JadxWrapper;
import jadx.gui.logs.ILogListener;
import jadx.gui.logs.LogCollector;
import jadx.gui.logs.LogEvent;
import jadx.gui.logs.LogOptions;
import jadx.gui.settings.JadxProject;
import jadx.gui.settings.JadxSettings;
import jadx.gui.treemodel.JClass;
import jadx.gui.treemodel.JField;
import jadx.gui.treemodel.JMethod;
import jadx.gui.treemodel.JNode;
import jadx.gui.ui.MainWindow;
import jadx.gui.ui.codearea.AbstractCodeArea;
import jadx.gui.ui.codearea.ClassCodeContentPanel;
import jadx.gui.ui.codearea.CodeArea;
import jadx.gui.ui.codearea.CodePanel;
import jadx.gui.ui.dialog.SearchDialog;
import jadx.gui.ui.dock.DockingManager;
import jadx.gui.ui.graphs.CallGraphDialog;
import jadx.gui.ui.graphs.ClassInheritanceGraphDialog;
import jadx.gui.ui.graphs.ClassMethodGraphDialog;
import jadx.gui.ui.graphs.ControlFlowGraphDialog;
import jadx.gui.ui.panel.ContentPanel;
import jadx.gui.ui.panel.JDebuggerPanel;
import jadx.gui.utils.LafManager;
import jadx.gui.utils.UiUtils;

import jadx.ai.gui.utils.JadxAIMCPPluginError;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.imageio.ImageIO;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.lang.ref.WeakReference;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;

/**
 * Extended live-GUI automation: everything a human can do from the menus, docks, code
 * editor and dialogs, exposed as HTTP calls so an agent can drive JADX exactly like a person.
 *
 * <p>This class owns the endpoints that were missing from the original 35-capability port:
 * input loading, search dialogs, per-class usage/xrefs, comment editing, graph viewers,
 * log viewer, dock panels, UI settings (theme/font/zoom/line-wrap), project open/save/export,
 * a screenshot, and a set of extra semantic code-area actions (copy-to-clipboard, rename
 * dialog, quick search, etc.).
 *
 * <p>All Swing access is marshalled through {@link #runOnEdt(Callable)}; long-running loads run
 * on the GUI background executor and are observed via partial state, never by blocking the EDT.
 */
public class GuiAutomationRoutes {
    private static final Logger logger = LoggerFactory.getLogger(GuiAutomationRoutes.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private final MainWindow mainWindow;

    /** Ring buffer of the most recent log lines, populated on demand by a registered listener. */
    private final RecentLogBuffer logBuffer = new RecentLogBuffer();

    public GuiAutomationRoutes(MainWindow mainWindow) {
        this.mainWindow = mainWindow;
    }

    // ------------------------------------------------------------------------------------
    // Read endpoints: project / input / status
    // ------------------------------------------------------------------------------------

    public void handleProjectInfo(Context ctx) {
        try {
            Map<String, Object> info = runOnEdt(this::buildProjectInfo);
            ctx.json(info);
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to read project info", e);
        }
    }

    private Map<String, Object> buildProjectInfo() {
        JadxProject project = mainWindow.getProject();
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("loaded", mainWindow.isLoaded());
        info.put("name", project.getName());
        Path projectPath = project.getProjectPath();
        info.put("project_path", projectPath == null ? null : projectPath.toString());
        info.put("saved", project.isSaved());
        info.put("initial", project.isInitial());
        List<String> files = new ArrayList<>();
        for (Path p : project.getFilePaths()) {
            files.add(p.toAbsolutePath().toString());
        }
        info.put("input_files", files);
        info.put("live_reload", project.isEnableLiveReload());
        info.put("class_count", mainWindow.getWrapper().getIncludedClassesWithInners().size());
        return info;
    }

    public void handleStatus(Context ctx) {
        try {
            ctx.json(runOnEdt(this::buildStatus));
        } catch (Exception e) {
            error(ctx, "Failed to read GUI status", e);
        }
    }

    private Map<String, Object> buildStatus() {
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("loaded", mainWindow.isLoaded());
        status.put("title", mainWindow.getTitle());
        JDebuggerPanel debugger = mainWindow.getDebuggerPanel();
        Map<String, Object> dbg = new LinkedHashMap<>();
        dbg.put("panel_initialized", debugger != null);
        boolean debugging = false;
        boolean suspended = false;
        if (debugger != null && debugger.getDbgController() != null) {
            debugging = debugger.getDbgController().isDebugging();
            suspended = debugger.getDbgController().isSuspended();
        }
        dbg.put("attached", debugging);
        dbg.put("suspended", suspended);
        status.put("debugger", dbg);
        status.put("log_shown", mainWindow.isLogPanelShown());
        status.put("quick_tabs_shown", mainWindow.isQuickTabsVisible());
        status.put("flatten_packages", mainWindow.isFlattenPackage());
        // Long-running work (initial load, export, decompile-all) is only observable here; a
        // client polling "loaded" cannot tell "still loading, 40%" from "load failed".
        jadx.gui.ui.panel.ProgressPanel progress = mainWindow.getProgressPanel();
        Map<String, Object> job = new LinkedHashMap<>();
        if (progress == null) {
            job.put("available", false);
        } else {
            job.put("available", true);
            job.put("busy", progress.isProgressShown());
            job.put("label", progress.getProgressLabelText());
            job.put("indeterminate", progress.isProgressIndeterminate());
            job.put("percent", progress.isProgressIndeterminate() ? -1 : progress.getProgressValue());
            job.put("cancelable", progress.isCancelButtonVisible());
        }
        status.put("background_job", job);
        status.put("gui_version", jadx.api.JadxDecompiler.getVersion());
        // When true, a failing menu navigation throws (the endpoint answers 400) instead of
        // showing a modal error box that would park the requesting HTTP call indefinitely.
        status.put("automation_mode", mainWindow.isAutomationMode());
        return status;
    }

    public void handleLogs(Context ctx) {
        try {
            int count = GuiRequestUtils.intQuery(ctx, "count", 200, 1, RecentLogBuffer.CAPACITY);
            String level = ctx.queryParam("level");
            ctx.json(runOnEdt(() -> logBuffer.snapshot(count, level)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to read logs", e);
        }
    }

    public void handleSettings(Context ctx) {
        try {
            ctx.json(runOnEdt(this::buildSettings));
        } catch (Exception e) {
            error(ctx, "Failed to read settings", e);
        }
    }

    private Map<String, Object> buildSettings() {
        JadxSettings settings = mainWindow.getSettings();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("laf_theme", settings.getLafTheme());
        result.put("laf_themes", List.of(LafManager.getThemes()));
        result.put("editor_theme", settings.getEditorTheme());
        result.put("ui_zoom", settings.getUiZoom());
        result.put("apply_ui_zoom_to_fonts", settings.isApplyUiZoomToFonts());
        result.put("code_font", settings.getCodeFont().getName() + " " + settings.getCodeFont().getSize());
        result.put("code_font_size", settings.getCodeFont().getSize());
        result.put("smali_font_size", settings.getSmaliFont().getSize());
        result.put("ui_font_size", settings.getUiFont().getSize());
        result.put("line_wrap", settings.isCodeAreaLineWrap());
        result.put("line_numbers_mode", settings.getLineNumbersMode().name());
        result.put("enable_preview_tab", settings.isEnablePreviewTab());
        result.put("show_heap_usage_bar", settings.isShowHeapUsageBar());
        result.put("flatten_packages", settings.isFlattenPackage());
        result.put("deobfuscation_on", settings.isDeobfuscationOn());
        return result;
    }

    public void handleScreenshot(Context ctx) {
        try {
            byte[] png = runOnEdt(this::captureWindowPng);
            ctx.contentType("image/png");
            ctx.result(png);
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to capture screenshot", e);
        }
    }

    private byte[] captureWindowPng() throws Exception {
        int width = mainWindow.getWidth();
        int height = mainWindow.getHeight();
        if (width <= 0 || height <= 0) {
            throw new IllegalArgumentException("Main window is not visible (no size); cannot capture screenshot");
        }
        BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB);
        java.awt.Graphics2D g = image.createGraphics();
        try {
            // Render the live components (works even without a screen capture permission).
            mainWindow.getRootPane().paint(g);
        } finally {
            g.dispose();
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(image, "png", out);
        return out.toByteArray();
    }

    // ------------------------------------------------------------------------------------
    // Project lifecycle: open / add / new / reload / save / export / close
    // ------------------------------------------------------------------------------------

    public void handleProjectAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executeProjectAction(action, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to perform project action", e);
        }
    }

    private Map<String, Object> executeProjectAction(String action, JsonNode request) {
        String normalized = action.trim().toLowerCase();
        switch (normalized) {
            case "open": {
                Path path = requirePath(request, "path");
                mainWindow.addLoadListener(loaded -> true); // ensure status updates are observed
                mainWindow.open(path);
                break;
            }
            case "add": {
                Path path = requirePath(request, "path");
                mainWindow.addFiles(List.of(path));
                break;
            }
            case "new": {
                // A new empty project: open with no inputs is represented by null path? Use reset via project.
                mainWindow.open(List.of());
                break;
            }
            case "reload": {
                mainWindow.reopen();
                break;
            }
            case "save": {
                if (!mainWindow.getProject().isSaveFileSelected()) {
                    throw new IllegalArgumentException(
                            "Project has no saved location yet; use 'save_as' with an explicit 'path'");
                }
                mainWindow.saveProjectAction();
                break;
            }
            case "save_as": {
                Path path = requirePath(request, "path");
                mainWindow.saveProjectAsToPath(path);
                break;
            }
            case "export": {
                Path dir = requirePath(request, "path");
                boolean gradle = GuiRequestUtils.optionalBoolean(request, "gradle", false);
                mainWindow.exportProjectTo(dir.toFile(), gradle);
                break;
            }
            case "close": {
                mainWindow.closeWindowAction();
                break;
            }
            case "decompile_all": {
                mainWindow.requestFullDecompilation();
                break;
            }
            case "set_live_reload": {
                boolean enabled = GuiRequestUtils.optionalBoolean(request, "enabled",
                        !mainWindow.getProject().isEnableLiveReload());
                mainWindow.updateLiveReload(enabled);
                break;
            }
            default:
                throw new IllegalArgumentException("Unknown project action: " + action
                        + ". Supported: open, add, new, reload, save, save_as, export, close, "
                        + "decompile_all, set_live_reload");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("action", normalized);
        result.put("project", buildProjectInfo());
        return result;
    }

    private Path requirePath(JsonNode request, String field) {
        String raw = GuiRequestUtils.requiredText(request, field);
        return Path.of(raw);
    }

    // ------------------------------------------------------------------------------------
    // UI settings mutations
    // ------------------------------------------------------------------------------------

    public void handleSettingsAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executeSettingsAction(action, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to change settings", e);
        }
    }

    private Map<String, Object> executeSettingsAction(String action, JsonNode request) {
        String normalized = action.trim().toLowerCase();
        JadxSettings settings = mainWindow.getSettings();
        switch (normalized) {
            case "set_laf_theme": {
                settings.setLafTheme(GuiRequestUtils.requiredText(request, "value"));
                mainWindow.loadSettings();
                break;
            }
            case "set_editor_theme": {
                settings.setEditorTheme(GuiRequestUtils.requiredText(request, "value"));
                mainWindow.loadSettings();
                break;
            }
            case "set_ui_zoom": {
                float zoom = (float) request.path("value").asDouble();
                if (zoom <= 0.1f || zoom > 5f) {
                    throw new IllegalArgumentException("ui zoom must be between 0.1 and 5.0");
                }
                settings.setUiZoom(zoom);
                mainWindow.loadSettings();
                break;
            }
            case "set_code_font_size": {
                int size = GuiRequestUtils.requiredInt(request, "value");
                settings.setCodeFont(settings.getCodeFont().deriveFont((float) size));
                mainWindow.loadSettings();
                break;
            }
            case "set_smali_font_size": {
                int size = GuiRequestUtils.requiredInt(request, "value");
                settings.setSmaliFont(settings.getSmaliFont().deriveFont((float) size));
                mainWindow.loadSettings();
                break;
            }
            case "set_line_wrap": {
                settings.setCodeAreaLineWrap(GuiRequestUtils.optionalBoolean(request, "enabled", true));
                mainWindow.loadSettings();
                break;
            }
            case "set_line_numbers": {
                String mode = GuiRequestUtils.requiredText(request, "value").toUpperCase();
                try {
                    settings.setLineNumbersMode(jadx.gui.settings.LineNumbersMode.valueOf(mode));
                } catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException("line numbers mode must be one of DISABLE, NORMAL, DEBUG, AUTO");
                }
                mainWindow.loadSettings();
                break;
            }
            case "set_preview_tab": {
                settings.setEnablePreviewTab(GuiRequestUtils.optionalBoolean(request, "enabled", true));
                break;
            }
            case "set_heap_usage_bar": {
                boolean enabled = GuiRequestUtils.optionalBoolean(request, "enabled", true);
                settings.setShowHeapUsageBar(enabled);
                mainWindow.loadSettings();
                break;
            }
            case "set_flatten_packages": {
                mainWindow.setFlattenPackageAction(GuiRequestUtils.optionalBoolean(request, "enabled", true));
                break;
            }
            case "sync_settings": {
                settings.syncAll();
                break;
            }
            default:
                throw new IllegalArgumentException("Unknown settings action: " + action
                        + ". Supported: set_laf_theme, set_editor_theme, set_ui_zoom, set_code_font_size, "
                        + "set_smali_font_size, set_line_wrap, set_line_numbers, set_preview_tab, "
                        + "set_heap_usage_bar, set_flatten_packages, sync_settings");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("action", normalized);
        result.put("settings", buildSettings());
        return result;
    }

    // ------------------------------------------------------------------------------------
    // Dock panels / layout
    // ------------------------------------------------------------------------------------

    public void handlePanelAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executePanelAction(action, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to perform panel action", e);
        }
    }

    private Map<String, Object> executePanelAction(String action, JsonNode request) {
        String normalized = action.trim().toLowerCase();
        switch (normalized) {
            case "show_panel":
                showPanel(GuiRequestUtils.requiredText(request, "panel"));
                break;
            case "hide_panel":
                hidePanel(GuiRequestUtils.requiredText(request, "panel"));
                break;
            case "toggle_panel": {
                String panel = GuiRequestUtils.requiredText(request, "panel");
                if (isPanelShown(panel)) {
                    hidePanel(panel);
                } else {
                    showPanel(panel);
                }
                break;
            }
            case "reset_layout":
                mainWindow.getDocking().resetLayout();
                break;
            default:
                throw new IllegalArgumentException("Unknown panel action: " + action
                        + ". Supported: show_panel, hide_panel, toggle_panel, reset_layout");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("action", normalized);
        result.put("panels", panelStates());
        return result;
    }

    private static DockingManager.Panel parsePanel(String name) {
        String key = name.trim().toUpperCase().replace('-', '_');
        switch (key) {
            case "TREE":
                return DockingManager.Panel.TREE;
            case "EDITORS":
                return DockingManager.Panel.EDITORS;
            case "QUICK_TABS":
                return DockingManager.Panel.QUICK_TABS;
            case "LOG":
                return DockingManager.Panel.LOG;
            case "DEBUGGER":
                return DockingManager.Panel.DEBUGGER;
            default:
                throw new IllegalArgumentException("Unknown panel: " + name
                        + ". Supported: tree, editors, quick_tabs, log, debugger");
        }
    }

    private boolean isPanelShown(String name) {
        DockingManager.Panel panel = parsePanel(name);
        if (panel == DockingManager.Panel.LOG) {
            return mainWindow.isLogPanelShown();
        }
        if (panel == DockingManager.Panel.DEBUGGER) {
            JDebuggerPanel dbg = mainWindow.getDebuggerPanel();
            return dbg != null && mainWindow.getDocking().isShown(panel);
        }
        return mainWindow.getDocking().isShown(panel);
    }

    private void showPanel(String name) {
        DockingManager.Panel panel = parsePanel(name);
        switch (panel) {
            case LOG:
                mainWindow.showLogViewerSync(LogOptions.current());
                break;
            case DEBUGGER:
                mainWindow.showDebuggerPanel();
                break;
            case QUICK_TABS:
                mainWindow.setQuickTabsVisible(true);
                break;
            default:
                mainWindow.getDocking().show(panel);
                break;
        }
    }

    private void hidePanel(String name) {
        DockingManager.Panel panel = parsePanel(name);
        switch (panel) {
            case LOG:
                mainWindow.hideLogViewerSync();
                break;
            case DEBUGGER:
                mainWindow.hideDebuggerPanel();
                break;
            case QUICK_TABS:
                mainWindow.setQuickTabsVisible(false);
                break;
            case EDITORS:
            case TREE:
                throw new IllegalArgumentException(panel.name().toLowerCase()
                        + " panel is core UI and cannot be hidden");
            default:
                mainWindow.getDocking().hide(panel);
                break;
        }
    }

    private List<Map<String, Object>> panelStates() {
        List<Map<String, Object>> panels = new ArrayList<>();
        for (DockingManager.Panel panel : DockingManager.controllablePanels()) {
            Map<String, Object> state = new LinkedHashMap<>();
            state.put("panel", panel.name().toLowerCase());
            state.put("title", mainWindow.getDocking().getPanelTitle(panel));
            state.put("shown", isPanelShown(panel.name()));
            panels.add(state);
        }
        return panels;
    }

    // ------------------------------------------------------------------------------------
    // Search dialogs (the actual global search the menu opens)
    // ------------------------------------------------------------------------------------

    public void handleSearchDialog(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executeSearchDialogAction(action, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to open search dialog", e);
        }
    }

    private Map<String, Object> executeSearchDialogAction(String action, JsonNode request) {
        String normalized = action.trim().toLowerCase();
        switch (normalized) {
            case "text": {
                String text = GuiRequestUtils.optionalText(request, "text");
                if (text == null || text.isBlank()) {
                    SearchDialog.search(mainWindow, SearchDialog.SearchPreset.TEXT);
                } else {
                    SearchDialog.searchText(mainWindow, text);
                }
                break;
            }
            case "class":
                SearchDialog.search(mainWindow, SearchDialog.SearchPreset.CLASS);
                break;
            case "comment":
                SearchDialog.search(mainWindow, SearchDialog.SearchPreset.COMMENT);
                break;
            case "package": {
                String pkg = GuiRequestUtils.requiredText(request, "package");
                SearchDialog.searchPackage(mainWindow, pkg);
                break;
            }
            case "in_active_tab": {
                String kind = GuiRequestUtils.optionalText(request, "kind");
                SearchDialog.SearchPreset preset = SearchDialog.SearchPreset.TEXT;
                if (kind != null) {
                    try {
                        preset = SearchDialog.SearchPreset.valueOf(kind.trim().toUpperCase());
                    } catch (IllegalArgumentException e) {
                        throw new IllegalArgumentException("kind must be one of TEXT, CLASS, COMMENT");
                    }
                }
                SearchDialog.searchInActiveTab(mainWindow, preset);
                break;
            }
            default:
                throw new IllegalArgumentException("Unknown search action: " + action
                        + ". Supported: text, class, comment, package, in_active_tab");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("action", normalized);
        return result;
    }

    // ------------------------------------------------------------------------------------
    // Comments (add / update / remove on a class, method, field or instruction offset)
    // ------------------------------------------------------------------------------------

    public void handleCommentAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executeCommentAction(ctx, action, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to change comment", e);
        }
    }

    private Map<String, Object> executeCommentAction(Context ctx, String action, JsonNode request) {
        String normalized = action.trim().toLowerCase();
        JadxProject project = mainWindow.getProject();
        JadxCodeData codeData = project.getCodeData();
        if (codeData == null) {
            codeData = new JadxCodeData();
        }
        List<ICodeComment> comments = new ArrayList<>(codeData.getComments());
        switch (normalized) {
            case "add":
                comments.add(buildComment(request));
                break;
            case "remove": {
                String text = GuiRequestUtils.optionalText(request, "comment");
                JadxNodeRef nodeRef = buildNodeRef(request);
                JadxCodeRef codeRef = buildCodeRef(request);
                boolean removed = comments.removeIf(c -> {
                    if (text != null && !text.equals(c.getComment())) {
                        return false;
                    }
                    if (!nodeRef.equals(c.getNodeRef())) {
                        return false;
                    }
                    return codeRef == null ? c.getCodeRef() == null : codeRef.equals(c.getCodeRef());
                });
                if (!removed) {
                    throw new IllegalArgumentException("No matching comment to remove");
                }
                break;
            }
            case "clear":
                comments.clear();
                break;
            case "list":
                Map<String, Object> listResult = okResult("list");
                listResult.put("comments", describeComments(comments));
                return listResult;
            default:
                throw new IllegalArgumentException("Unknown comment action: " + action
                        + ". Supported: add, remove, clear, list");
        }
        codeData.setComments(comments);
        project.setCodeData(codeData);
        mainWindow.getWrapper().reloadCodeData();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("action", normalized);
        result.put("comments", describeComments(comments));
        return result;
    }

    private ICodeComment buildComment(JsonNode request) {
        String text = GuiRequestUtils.requiredText(request, "comment");
        CommentStyle style = CommentStyle.LINE;
        String styleStr = GuiRequestUtils.optionalText(request, "style");
        if (styleStr != null) {
            try {
                style = CommentStyle.valueOf(styleStr.trim().toUpperCase());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("style must be one of LINE, BLOCK, BLOCK_CONDENSED");
            }
        }
        return new JadxCodeComment(buildNodeRef(request), buildCodeRef(request), text, style);
    }

    private JadxNodeRef buildNodeRef(JsonNode request) {
        String className = GuiRequestUtils.requiredText(request, "class_name");
        JavaClass cls = findClass(className);
        if (cls == null) {
            throw new IllegalArgumentException("Class not found: " + className);
        }
        String methodName = GuiRequestUtils.optionalText(request, "method_name");
        if (methodName != null) {
            JavaMethod mth = findMethod(cls, methodName, GuiRequestUtils.optionalText(request, "method_signature"));
            return JadxNodeRef.forMth(mth);
        }
        String fieldName = GuiRequestUtils.optionalText(request, "field_name");
        if (fieldName != null) {
            for (JavaField fld : cls.getFields()) {
                if (fld.getName().equals(fieldName) || fld.getFullName().equals(fieldName)) {
                    return JadxNodeRef.forFld(fld);
                }
            }
            throw new IllegalArgumentException("Field not found: " + fieldName + " in " + className);
        }
        return JadxNodeRef.forCls(cls);
    }

    private JadxCodeRef buildCodeRef(JsonNode request) {
        if (request.hasNonNull("offset")) {
            return JadxCodeRef.forInsn(GuiRequestUtils.requiredInt(request, "offset"));
        }
        return null;
    }

    private List<Map<String, Object>> describeComments(List<ICodeComment> comments) {
        List<Map<String, Object>> list = new ArrayList<>();
        for (ICodeComment c : comments) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("node", c.getNodeRef() == null ? null : c.getNodeRef().getType() + " " + c.getNodeRef().getDeclaringClass());
            item.put("code_ref", c.getCodeRef() == null ? null : c.getCodeRef().toString());
            item.put("comment", c.getComment());
            item.put("style", c.getStyle() == null ? null : c.getStyle().name());
            list.add(item);
        }
        return list;
    }

    // ------------------------------------------------------------------------------------
    // Graph viewers (the popup menu's graphs, opened as real windows)
    // ------------------------------------------------------------------------------------

    public void handleGraphAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String type = GuiRequestUtils.requiredText(request, "type");
            ctx.json(runOnEdt(() -> openGraph(type, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to open graph", e);
        }
    }

    private Map<String, Object> openGraph(String type, JsonNode request) {
        String normalized = type.trim().toLowerCase();
        String className = GuiRequestUtils.optionalText(request, "class_name");
        String methodName = GuiRequestUtils.optionalText(request, "method_name");
        String methodSignature = GuiRequestUtils.optionalText(request, "method_signature");
        switch (normalized) {
            case "call": {
                JMethod method = requireJMethod(request);
                CallGraphDialog.open(mainWindow, method);
                break;
            }
            case "control_flow":
            case "cfg": {
                JMethod method = requireJMethod(request);
                ControlFlowGraphDialog.open(mainWindow, method);
                break;
            }
            case "inheritance": {
                JClass cls = requireJClass(className);
                ClassInheritanceGraphDialog.open(mainWindow, cls);
                break;
            }
            case "class_method":
            case "methods": {
                JClass cls = requireJClass(className);
                ClassMethodGraphDialog.open(mainWindow, cls);
                break;
            }
            default:
                throw new IllegalArgumentException("Unknown graph type: " + type
                        + ". Supported: call, control_flow, inheritance, class_method");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("type", normalized);
        result.put("class_name", className);
        result.put("method_name", methodName);
        result.put("method_signature", methodSignature);
        return result;
    }

    // ------------------------------------------------------------------------------------
    // Clipboard / references / frida / xposed for a class, method or field
    // ------------------------------------------------------------------------------------

    public void handleCodeAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executeCodeAction(action, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to perform code action", e);
        }
    }

    private Map<String, Object> executeCodeAction(String action, JsonNode request) {
        String normalized = action.trim().toLowerCase();
        JNode node = resolveNode(request);
        String copied;
        switch (normalized) {
            case "copy_reference":
                copied = copyReference(node);
                break;
            case "copy_smali_reference":
                copied = copySmaliReference(node);
                break;
            case "copy_frida": {
                copied = jadx.gui.utils.CodeSnippetGenerator.frida(node);
                break;
            }
            case "copy_xposed": {
                copied = jadx.gui.utils.CodeSnippetGenerator.xposed(node, mainWindow.getSettings().getXposedCodegenLanguage());
                break;
            }
            case "rename": {
                String newName = GuiRequestUtils.optionalText(request, "new_name");
                mainWindow.startRename(node, newName);
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("ok", true);
                result.put("action", normalized);
                return result;
            }
            default:
                throw new IllegalArgumentException("Unknown code action: " + action
                        + ". Supported: copy_reference, copy_smali_reference, copy_frida, copy_xposed, rename");
        }
        if (copied != null) {
            CopyHelper.copy(copied);
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("action", normalized);
        result.put("text", copied);
        return result;
    }

    private JNode resolveNode(JsonNode request) {
        String className = GuiRequestUtils.optionalText(request, "class_name");
        String methodName = GuiRequestUtils.optionalText(request, "method_name");
        if (methodName != null) {
            return findJMethod(className, methodName, GuiRequestUtils.optionalText(request, "method_signature"));
        }
        String fieldName = GuiRequestUtils.optionalText(request, "field_name");
        if (fieldName != null) {
            return findJField(className, fieldName);
        }
        return findJClass(className);
    }

    private String copyReference(JNode node) {
        JavaNode javaNode = node.getJavaNode();
        if (javaNode instanceof JavaClass) {
            return javaNode.getFullName();
        }
        if (javaNode instanceof JavaMethod) {
            return ((JavaMethod) javaNode).getDeclaringClass().getFullName() + '.' + javaNode.getName();
        }
        if (javaNode instanceof JavaField) {
            return ((JavaField) javaNode).getDeclaringClass().getFullName() + '.' + javaNode.getName();
        }
        throw new IllegalArgumentException("copy_reference supports only class, method and field nodes");
    }

    private String copySmaliReference(JNode node) {
        JavaNode javaNode = node.getJavaNode();
        if (javaNode instanceof JavaClass) {
            return jadx.core.codegen.TypeGen.signature(((JavaClass) javaNode).getClassNode().getClassInfo().getType());
        }
        if (javaNode instanceof JavaMethod) {
            MethodNode mth = ((JavaMethod) javaNode).getMethodNode();
            return jadx.core.codegen.TypeGen.signature(mth.getMethodInfo().getDeclClass().getType())
                    + "->" + mth.getMethodInfo().getShortId();
        }
        if (javaNode instanceof JavaField) {
            jadx.core.dex.info.FieldInfo fld = ((JavaField) javaNode).getFieldNode().getFieldInfo();
            return jadx.core.codegen.TypeGen.signature(fld.getDeclClass().getType())
                    + "->" + fld.getName() + ':' + jadx.core.codegen.TypeGen.signature(fld.getType());
        }
        throw new IllegalArgumentException("copy_smali_reference supports only class, method and field nodes");
    }

    // ------------------------------------------------------------------------------------
    // Helper indirection: UiUtils.copyToClipboard (kept for clarity at call sites)
    // ------------------------------------------------------------------------------------

    private static final class CopyHelper {
        static void copy(String text) {
            UiUtils.copyToClipboard(text);
        }
    }

    // ------------------------------------------------------------------------------------
    // Usage / xrefs dialogs (the popup menu's "Find usage" windows)
    // ------------------------------------------------------------------------------------

    public void handleUsageDialog(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            ctx.json(runOnEdt(() -> {
                String variant = GuiRequestUtils.optionalText(request, "variant");
                JNode node = resolveNode(request);
                if ("plus".equalsIgnoreCase(variant)) {
                    jadx.gui.ui.dialog.UsageDialogPlus.open(mainWindow, node);
                } else {
                    jadx.gui.ui.dialog.UsageDialog.open(mainWindow, node);
                }
                return okResult("usage_dialog");
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to open usage dialog", e);
        }
    }

    public void handleGoToDeclaration(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            ctx.json(runOnEdt(() -> {
                JNode node = resolveNode(request);
                mainWindow.getTabsController().codeJump(node);
                return okResult("goto_declaration");
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to go to declaration", e);
        }
    }

    // ------------------------------------------------------------------------------------
    // Tab management beyond open/select/close (pin, bookmark, preview, close all, ...)
    // ------------------------------------------------------------------------------------

    public void handleTabAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executeTabAction(action, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to perform tab action", e);
        }
    }

    private Map<String, Object> executeTabAction(String action, JsonNode request) {
        String normalized = action.trim().toLowerCase();
        jadx.gui.ui.tab.TabsController tabs = mainWindow.getTabsController();
        switch (normalized) {
            case "pin":
            case "unpin": {
                JClass cls = requireJClass(GuiRequestUtils.requiredText(request, "class_name"));
                tabs.setTabPinned(cls, "pin".equals(normalized));
                break;
            }
            case "bookmark":
            case "unbookmark": {
                JClass cls = requireJClass(GuiRequestUtils.requiredText(request, "class_name"));
                tabs.setTabBookmarked(cls, "bookmark".equals(normalized));
                break;
            }
            case "move_first": {
                JClass cls = requireJClass(GuiRequestUtils.requiredText(request, "class_name"));
                tabs.setTabPositionFirst(cls);
                break;
            }
            case "close_all": {
                boolean considerPins = GuiRequestUtils.optionalBoolean(request, "consider_pins", true);
                tabs.closeAllTabs(considerPins);
                break;
            }
            case "unpin_all":
                tabs.unpinAllTabs();
                break;
            case "unbookmark_all":
                tabs.unbookmarkAllTabs();
                break;
            case "list": {
                List<Map<String, Object>> list = new ArrayList<>();
                for (jadx.gui.ui.tab.TabBlueprint tab : tabs.getTabs()) {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("id", tab.getNode().getID());
                    item.put("name", tab.getNode().getName());
                    item.put("pinned", tab.isPinned());
                    item.put("bookmarked", tab.isBookmarked());
                    item.put("preview", tab.isPreviewTab());
                    item.put("selected", tab == tabs.getSelectedTab());
                    list.add(item);
                }
                Map<String, Object> result = okResult("list");
                result.put("tabs", list);
                return result;
            }
            default:
                throw new IllegalArgumentException("Unknown tab action: " + action
                        + ". Supported: pin, unpin, bookmark, unbookmark, move_first, close_all, "
                        + "unpin_all, unbookmark_all, list");
        }
        return okResult(normalized);
    }

    // ------------------------------------------------------------------------------------
    // In-editor search (current editor) and replace-by-comment-free find/replace bar
    // ------------------------------------------------------------------------------------

    public void handleEditorPaint(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executeEditorPaintAction(action, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to perform editor action", e);
        }
    }

    private Map<String, Object> executeEditorPaintAction(String action, JsonNode request) {
        String normalized = action.trim().toLowerCase();
        ContentPanel panel = mainWindow.getTabbedPane().getSelectedContentPanel();
        switch (normalized) {
            case "toggle_search_bar": {
                requireCodePanel(panel).getCurrentCodePanel().getSearchBar().toggle();
                break;
            }
            case "show_search_bar": {
                requireCodePanel(panel).getCurrentCodePanel().getSearchBar().showAndFocus();
                break;
            }
            case "comment_at_caret": {
                AbstractCodeArea area = requireCodePanel(panel).getCurrentCodeArea();
                return addCommentAtCaret(area, GuiRequestUtils.requiredText(request, "comment"));
            }
            case "word_under_caret": {
                AbstractCodeArea area = requireCodePanel(panel).getCurrentCodeArea();
                Map<String, Object> result = okResult(normalized);
                // getWordUnderCaret() returns null when the caret is not on a word; Map.of rejects null.
                result.put("word", area.getWordUnderCaret());
                return result;
            }
            case "get_current_position": {
                AbstractCodeArea area = requireCodePanel(panel).getCurrentCodeArea();
                Map<String, Object> result = okResult(normalized);
                result.put("offset", area.getCaretPosition());
                try {
                    result.put("line", area.getLineOfOffset(area.getCaretPosition()) + 1);
                } catch (Exception ignored) {
                    // caret at document end is still valid; line is best-effort
                }
                return result;
            }
            case "scroll_to": {
                // Move the visible viewport to an offset/line, like dragging the scroll bar. The
                // caret is left untouched when `caret` is false, so a client can look at a region
                // without changing the editor state a later step depends on.
                AbstractCodeArea area = requireCodePanel(panel).getCurrentCodeArea();
                int offset = request.has("offset")
                        ? GuiRequestUtils.requiredInt(request, "offset")
                        : lineToOffset(area, GuiRequestUtils.requiredInt(request, "line"));
                if (offset < 0 || offset > area.getDocument().getLength()) {
                    throw new IllegalArgumentException("offset out of range: " + offset);
                }
                if (GuiRequestUtils.optionalBoolean(request, "caret", false)) {
                    area.setCaretPosition(offset);
                }
                try {
                    // modelToView can fail for an offset past the last laid-out line; fall back
                    // to the caret's rectangle, which is always available.
                    java.awt.Rectangle target = area.modelToView(offset);
                    if (target != null) {
                        area.scrollRectToVisible(target);
                    } else {
                        area.scrollRectToVisible(area.modelToView(area.getCaretPosition()));
                    }
                } catch (javax.swing.text.BadLocationException e) {
                    throw new IllegalArgumentException("Cannot scroll to offset " + offset + ": " + e.getMessage());
                }
                return okResult(normalized);
            }
            case "viewport": {
                AbstractCodeArea area = requireCodePanel(panel).getCurrentCodeArea();
                java.awt.Point p = requireCodePanel(panel).getCurrentCodePanel().getCodeScrollPane()
                        .getViewport().getViewPosition();
                Map<String, Object> result = okResult(normalized);
                result.put("x", p.x);
                result.put("y", p.y);
                result.put("caret_position", area.getCaretPosition());
                return result;
            }
            default:
                throw new IllegalArgumentException("Unknown editor action: " + action
                        + ". Supported: toggle_search_bar, show_search_bar, comment_at_caret, "
                        + "word_under_caret, get_current_position, scroll_to, viewport");
        }
        return okResult(normalized);
    }

    /** 1-based line to document offset, clamped to the document length. */
    private static int lineToOffset(AbstractCodeArea area, int line) {
        try {
            int lastLine = area.getLineCount();
            int clamped = Math.max(1, Math.min(line, lastLine));
            return area.getLineStartOffset(clamped - 1);
        } catch (Exception e) {
            throw new IllegalArgumentException("line out of range: " + line);
        }
    }

    private ClassCodeContentPanel requireCodePanel(ContentPanel panel) {
        if (!(panel instanceof ClassCodeContentPanel)) {
            throw new IllegalArgumentException("The selected tab does not contain a class code editor");
        }
        return (ClassCodeContentPanel) panel;
    }

    private Map<String, Object> addCommentAtCaret(AbstractCodeArea area, String comment) {
        if (!(area instanceof CodeArea)) {
            throw new IllegalArgumentException("comment_at_caret requires a Java code editor tab");
        }
        CodeArea codeArea = (CodeArea) area;
        ICodeComment blank = jadx.gui.ui.codearea.CommentAction.computeCommentRef(codeArea, codeArea.getCaretPosition());
        if (blank == null) {
            throw new IllegalArgumentException(
                    "No comment target at the caret; move the caret onto a class, method, field or instruction");
        }
        ICodeComment newComment = new JadxCodeComment(blank.getNodeRef(), blank.getCodeRef(), comment,
                CommentStyle.LINE);
        jadx.gui.ui.dialog.CommentDialog.updateCommentsData(codeArea, list -> list.add(newComment));
        Map<String, Object> result = okResult("comment_at_caret");
        result.put("comment", comment);
        return result;
    }

    // ------------------------------------------------------------------------------------
    // Debugger control (run / step / pause / stop / exit)
    // ------------------------------------------------------------------------------------

    public void handleDebuggerAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executeDebuggerAction(action)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to control debugger", e);
        }
    }

    private Map<String, Object> executeDebuggerAction(String action) {
        String normalized = action.trim().toLowerCase();
        JDebuggerPanel panel = mainWindow.getDebuggerPanel();
        if (panel == null || panel.getDbgController() == null || !panel.getDbgController().isDebugging()) {
            throw new IllegalArgumentException("Debugger not attached");
        }
        jadx.gui.ui.panel.IDebugController controller = panel.getDbgController();
        boolean ok;
        switch (normalized) {
            case "run":
            case "resume":
                ok = controller.run();
                break;
            case "step_over":
                ok = controller.stepOver();
                break;
            case "step_into":
                ok = controller.stepInto();
                break;
            case "step_out":
                ok = controller.stepOut();
                break;
            case "pause":
                ok = controller.pause();
                break;
            case "stop":
                ok = controller.stop();
                break;
            case "exit":
                ok = controller.exit();
                break;
            default:
                throw new IllegalArgumentException("Unknown debugger action: " + action
                        + ". Supported: run, step_over, step_into, step_out, pause, stop, exit");
        }
        Map<String, Object> result = okResult(normalized);
        result.put("applied", ok);
        return result;
    }

    // ------------------------------------------------------------------------------------
    // Hex view of the current resource tab
    // ------------------------------------------------------------------------------------

    public void handleHexAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executeHexAction(action, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to perform hex action", e);
        }
    }

    private Map<String, Object> executeHexAction(String action, JsonNode request) {
        String normalized = action.trim().toLowerCase();
        jadx.gui.ui.hexviewer.HexPreviewPanel hex = mainWindow.getCurrentHexViewTab();
        if (hex == null) {
            throw new IllegalArgumentException("Selected tab is not a hex viewer; open a binary resource first");
        }
        switch (normalized) {
            case "show_search":
                hex.showSearchBar();
                break;
            case "toggle_inspector":
                hex.getInspector().setVisible(!hex.getInspector().isVisible());
                break;
            case "goto_offset": {
                int offset = GuiRequestUtils.requiredInt(request, "offset");
                hex.scrollToOffset(offset);
                break;
            }
            case "get_info": {
                Map<String, Object> result = okResult(normalized);
                result.put("inspector_visible", hex.getInspector().isVisible());
                result.put("data_loaded", hex.isDataLoaded());
                return result;
            }
            default:
                throw new IllegalArgumentException("Unknown hex action: " + action
                        + ". Supported: show_search, toggle_inspector, goto_offset, get_info");
        }
        return okResult(normalized);
    }

    // ------------------------------------------------------------------------------------
    // Single-class file export (the tree popup's "Export" submenu)
    // ------------------------------------------------------------------------------------

    public void handleExportClass(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            ctx.json(runOnEdt(() -> {
                JClass cls = requireJClass(GuiRequestUtils.requiredText(request, "class_name"));
                Path raw = Path.of(GuiRequestUtils.requiredText(request, "path"));
                String format = GuiRequestUtils.optionalText(request, "format");
                jadx.gui.ui.popupmenu.JClassExportType type = parseExportType(format);
                Path savePath = raw;
                if (!savePath.getFileName().toString().toLowerCase().endsWith(type.getExtension())) {
                    savePath = savePath.resolveSibling(savePath.getFileName() + "." + type.getExtension());
                }
                jadx.gui.ui.popupmenu.JClassPopupMenu.saveJClass(cls, savePath, type);
                Map<String, Object> result = okResult("export_class");
                result.put("path", savePath.toAbsolutePath().toString());
                return result;
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to export class", e);
        }
    }

    // ------------------------------------------------------------------------------------
    // Open a resource file in a tab, and export a whole package
    // ------------------------------------------------------------------------------------

    /** POST /open-resource {"name": "res/values/strings.xml"} — show a resource like the tree does. */
    public void handleOpenResource(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            ctx.json(runOnEdt(() -> {
                String name = GuiRequestUtils.requiredText(request, "name");
                jadx.gui.treemodel.JResource resource = mainWindow.openResourceByName(name);
                Map<String, Object> result = okResult("open_resource");
                result.put("name", resource.getName());
                result.put("type", resource.getType().name());
                return result;
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to open resource", e);
        }
    }

    /** POST /export-package {"package": "...", "path": "...", "format": "java|smali|simple|fallback"} */
    public void handleExportPackage(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            ctx.json(runOnEdt(() -> {
                String pkgName = GuiRequestUtils.requiredText(request, "package");
                Path raw = Path.of(GuiRequestUtils.requiredText(request, "path"));
                jadx.gui.ui.popupmenu.JClassExportType type =
                        parseExportType(GuiRequestUtils.optionalText(request, "format"));
                jadx.gui.treemodel.JPackage pkg = findPackage(pkgName);
                if (pkg == null) {
                    throw new IllegalArgumentException("Package not found: " + pkgName);
                }
                jadx.gui.ui.popupmenu.JPackagePopupMenu.saveJPackage(pkg, raw, type);
                Map<String, Object> result = okResult("export_package");
                result.put("package", pkg.getPkg().getFullName());
                result.put("path", raw.toAbsolutePath().toString());
                return result;
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to export package", e);
        }
    }

    private jadx.gui.treemodel.JPackage findPackage(String name) {
        jadx.gui.treemodel.JRoot root = mainWindow.getTreeRoot();
        if (root != null) {
            jadx.gui.treemodel.JPackage inTree = findPackageIn(root, name);
            if (inTree != null) {
                return inTree;
            }
        }
        return null;
    }

    private jadx.gui.treemodel.JPackage findPackageIn(Object node, String name) {
        if (!(node instanceof jadx.gui.treemodel.JNode)) {
            return null;
        }
        if (node instanceof jadx.gui.treemodel.JPackage) {
            jadx.gui.treemodel.JPackage pkg = (jadx.gui.treemodel.JPackage) node;
            if (pkg.getPkg().getFullName().equals(name)) {
                return pkg;
            }
        }
        java.util.Enumeration<?> children = ((jadx.gui.treemodel.JNode) node).children();
        while (children.hasMoreElements()) {
            Object child = children.nextElement();
            if (child instanceof jadx.gui.treemodel.JNode) {
                jadx.gui.treemodel.JPackage found = findPackageIn(child, name);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    private jadx.gui.ui.popupmenu.JClassExportType parseExportType(String format) {
        if (format == null) {
            return jadx.gui.ui.popupmenu.JClassExportType.Code;
        }
        switch (format.trim().toLowerCase()) {
            case "java":
            case "code":
                return jadx.gui.ui.popupmenu.JClassExportType.Code;
            case "smali":
                return jadx.gui.ui.popupmenu.JClassExportType.Smali;
            case "simple":
                return jadx.gui.ui.popupmenu.JClassExportType.Simple;
            case "fallback":
                return jadx.gui.ui.popupmenu.JClassExportType.Fallback;
            default:
                throw new IllegalArgumentException("format must be one of java, smali, simple, fallback");
        }
    }

    // ------------------------------------------------------------------------------------
    // Rename mappings import/export (File > Open/Save mappings)
    // ------------------------------------------------------------------------------------

    public void handleMappingsAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> {
                jadx.gui.plugins.mappings.RenameMappingsGui mappings = mainWindow.getRenameMappings();
                String format = GuiRequestUtils.optionalText(request, "format");
                switch (action.trim().toLowerCase()) {
                    case "import": {
                        Path path = requirePath(request, "path");
                        boolean inverted = GuiRequestUtils.optionalBoolean(request, "inverted", false);
                        mappings.openMappingsFromPath(path, format, inverted);
                        break;
                    }
                    case "export": {
                        Path path = requirePath(request, "path");
                        mappings.exportMappingsToPath(path, format);
                        break;
                    }
                    case "close":
                        mappings.closeMappingsAndRemoveFromProject();
                        break;
                    default:
                        throw new IllegalArgumentException("Unknown mappings action: " + action
                                + ". Supported: import, export, close");
                }
                return okResult(action.trim().toLowerCase());
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to handle mappings action", e);
        }
    }

    // ------------------------------------------------------------------------------------
    // Dialogs: settings window, ADB/device, Quark, About
    // ------------------------------------------------------------------------------------

    public void handleDialogAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> {
                switch (action.trim().toLowerCase()) {
                    case "open_settings":
                        mainWindow.openSettingsWindow();
                        break;
                    case "adb":
                    case "device":
                        new jadx.gui.ui.dialog.ADBDialog(mainWindow).setVisible(true);
                        break;
                    case "quark":
                        new jadx.gui.plugins.quark.QuarkDialog(mainWindow).setVisible(true);
                        break;
                    case "about":
                        new jadx.gui.ui.dialog.AboutDialog().setVisible(true);
                        break;
                    case "select_file": {
                        // Drive a modal JFileChooser from the API: set the selected file/dir and
                        // approve it, exactly as a human typing a path and pressing Enter. Without
                        // this, a menu action that opens a chooser (File->Open, Save As, Export)
                        // can only be finished by a person. The chooser is addressed by the
                        // /windows path of the dialog that contains it.
                        String windowPath = GuiRequestUtils.requiredText(request, "window");
                        String rawPath = GuiRequestUtils.requiredText(request, "path");
                        java.nio.file.Path path = java.nio.file.Path.of(rawPath);
                        javax.swing.JFileChooser chooser = findChooser(windowPath);
                        if (chooser == null) {
                            throw new IllegalArgumentException("No JFileChooser in window '" + windowPath
                                    + "' (open one first, e.g. POST /action/run {\"id\":\"OPEN\"})");
                        }
                        java.io.File file = path.toFile();
                        if (file.exists() && file.isDirectory()) {
                            chooser.setCurrentDirectory(file);
                        } else {
                            chooser.setSelectedFile(file);
                            chooser.setCurrentDirectory(file.getParentFile());
                        }
                        if (GuiRequestUtils.optionalBoolean(request, "approve", true)) {
                            chooser.approveSelection();
                        }
                        break;
                    }
                    case "close_all_file_choosers": {
                        // A completed chooser whose caller request already finished can linger
                        // (JADX opens/loads on another thread); leaving it blocks later Open
                        // actions. Dispose it off the EDT: disposing a still-modal JFileChooser
                        // runs its native peer teardown synchronously, which can stall the EDT
                        // (and thus every later endpoint) on headless/Xvfb setups.
                        java.util.List<java.awt.Window> choosers = new java.util.ArrayList<>();
                        for (java.awt.Window window : java.awt.Window.getWindows()) {
                            if (window instanceof java.awt.Dialog && ((java.awt.Dialog) window).isShowing()
                                    && containedChooser(window) != null) {
                                choosers.add(window);
                            }
                        }
                        for (java.awt.Window window : choosers) {
                            java.awt.EventQueue.invokeLater(() -> {
                                try {
                                    window.dispose();
                                } catch (Exception ignored) {
                                    // already gone
                                }
                            });
                        }
                        break;
                    }
                    case "save_option": {
                        // The unsaved-project prompt before Open/New blocks automation: with no
                        // human, ensureProjectIsSaved() shows a modal YES/NO/CANCEL and the
                        // triggering request hangs. Setting this policy up front skips the prompt,
                        // the same choice the prompt's "remember" checkbox persists.
                        String value = GuiRequestUtils.requiredText(request, "value").trim().toUpperCase();
                        jadx.gui.settings.data.SaveOptionEnum option;
                        try {
                            option = jadx.gui.settings.data.SaveOptionEnum.valueOf(value);
                        } catch (IllegalArgumentException e) {
                            throw new IllegalArgumentException("value must be one of ASK, NEVER, ALWAYS");
                        }
                        mainWindow.getSettings().setSaveOption(option);
                        mainWindow.getSettings().sync();
                        break;
                    }
                    default:
                        throw new IllegalArgumentException("Unknown dialog action: " + action
                                + ". Supported: open_settings, adb, quark, about, save_option, "
                                + "select_file, close_all_file_choosers");
                }
                return okResult(action.trim().toLowerCase());
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to open dialog", e);
        }
    }

    // ------------------------------------------------------------------------------------
    // Navigation history / tree filter
    // ------------------------------------------------------------------------------------

    public void handleNavigationAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> {
                switch (action.trim().toLowerCase()) {
                    case "back":
                        mainWindow.getNavController().navBack();
                        break;
                    case "forward":
                        mainWindow.getNavController().navForward();
                        break;
                    case "set_tree_filter":
                        mainWindow.setTreeFilter(GuiRequestUtils.optionalText(request, "text"));
                        break;
                    case "sync":
                        // "Sync" navigates the tree to the selected tab.
                        mainWindow.syncEditorWithTree();
                        break;
                    default:
                        throw new IllegalArgumentException("Unknown navigation action: " + action
                                + ". Supported: back, forward, set_tree_filter, sync");
                }
                return okResult(action.trim().toLowerCase());
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to navigate", e);
        }
    }

    // ------------------------------------------------------------------------------------
    // Breakpoints (the editor gutter's red dots)
    // ------------------------------------------------------------------------------------

    public void handleBreakpointAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> {
                JClass cls = requireJClass(GuiRequestUtils.requiredText(request, "class_name"));
                switch (action.trim().toLowerCase()) {
                    case "set":
                    case "add": {
                        int line = GuiRequestUtils.requiredInt(request, "line");
                        boolean ok = jadx.gui.device.debugger.BreakpointManager.set(cls, line);
                        Map<String, Object> result = okResult("set");
                        result.put("applied", ok);
                        return result;
                    }
                    case "remove": {
                        int line = GuiRequestUtils.requiredInt(request, "line");
                        boolean ok = jadx.gui.device.debugger.BreakpointManager.remove(cls, line);
                        Map<String, Object> result = okResult("remove");
                        result.put("applied", ok);
                        return result;
                    }
                    case "list": {
                        Map<String, Object> result = okResult("list");
                        result.put("lines", jadx.gui.device.debugger.BreakpointManager.getPositions(cls));
                        return result;
                    }
                    default:
                        throw new IllegalArgumentException("Unknown breakpoint action: " + action
                                + ". Supported: set, remove, list");
                }
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to change breakpoint", e);
        }
    }

    // ------------------------------------------------------------------------------------
    // Menu-bar / toolbar actions (jump to entry point, decompile all, reset cache, deobf)
    // ------------------------------------------------------------------------------------

    public void handleMenuAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> {
                switch (action.trim().toLowerCase()) {
                    case "main_activity":
                        mainWindow.goToMainActivity();
                        break;
                    case "application":
                        mainWindow.goToApplication();
                        break;
                    case "manifest":
                        mainWindow.goToAndroidManifest();
                        break;
                    case "decompile_all":
                        mainWindow.requestFullDecompilation();
                        break;
                    case "reset_cache":
                        mainWindow.resetCodeCache();
                        break;
                    case "toggle_deobfuscation":
                        mainWindow.toggleDeobfuscationAction();
                        break;
                    case "set_deobfuscation": {
                        boolean enabled = GuiRequestUtils.optionalBoolean(request, "enabled", true);
                        mainWindow.setDeobfuscationEnabled(enabled);
                        break;
                    }
                    case "cancel_jobs":
                        mainWindow.cancelBackgroundJobs();
                        break;
                    default:
                        throw new IllegalArgumentException("Unknown menu action: " + action
                                + ". Supported: main_activity, application, manifest, decompile_all, reset_cache, "
                                + "toggle_deobfuscation, set_deobfuscation, cancel_jobs");
                }
                return okResult(action.trim().toLowerCase());
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to perform menu action", e);
        }
    }

    // ------------------------------------------------------------------------------------
    // Menu actions by ActionModel name (the most generic escape hatch: every menu entry)
    // ------------------------------------------------------------------------------------

    public void handleActionsList(Context ctx) {
        try {
            List<Map<String, Object>> actions = new ArrayList<>();
            for (jadx.gui.ui.action.ActionModel model : jadx.gui.ui.action.ActionModel.values()) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", model.name());
                item.put("name", model.getName());
                item.put("description", model.getDescription());
                item.put("category", model.getCategory().name());
                jadx.gui.utils.shortcut.Shortcut shortcut =
                        mainWindow.getShortcutsController().get(model);
                item.put("shortcut", shortcut == null ? null : shortcut.toString());
                actions.add(item);
            }
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("actions", actions);
            ctx.json(result);
        } catch (Exception e) {
            error(ctx, "Failed to list actions", e);
        }
    }

    public void handleActionRun(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String id = GuiRequestUtils.requiredText(request, "id");
            jadx.gui.ui.action.ActionModel model;
            try {
                model = jadx.gui.ui.action.ActionModel.valueOf(id.trim().toUpperCase());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Unknown action id: " + id + " (see GET /actions)");
            }
            ctx.json(runOnEdt(() -> {
                boolean fired = mainWindow.runActionModel(model);
                Map<String, Object> result = okResult("run");
                result.put("id", model.name());
                result.put("fired", fired);
                return result;
            }));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to run action", e);
        }
    }

    // ------------------------------------------------------------------------------------
    // Headless global search (the Search dialog's engine, no window)
    // ------------------------------------------------------------------------------------

    public void handleSearchRun(Context ctx) {
        try {
            JsonNode body = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            jadx.ai.gui.server.GuiSearchService.Request request = new jadx.ai.gui.server.GuiSearchService.Request();
            request.query = GuiRequestUtils.requiredText(body, "query");
            request.searchClass = GuiRequestUtils.optionalBoolean(body, "class", false);
            request.searchMethod = GuiRequestUtils.optionalBoolean(body, "method", false);
            request.searchField = GuiRequestUtils.optionalBoolean(body, "field", false);
            request.searchCode = GuiRequestUtils.optionalBoolean(body, "code", false);
            request.searchComment = GuiRequestUtils.optionalBoolean(body, "comment", false);
            // Default to code search when nothing is selected, matching the common intent.
            if (!(request.searchClass || request.searchMethod || request.searchField
                    || request.searchCode || request.searchComment)) {
                request.searchCode = true;
            }
            request.ignoreCase = GuiRequestUtils.optionalBoolean(body, "ignore_case", false);
            request.regex = GuiRequestUtils.optionalBoolean(body, "regex", false);
            request.packageFilter = GuiRequestUtils.optionalText(body, "package");
            request.limit = Math.max(1, Math.min(10_000, GuiRequestUtils.optionalInt(body, "limit", 500)));
            request.timeoutMs = Math.max(1000, GuiRequestUtils.optionalInt(body, "timeout_ms", 120_000));

            jadx.ai.gui.server.GuiSearchService service = new jadx.ai.gui.server.GuiSearchService(mainWindow);
            // Runs on this worker thread: providers marshal to the EDT internally, and we must not
            // block the EDT waiting for a background search to finish.
            ctx.json(service.run(request));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to run search", e);
        }
    }

    /**
     * The {@link javax.swing.JFileChooser} inside a dialog addressed by its /windows path
     * ({@code main} means the primary window). Modal choosers are not in the main window tree.
     */
    private javax.swing.JFileChooser findChooser(String windowPath) {
        // /windows adds "#2", "#3" … to same-titled dialogs; the title lookup must ignore it.
        String normalized = windowPath.replaceFirst("#\\d+$", "");
        java.awt.Window target = null;
        int matchedOrdinal = 0;
        for (java.awt.Window window : java.awt.Window.getWindows()) {
            String title = window instanceof java.awt.Dialog ? ((java.awt.Dialog) window).getTitle()
                    : window instanceof java.awt.Frame ? ((java.awt.Frame) window).getTitle() : null;
            String address = window instanceof java.awt.Dialog
                    ? "dialog:" + (title == null ? "" : title)
                    : "window:" + window.getClass().getSimpleName();
            if ("main".equals(normalized)) {
                if (window == mainWindow) {
                    target = window;
                    break;
                }
                continue;
            }
            if (title == null || !windowPath.toLowerCase().contains(title.toLowerCase())) {
                continue;
            }
            // The #N suffix selects the Nth window with this title, matching /windows ordering.
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("#(\\d+)$").matcher(windowPath);
            if (m.find()) {
                matchedOrdinal++;
                if (matchedOrdinal < Integer.parseInt(m.group(1))) {
                    continue;
                }
            }
            if (containsChooser(window)) {
                target = window;
                break;
            }
        }
        return target == null ? null : containedChooser(target);
    }

    private static boolean containsChooser(java.awt.Window window) {
        return containedChooser(window) != null;
    }

    private static javax.swing.JFileChooser containedChooser(java.awt.Component root) {
        if (root instanceof javax.swing.JFileChooser) {
            return (javax.swing.JFileChooser) root;
        }
        if (!(root instanceof java.awt.Container)) {
            return null;
        }
        for (java.awt.Component child : ((java.awt.Container) root).getComponents()) {
            javax.swing.JFileChooser found = containedChooser(child);
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    private Map<String, Object> okResult(String action) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("action", action);
        return result;
    }

    // ------------------------------------------------------------------------------------
    // Node resolution helpers (usable on the EDT)
    // ------------------------------------------------------------------------------------

    private JavaClass findClass(String className) {
        if (className == null || className.isBlank()) {
            throw new IllegalArgumentException("class_name is required");
        }
        for (JavaClass cls : mainWindow.getWrapper().getIncludedClassesWithInners()) {
            if (cls.getFullName().equals(className)) {
                return cls;
            }
        }
        return null;
    }

    private JClass requireJClass(String className) {
        if (className == null || className.isBlank()) {
            throw new IllegalArgumentException("class_name is required");
        }
        JClass node = findJClass(className);
        if (node == null) {
            throw new IllegalArgumentException("Class not found: " + className);
        }
        return node;
    }

    private JClass findJClass(String className) {
        JavaClass cls = findClass(className);
        return cls == null ? null : (JClass) mainWindow.getCacheObject().getNodeCache().makeFrom(cls);
    }

    private JMethod requireJMethod(JsonNode request) {
        return findJMethod(GuiRequestUtils.optionalText(request, "class_name"),
                GuiRequestUtils.requiredText(request, "method_name"),
                GuiRequestUtils.optionalText(request, "method_signature"));
    }

    private JMethod findJMethod(String className, String methodName, String methodSignature) {
        if (methodName == null || methodName.isBlank()) {
            throw new IllegalArgumentException("method_name is required");
        }
        JClass cls = requireJClass(className);
        String name = methodName;
        String signature = methodSignature;
        int paren = name.indexOf('(');
        if (paren >= 0) {
            if (signature == null) {
                signature = name.substring(paren);
            }
            name = name.substring(0, paren);
        }
        cls.update();
        List<JavaMethod> matches = new ArrayList<>();
        for (JavaMethod method : cls.getCls().getMethods()) {
            if (!method.getName().equals(name)) {
                continue;
            }
            if (signature != null && !method.getMethodNode().getMethodInfo().getShortId().contains(signature)) {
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

    private JavaMethod findMethod(JavaClass cls, String methodName, String methodSignature) {
        List<JavaMethod> matches = new ArrayList<>();
        for (JavaMethod method : cls.getMethods()) {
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
        return matches.get(0);
    }

    private JField findJField(String className, String fieldName) {
        if (fieldName == null || fieldName.isBlank()) {
            throw new IllegalArgumentException("field_name is required");
        }
        JClass cls = requireJClass(className);
        cls.update();
        for (JavaField field : cls.getCls().getFields()) {
            if (fieldName.equals(field.getName()) || fieldName.equals(field.getFullName())) {
                return (JField) mainWindow.getCacheObject().getNodeCache().makeFrom(field);
            }
        }
        throw new IllegalArgumentException("Field not found: " + fieldName + " in " + cls.getFullName());
    }

    // ------------------------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------------------------

    private void error(Context ctx, String message, Exception e) {
        JadxAIMCPPluginError.handleError(ctx, message + ": " + GuiRequestUtils.rootMessage(e), e, logger);
    }

    static <T> T runOnEdt(Callable<T> callable) throws Exception {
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

    private static final class RecentLogBuffer implements ILogListener {
        static final int CAPACITY = 5000;
        private final List<LogEvent> events = new ArrayList<>(CAPACITY);
        private WeakReference<LogCollector> registered;

        synchronized void ensureRegistered(LogCollector collector) {
            if (registered != null && registered.get() == collector) {
                return;
            }
            if (registered != null) {
                LogCollector old = registered.get();
                if (old != null) {
                    old.removeListener(this);
                }
            }
            collector.registerListener(this);
            registered = new WeakReference<>(collector);
        }

        @Override
        public synchronized void onAppend(LogEvent logEvent) {
            if (events.size() >= CAPACITY) {
                events.remove(0);
            }
            events.add(logEvent);
        }

        @Override
        public synchronized void onReload() {
            events.clear();
        }

        synchronized List<Map<String, Object>> snapshot(int count, String level) {
            LogCollector collector = LogCollector.getInstance();
            // Register lazily; the collector may have been reset by a project reload.
            ensureRegistered(collector);
            String wanted = level == null ? null : level.trim().toUpperCase();
            List<Map<String, Object>> result = new ArrayList<>();
            int start = Math.max(0, events.size() - count);
            for (int i = start; i < events.size(); i++) {
                LogEvent event = events.get(i);
                if (wanted != null && !event.getLevel().toString().equals(wanted)) {
                    continue;
                }
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("level", event.getLevel().toString());
                item.put("logger", event.getLoggerName());
                item.put("message", event.getMsg());
                result.add(item);
            }
            return result;
        }
    }
}
