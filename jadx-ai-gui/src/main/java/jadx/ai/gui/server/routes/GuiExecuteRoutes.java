package jadx.ai.gui.server.routes;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.javalin.http.Context;

import jadx.ai.cli.commands.CommandDispatch;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.JavaField;
import jadx.api.JavaMethod;
import jadx.api.plugins.events.types.NodeRenamedByUser;
import jadx.gui.treemodel.JClass;
import jadx.gui.treemodel.JField;
import jadx.gui.treemodel.JMethod;
import jadx.gui.treemodel.JNode;
import jadx.gui.ui.MainWindow;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * The headless analysis command layer, served from inside the live GUI.
 *
 * <p>Until now the GUI plugin and the headless server each had their own handlers: the GUI
 * exposed 60-ish GUI endpoints but none of the 129 analysis commands, so an agent that wanted
 * both the interface and a scan had to reload the APK in a second process. This route closes
 * that gap by feeding the GUI's *live* {@link JadxDecompiler} into {@code CommandDispatch}, the
 * same dispatcher every headless transport uses. One APK load now serves both surfaces.
 *
 * <p>Commands that mutate decompiler state are routed through the GUI's own event pipeline
 * (rename goes to {@link NodeRenamedByUser}, comment/reload refresh the live trees) so a
 * headless-style call still updates what the user sees.
 */
public class GuiExecuteRoutes {
    private static final Logger logger = LoggerFactory.getLogger(GuiExecuteRoutes.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    /**
     * Command results are the CLI's own POJOs (e.g. {@code DecompileResult}), which expose fields
     * but no getters. Jackson refuses those ("no properties discovered"), so the payload is
     * converted with Gson — the same serializer every headless transport already uses.
     */
    private static final com.google.gson.Gson GSON = new com.google.gson.GsonBuilder()
            .disableHtmlEscaping()
            .create();

    /** Commands whose result the GUI tree/editor must re-read after they run. */
    private static final List<String> GUI_REFRESH_AFTER = List.of("comment", "reload");

    private final MainWindow mainWindow;

    public GuiExecuteRoutes(MainWindow mainWindow) {
        this.mainWindow = mainWindow;
    }

    public void handleCommands(Context ctx) {
        try {
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("mode", "gui");
            result.put("commands", new ArrayList<>(CommandDispatch.knownCommands()));
            ctx.json(result);
        } catch (Exception e) {
            error(ctx, "Failed to list commands", e);
        }
    }

    public void handleExecute(Context ctx) {
        String requestId = UUID.randomUUID().toString().substring(0, 8);
        long start = System.currentTimeMillis();
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String command = GuiRequestUtils.requiredText(request, "command");
            Map<String, Object> args = readArgs(request.get("args"));
            Map<String, Object> envelope = execute(command, args, requestId, start);
            ctx.json(envelope);
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("ok", false, "request_id", requestId,
                    "error", Map.of("code", "bad_request", "message", e.getMessage())));
        } catch (Exception e) {
            error(ctx, "Failed to execute command", e);
        }
    }

    private Map<String, Object> execute(String command, Map<String, Object> args, String requestId, long start) {
        JadxDecompiler decompiler;
        try {
            decompiler = mainWindow.getWrapper().getDecompiler();
        } catch (Exception e) {
            return envelope(false, command, requestId, start,
                    "No project loaded: open an APK first (POST /project/action {\"action\":\"open\",...})");
        }
        if (!CommandDispatch.isKnown(command)) {
            return envelope(false, command, requestId, start, "Unknown command: " + command
                    + ". Call GET /commands for the list.");
        }
        // Renames issued through the command layer must go through the GUI event so tabs, the
        // tree and the current editor update; a core-level rename alone leaves stale names on
        // screen (the same defect the headless CLI fixes by re-decompiling into a fresh model).
        if ("rename".equals(command) && !Boolean.TRUE.equals(args.get("removeAlias"))) {
            String renamed = applyGuiRename(args);
            if (renamed != null) {
                return envelope(true, command, requestId, start, null, renamed);
            }
        }
        try {
            Object data = CommandDispatch.run(command, args, decompiler);
            if (GUI_REFRESH_AFTER.contains(command)) {
                refreshGuiAfterMutation();
            }
            return envelope(true, command, requestId, start, null, data);
        } catch (Exception e) {
            return envelope(false, command, requestId, start,
                    e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
        }
    }

    /**
     * Apply a rename through the GUI rather than the decompiler alone, so every open view
     * reflects it. Returns the successful result, or {@code null} to fall through to the
     * ordinary command path (which reports its own richer old/new/multi-overload result).
     */
    @SuppressWarnings("unchecked")
    private String applyGuiRename(Map<String, Object> args) {
        String type = String.valueOf(args.getOrDefault("type", "class")).toLowerCase();
        String className = (String) args.get("class");
        String newName = (String) args.get("name");
        if (newName == null) {
            return null;
        }
        try {
            JNode node;
            switch (type) {
                case "class":
                    node = findJClass(className);
                    break;
                case "method":
                    node = findGuiMethod(className, (String) args.get("method"));
                    break;
                case "field":
                    node = findGuiField(className, (String) args.get("field"));
                    break;
                default:
                    return null;
            }
            if (node == null) {
                return null;
            }
            mainWindow.startRename(node, newName);
            return "Renamed " + type + " to " + newName;
        } catch (Exception e) {
            logger.debug("GUI rename failed, falling back to command path", e);
            return null;
        }
    }

    private JClass findJClass(String className) {
        if (className == null) {
            return null;
        }
        for (JavaClass cls : mainWindow.getWrapper().getIncludedClassesWithInners()) {
            if (cls.getFullName().equals(className)) {
                return mainWindow.getCacheObject().getNodeCache().makeFrom(cls);
            }
        }
        return null;
    }

    private JMethod findGuiMethod(String className, String methodName) {
        JClass cls = findJClass(className);
        if (cls == null || methodName == null) {
            return null;
        }
        cls.update();
        for (JavaMethod method : cls.getCls().getMethods()) {
            if (method.getName().equals(methodName)) {
                return (JMethod) mainWindow.getCacheObject().getNodeCache().makeFrom(method);
            }
        }
        return null;
    }

    private JField findGuiField(String className, String fieldName) {
        JClass cls = findJClass(className);
        if (cls == null || fieldName == null) {
            return null;
        }
        cls.update();
        for (JavaField field : cls.getCls().getFields()) {
            if (field.getName().equals(fieldName)) {
                return (JField) mainWindow.getCacheObject().getNodeCache().makeFrom(field);
            }
        }
        return null;
    }

    private void refreshGuiAfterMutation() {
        try {
            GuiWidgetRoutes.runOnEdt(() -> {
                // reloadCodeData() re-reads comments; reloadTreePreservingState() re-derives the
                // tree after a reload command. Tabs are not reset (that would discard the user's
                // open set); the tree/editor pick the new model up on their next refresh.
                mainWindow.getWrapper().reloadCodeData();
                mainWindow.reloadTreePreservingState();
                return null;
            });
        } catch (Exception e) {
            logger.warn("GUI refresh after mutation failed: {}", e.getMessage());
        }
    }

    private static Map<String, Object> readArgs(JsonNode argsNode) {
        Map<String, Object> args = new LinkedHashMap<>();
        if (argsNode == null || argsNode.isNull()) {
            return args;
        }
        if (!argsNode.isObject()) {
            throw new IllegalArgumentException("args must be a JSON object");
        }
        argsNode.fields().forEachRemaining(entry -> args.put(entry.getKey(), toJavaValue(entry.getValue())));
        return args;
    }

    private static Object toJavaValue(JsonNode value) {
        if (value == null || value.isNull()) {
            return null;
        }
        if (value.isTextual()) {
            return value.asText();
        }
        if (value.isBoolean()) {
            return value.booleanValue();
        }
        if (value.isIntegralNumber()) {
            return value.longValue();
        }
        if (value.isFloatingPointNumber()) {
            return value.doubleValue();
        }
        // Nested objects/lists are not part of any command's declared args; pass them as text
        // rather than silently dropping them.
        return value.toString();
    }

    private static Map<String, Object> envelope(boolean ok, String command, String requestId, long start,
            String error) {
        return envelope(ok, command, requestId, start, error, null);
    }

    private static Map<String, Object> envelope(boolean ok, String command, String requestId, long start,
            String error, Object data) {
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("ok", ok);
        envelope.put("mode", "gui");
        envelope.put("command", command);
        envelope.put("request_id", requestId);
        if (ok) {
            envelope.put("data", toJsonCompatible(data));
            envelope.put("cached", false);
        } else {
            envelope.put("error", Map.of("code", "command_failed", "message", error == null ? "unknown" : error));
        }
        envelope.put("duration_ms", System.currentTimeMillis() - start);
        return envelope;
    }

    /** Convert a CLI result POJO into plain maps/lists so Javalin's Jackson can serialize it. */
    private static Object toJsonCompatible(Object data) {
        if (data == null) {
            return null;
        }
        if (data instanceof String || data instanceof Number || data instanceof Boolean
                || data instanceof Map || data instanceof List) {
            return data;
        }
        try {
            return OBJECT_MAPPER.readValue(GSON.toJson(data),
                    new com.fasterxml.jackson.core.type.TypeReference<Object>() {
                    });
        } catch (Exception e) {
            // Last resort: keep the value visible rather than failing the whole command.
            return String.valueOf(data);
        }
    }

    private void error(Context ctx, String message, Exception e) {
        logger.error("JADX AI MCP Error: {}", message, e);
        ctx.status(500).json(Map.of("ok", false,
                "error", Map.of("code", "internal_error", "message", message + ": " + GuiRequestUtils.rootMessage(e))));
    }
}
