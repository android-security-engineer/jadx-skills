package jadx.ai.gui.server.routes;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.javalin.http.Context;

import jadx.gui.ui.MainWindow;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.accessibility.Accessible;
import javax.swing.AbstractButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTree;
import javax.swing.SwingUtilities;
import javax.swing.text.JTextComponent;
import java.awt.Component;
import java.awt.Container;
import java.awt.Window;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;

import jadx.ai.gui.utils.JadxAIMCPPluginError;

/**
 * Widget-level control of the whole Swing UI: enumerate every window and component, identify
 * stable paths, then click / type / press keys / focus on that path — plus render any window
 * (including modal dialogs) to PNG.
 *
 * <p>The semantic endpoints in {@link GuiAutomationRoutes} cover the operations a person would
 * describe ("open this class", "toggle the log panel"). This class covers the rest: menu items
 * with no dedicated endpoint, plugin-contributed menus, dialogs that open through a side effect,
 * tables and lists inside search/usage results. It is the generic escape hatch, deliberately
 * modelled on how a human finds a control: locate it in a visible hierarchy, then act on it.
 */
public class GuiWidgetRoutes {
    private static final Logger logger = LoggerFactory.getLogger(GuiWidgetRoutes.class);

    /** Cap on components returned for one window, so a giant tree cannot produce a 100MB JSON. */
    private static final int MAX_COMPONENTS_PER_WINDOW = 20_000;
    private static final int MAX_WALK_DEPTH = 40;

    private final MainWindow mainWindow;
    /**
     * Address assigned to each window on first enumeration, and the reverse lookup. Kept in a
     * weak map so a disposed dialog's entry cannot pin it (or its components) in memory.
     * Guarded by {@code this} because /only-windows handlers all run on the EDT.
     */
    private final Map<Window, String> windowPaths = new java.util.WeakHashMap<>();
    private final Map<String, java.lang.ref.WeakReference<Window>> pinnedWindows = new LinkedHashMap<>();

    public GuiWidgetRoutes(MainWindow mainWindow) {
        this.mainWindow = mainWindow;
    }

    // ------------------------------------------------------------------------------------
    // Windows
    // ------------------------------------------------------------------------------------

    public void handleWindows(Context ctx) {
        try {
            ctx.json(runOnEdt(this::buildWindows));
        } catch (Exception e) {
            error(ctx, "Failed to enumerate windows", e);
        }
    }

    private Map<String, Object> buildWindows() {
        Map<String, Object> result = new LinkedHashMap<>();
        Window primary = mainWindow;
        List<Map<String, Object>> windows = new ArrayList<>();
        for (Window window : Window.getWindows()) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("path", windowPath(window));
            entry.put("title", windowTitle(window));
            entry.put("type", window.getClass().getSimpleName());
            entry.put("showing", window.isShowing());
            entry.put("visible", window.isVisible());
            entry.put("displayable", window.isDisplayable());
            entry.put("primary", window == primary);
            entry.put("modal", isModal(window));
            entry.put("size", Map.of("width", window.getWidth(), "height", window.getHeight()));
            windows.add(entry);
        }
        result.put("windows", windows);
        return result;
    }

    private String windowTitle(Window window) {
        if (window instanceof JFrame) {
            return ((JFrame) window).getTitle();
        }
        if (window instanceof JDialog) {
            return ((JDialog) window).getTitle();
        }
        return null;
    }

    private static boolean isModal(Window window) {
        if (window instanceof java.awt.Dialog) {
            return ((java.awt.Dialog) window).isModal();
        }
        return false;
    }

    // ------------------------------------------------------------------------------------
    // Component tree
    // ------------------------------------------------------------------------------------

    public void handleWidgets(Context ctx) {
        try {
            String windowPath = ctx.queryParam("window");
            boolean namesOnly = GuiRequestUtils.booleanQuery(ctx, "names_only", false);
            String query = ctx.queryParam("query");
            ctx.json(runOnEdt(() -> buildWidgets(windowPath, namesOnly, query)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to enumerate widgets", e);
        }
    }

    private Map<String, Object> buildWidgets(String windowPath, boolean namesOnly, String query) {
        Window window = resolveWindow(windowPath);
        List<Map<String, Object>> components = new ArrayList<>();
        if (window != null) {
            ensureWindowLayout(window);
            String filter = query == null ? null : query.toLowerCase();
            // Start at the window: its content ("content") and menu bar ("menubar") are named
            // subtrees, so paths such as "content.0.1" and "menubar.0.2" are stable and readable.
            collectComponents(window, "", 0, components, namesOnly, filter);
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("window", windowPath == null ? "main" : windowPath);
        result.put("count", components.size());
        result.put("components", components);
        return result;
    }

    /**
     * Lay out a window that was constructed but never shown. JADX builds helper windows
     * (FloatUtilsFrame, message boxes) up front; their component tree exists but every size is
     * 1x1 until the window is validated, so paths would describe a meaningless layout.
     */
    private static void ensureWindowLayout(Window window) {
        if (!(window instanceof javax.swing.RootPaneContainer)) {
            return;
        }
        javax.swing.JRootPane rootPane = ((javax.swing.RootPaneContainer) window).getRootPane();
        if (rootPane == null || (rootPane.getWidth() > 1 && rootPane.getHeight() > 1)) {
            return;
        }
        int width = window.getWidth();
        int height = window.getHeight();
        if (width <= 1 || height <= 1) {
            java.awt.Dimension preferred = rootPane.getPreferredSize();
            width = Math.max(1, preferred.width);
            height = Math.max(1, preferred.height);
        }
        rootPane.setSize(width, height);
        rootPane.validate();
        if (rootPane instanceof java.awt.Container) {
            ((java.awt.Container) rootPane).doLayout();
        }
    }

    private void collectComponents(Component component, String position, int depth,
            List<Map<String, Object>> out, boolean namesOnly, String filter) {
        if (out.size() >= MAX_COMPONENTS_PER_WINDOW) {
            return;
        }
        Map<String, Object> entry = namesOnly ? null : describe(component, position);
        // Filter on the human label (button text / field text / menu label), not getName(),
        // which is usually null for Swing components. Searching "smali" must find the menu item.
        String name = displayName(component);
        boolean matches = filter == null || name.toLowerCase().contains(filter);
        if (matches) {
            if (entry == null) {
                Map<String, Object> minimal = new LinkedHashMap<>();
                minimal.put("path", position);
                minimal.put("name", name);
                minimal.put("type", component.getClass().getSimpleName());
                out.add(minimal);
            } else {
                out.add(entry);
            }
        }
        if (depth >= MAX_WALK_DEPTH) {
            return;
        }
        // A window is not a Container: its visible content is the layered pane and, separately,
        // its menu bar. Both are exposed as named subtrees so a path stays stable.
        if (component instanceof Window) {
            Window window = (Window) component;
            Component content = contentRoot(window);
            if (content != null && content != window) {
                collectComponents(content, position.isEmpty() ? "content" : position + ".content",
                        depth + 1, out, namesOnly, filter);
            }
            javax.swing.JMenuBar menuBar = windowMenuBar(window);
            if (menuBar != null) {
                collectComponents(menuBar, position.isEmpty() ? "menubar" : position + ".menubar",
                        depth + 1, out, namesOnly, filter);
            }
            collectDetachedPopups(position, depth, out, namesOnly, filter);
            return;
        }
        if (!(component instanceof Container) || isLeafContainer(component)) {
            // A text component is a leaf, but its context menu (rename/frida/xposed/graph in the
            // code editor) is a real subtree a client must be able to reach and click.
            collectPopup(component, position, depth, out, namesOnly, filter);
            return;
        }
        Container container = (Container) component;
        int count = container.getComponentCount();
        for (int i = 0; i < count; i++) {
            Component child = container.getComponent(i);
            collectComponents(child, position.isEmpty() ? String.valueOf(i) : position + '.' + i,
                    depth + 1, out, namesOnly, filter);
        }
        // Menus attach to their parent by action, not by child index; a menu still shows up
        // under its owning component so a click path can reach it.
        collectPopup(component, position, depth, out, namesOnly, filter);
    }

    /**
     * Popups that are showing but not attached to any component's {@code componentPopupMenu}: the
     * project tree and menus built by a mouse listener create their JPopupMenu at show time and
     * live in the window's heavyweight popup layer. Without this pass a right-clicked tree menu
     * is invisible to the API even though it is on screen.
     */
    private void collectDetachedPopups(String windowPrefix, int depth, List<Map<String, Object>> out,
            boolean namesOnly, String filter) {
        if (depth >= MAX_WALK_DEPTH) {
            return;
        }
        int index = 0;
        for (JPopupMenu popup : showingDetachedPopups()) {
            String path = (windowPrefix.isEmpty() ? "" : windowPrefix + ".") + "menu:" + (index++);
            collectComponents(popup, path, depth + 1, out, namesOnly, filter);
        }
    }

    /**
     * Popups currently on screen that are not reachable through a component's
     * {@code componentPopupMenu}. Swing hosts these in a dedicated popup window — a
     * {@code JWindow} for lightweight menus and a {@code Popup$HeavyWeightWindow} otherwise —
     * so the lookup accepts any window whose descendant tree contains a showing JPopupMenu.
     */
    private static List<JPopupMenu> showingDetachedPopups() {
        List<JPopupMenu> popups = new ArrayList<>();
        for (Window window : Window.getWindows()) {
            if (!window.isShowing() || window instanceof JFrame || window instanceof JDialog) {
                continue;
            }
            JPopupMenu popup = findShowingPopup(window, 0);
            if (popup != null && popup.getComponentCount() > 0) {
                popups.add(popup);
            }
        }
        return popups;
    }

    private static JPopupMenu findShowingPopup(Component component, int depth) {
        if (depth > 8) {
            return null;
        }
        if (component instanceof JPopupMenu) {
            return ((JPopupMenu) component).isShowing() ? (JPopupMenu) component : null;
        }
        if (!(component instanceof Container)) {
            return null;
        }
        Container container = (Container) component;
        for (int i = 0; i < container.getComponentCount(); i++) {
            JPopupMenu found = findShowingPopup(container.getComponent(i), depth + 1);
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    /** The Nth showing detached JPopupMenu, matching the order used by collectDetachedPopups. */
    private static JPopupMenu detachedPopupAt(int index) {
        if (index < 0) {
            return null;
        }
        List<JPopupMenu> popups = showingDetachedPopups();
        return index < popups.size() ? popups.get(index) : null;
    }

    private void collectPopup(Component component, String position, int depth, List<Map<String, Object>> out,
            boolean namesOnly, String filter) {
        if (!(component instanceof JComponent) && !(component instanceof org.fife.ui.rtextarea.RTextArea)) {
            return;
        }
        JPopupMenu popup = popupOf(component);
        // An empty popup (no entries contributed yet) is not addressable; skip it rather than
        // advertising a path that resolves to nothing.
        if (popup == null || popup.getComponentCount() == 0) {
            return;
        }
        collectComponents(popup, position.isEmpty() ? "popup" : position + ".popup", depth + 1, out, namesOnly, filter);
    }

    private static javax.swing.JMenuBar windowMenuBar(Window window) {
        if (window instanceof JFrame) {
            return ((JFrame) window).getJMenuBar();
        }
        if (window instanceof JDialog) {
            return ((JDialog) window).getJMenuBar();
        }
        return null;
    }

    /** JTextComponent and JList manage their own children; descending yields nothing useful. */
    private static boolean isLeafContainer(Component component) {
        return component instanceof JTextComponent
                || component instanceof JLabel
                || component instanceof JList
                || component instanceof JTree;
    }

    private static JPopupMenu popupOf(Component component) {
        if (component instanceof org.fife.ui.rtextarea.RTextArea) {
            // Built lazily on first access; holds the rename/frida/xposed/graph entries.
            return ((org.fife.ui.rtextarea.RTextArea) component).getPopupMenu();
        }
        // JMenu is a JComponent, but its child menu is its popup menu, not componentPopupMenu —
        // checking the generic branch first returned null and made every menu appear empty.
        if (component instanceof JMenu) {
            return ((JMenu) component).getPopupMenu();
        }
        if (component instanceof JComponent) {
            return ((JComponent) component).getComponentPopupMenu();
        }
        return null;
    }

    private Map<String, Object> describe(Component component, String position) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("path", position);
        entry.put("class", component.getClass().getName());
        entry.put("type", component.getClass().getSimpleName());
        entry.put("name", component.getName() == null ? textOf(component) : component.getName());
        entry.put("label", displayName(component));
        entry.put("text", textOf(component));
        entry.put("accessible_name", component instanceof Accessible ? accessibleName((Accessible) component) : null);
        entry.put("tooltip", component instanceof JComponent ? ((JComponent) component).getToolTipText() : null);
        entry.put("visible", component.isVisible());
        entry.put("showing", component.isShowing());
        entry.put("enabled", component.isEnabled());
        entry.put("focusable", component.isFocusable());
        entry.put("focused", component.isFocusOwner());
        entry.put("background_swing", true);
        java.awt.Point location = component.getLocation();
        entry.put("location", Map.of("x", location.x, "y", location.y));
        entry.put("size", Map.of("width", component.getWidth(), "height", component.getHeight()));
        try {
            java.awt.Point screenLocation = component.getLocationOnScreen();
            entry.put("screen_location", Map.of("x", screenLocation.x, "y", screenLocation.y));
        } catch (java.awt.IllegalComponentStateException e) {
            entry.put("screen_location", null);
        }
        if (component instanceof AbstractButton) {
            AbstractButton button = (AbstractButton) component;
            entry.put("button_text", button.getText());
            entry.put("button_selected", button.isSelected());
        }
        if (component instanceof JTextComponent) {
            JTextComponent text = (JTextComponent) component;
            entry.put("editable", text.isEditable());
            entry.put("text_length", text.getText() == null ? 0 : text.getText().length());
        }
        if (component instanceof javax.swing.JFileChooser) {
            // The chooser's own controls are opaque (the name field is a UI$1 wrapper); its
            // selected path is the only reliable read-back before pressing Open/Save.
            javax.swing.JFileChooser chooser = (javax.swing.JFileChooser) component;
            entry.put("chooser_selected_file", pathText(chooser.getSelectedFile()));
            entry.put("chooser_current_dir", pathText(chooser.getCurrentDirectory()));
            entry.put("chooser_dialog_type", chooser.getDialogType() == javax.swing.JFileChooser.OPEN_DIALOG
                    ? "open" : chooser.getDialogType() == javax.swing.JFileChooser.SAVE_DIALOG ? "save" : "custom");
        }
        if (component instanceof JTabbedPane) {
            JTabbedPane tabs = (JTabbedPane) component;
            List<String> titles = new ArrayList<>();
            for (int i = 0; i < tabs.getTabCount(); i++) {
                titles.add(tabs.getTitleAt(i));
            }
            entry.put("tab_titles", titles);
            entry.put("selected_tab_index", tabs.getSelectedIndex());
        }
        if (component instanceof JList) {
            entry.put("selected_index", ((JList<?>) component).getSelectedIndex());
        }
        if (component instanceof JTable) {
            JTable table = (JTable) component;
            entry.put("row_count", table.getRowCount());
            entry.put("selected_row", table.getSelectedRow());
        }
        if (component instanceof javax.swing.JFileChooser) {
            // The chooser's own controls are opaque (the name field is a UI$1 wrapper); its
            // selected path is the only reliable read-back before pressing Open/Save.
            javax.swing.JFileChooser chooser = (javax.swing.JFileChooser) component;
            entry.put("chooser_selected_file", pathText(chooser.getSelectedFile()));
            entry.put("chooser_current_dir", pathText(chooser.getCurrentDirectory()));
            entry.put("chooser_dialog_type", chooser.getDialogType() == javax.swing.JFileChooser.OPEN_DIALOG
                    ? "open" : chooser.getDialogType() == javax.swing.JFileChooser.SAVE_DIALOG ? "save" : "custom");
        }
        return entry;
    }

    private static String pathText(java.io.File file) {
        return file == null ? null : file.getAbsolutePath();
    }

    private static String accessibleName(Accessible accessible) {
        if (accessible.getAccessibleContext() == null) {
            return null;
        }
        return accessible.getAccessibleContext().getAccessibleName();
    }

    private static String textOf(Component component) {
        if (component instanceof AbstractButton) {
            return ((AbstractButton) component).getText();
        }
        if (component instanceof JLabel) {
            return ((JLabel) component).getText();
        }
        if (component instanceof JTextComponent) {
            String text = ((JTextComponent) component).getText();
            if (text == null) {
                return null;
            }
            return text.length() > 200 ? text.substring(0, 200) : text;
        }
        return null;
    }

    private static String displayName(Component component) {
        if (component instanceof javax.swing.JTabbedPane) {
            // A tab pane has no text of its own; its identity is the tabs it holds, and a client
            // searching for "Smali" means this pane.
            javax.swing.JTabbedPane tabs = (javax.swing.JTabbedPane) component;
            StringBuilder titles = new StringBuilder();
            for (int i = 0; i < tabs.getTabCount(); i++) {
                if (i > 0) {
                    titles.append(' ');
                }
                titles.append(tabs.getTitleAt(i));
            }
            if (titles.length() > 0) {
                return titles.toString();
            }
        }
        String text = textOf(component);
        if (text != null && !text.isBlank()) {
            return text;
        }
        if (component instanceof JTextComponent && component instanceof Accessible) {
            // An empty text field is best identified by its accessible name (set by the
            // form's label association), not by the class name every field shares.
            String accessible = accessibleName((Accessible) component);
            if (accessible != null && !accessible.isBlank()) {
                return accessible;
            }
        }
        if (component.getName() != null) {
            return component.getName();
        }
        return component.getClass().getSimpleName();
    }

    // ------------------------------------------------------------------------------------
    // Actions on a component (click / type / keys / focus / select)
    // ------------------------------------------------------------------------------------

    public void handleWidgetAction(Context ctx) {
        try {
            JsonNode request = GuiRequestUtils.readRequest(ctx, OBJECT_MAPPER);
            String action = GuiRequestUtils.requiredText(request, "action");
            ctx.json(runOnEdt(() -> executeWidgetAction(action, request)));
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to perform widget action", e);
        }
    }

    private Map<String, Object> executeWidgetAction(String action, JsonNode request) {
        String normalized = action.trim().toLowerCase();
        String windowPath = GuiRequestUtils.optionalText(request, "window");
        String path = GuiRequestUtils.optionalText(request, "path");
        switch (normalized) {
            case "click": {
                Component target = requireComponent(windowPath, path);
                mouseClick(target, request);
                break;
            }
            case "type": {
                // Empty text is meaningful: with clear=true it empties the field.
                String text = GuiRequestUtils.optionalText(request, "text");
                Component target = requireComponent(windowPath, path);
                typeInto(target, text == null ? "" : text, GuiRequestUtils.optionalBoolean(request, "clear", false),
                        GuiRequestUtils.optionalBoolean(request, "submit", false));
                break;
            }
            case "key": {
                Component target = requireComponent(windowPath, path);
                pressKey(target, GuiRequestUtils.requiredText(request, "key"),
                        GuiRequestUtils.optionalBoolean(request, "ctrl", false),
                        GuiRequestUtils.optionalBoolean(request, "shift", false),
                        GuiRequestUtils.optionalBoolean(request, "alt", false));
                break;
            }
            case "focus": {
                Component target = requireComponent(windowPath, path);
                target.requestFocusInWindow();
                break;
            }
            case "select_tab": {
                Component target = requireComponent(windowPath, path);
                if (!(target instanceof JTabbedPane)) {
                    throw new IllegalArgumentException("select_tab requires a JTabbedPane component");
                }
                JTabbedPane tabs = (JTabbedPane) target;
                int index = request.has("index")
                        ? GuiRequestUtils.requiredInt(request, "index")
                        : findTabIndex(tabs, GuiRequestUtils.requiredText(request, "title"));
                tabs.setSelectedIndex(index);
                break;
            }
            case "select_row": {
                Component target = requireComponent(windowPath, path);
                if (target instanceof JTable) {
                    int row = GuiRequestUtils.requiredInt(request, "index");
                    ((JTable) target).setRowSelectionInterval(row, row);
                } else if (target instanceof JList) {
                    int row = GuiRequestUtils.requiredInt(request, "index");
                    ((JList<?>) target).setSelectedIndex(row);
                } else if (target instanceof JTree) {
                    int row = GuiRequestUtils.requiredInt(request, "index");
                    ((JTree) target).setSelectionRow(row);
                } else {
                    throw new IllegalArgumentException("select_row requires a JTable, JList or JTree component");
                }
                break;
            }
            case "dismiss": {
                Window window = resolveWindow(windowPath);
                if (window == null) {
                    throw new IllegalArgumentException("Unknown window target: " + windowPath);
                }
                window.dispose();
                break;
            }
            case "show_window": {
                Window window = resolveWindow(windowPath);
                if (window == null) {
                    throw new IllegalArgumentException("Unknown window target: " + windowPath);
                }
                window.setVisible(true);
                window.toFront();
                break;
            }
            case "context_menu": {
                // Open a component's context menu by path. The project tree builds its menu in a
                // mouse listener from the cursor position, which no synthetic event supplies, so
                // a right click on a tree row produced nothing. This action selects the row and
                // opens the menu the way the mouse path would.
                Component target = requireComponent(windowPath, path);
                JPopupMenu shown;
                if (target instanceof JTree) {
                    int row = GuiRequestUtils.optionalInt(request, "row", -1);
                    if (row < 0) {
                        row = ((JTree) target).getLeadSelectionRow();
                    }
                    ((JTree) target).setSelectionRow(row);
                    if (mainWindow == null) {
                        throw new IllegalArgumentException("No main window to open a tree menu for");
                    }
                    shown = mainWindow.showTreePopupMenuForRow(row);
                } else {
                    // Other components keep their menu in getComponentPopupMenu; showing it at the
                    // component's center lets a client click it by path afterwards.
                    shown = popupOf(target);
                    if (shown == null) {
                        throw new IllegalArgumentException("Component has no context menu: " + displayName(target));
                    }
                    shown.show(target, Math.max(1, target.getWidth() / 2), Math.max(1, target.getHeight() / 2));
                }
                // Report what actually opened: a null menu means the node contributed no entries,
                // and entries=0/shown=false tells a client the popup did not materialize.
                Map<String, Object> detail = new LinkedHashMap<>();
                detail.put("ok", true);
                detail.put("action", normalized);
                detail.put("window", windowPath == null ? "main" : windowPath);
                detail.put("path", path);
                detail.put("entries", shown == null ? 0 : shown.getComponentCount());
                detail.put("shown", shown != null && shown.isShowing());
                detail.put("menu_path", null);
                return detail;
            }
            default:
                throw new IllegalArgumentException("Unknown widget action: " + action
                        + ". Supported: click, type, key, focus, select_tab, select_row, dismiss, show_window, "
                        + "context_menu");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("action", normalized);
        result.put("window", windowPath == null ? "main" : windowPath);
        result.put("path", path);
        return result;
    }

    private void mouseClick(Component target, JsonNode request) {
        String button = GuiRequestUtils.optionalText(request, "button");
        int clickCount = GuiRequestUtils.optionalInt(request, "click_count", 1);
        int buttonId = InputEvent.BUTTON1_DOWN_MASK;
        int awtButton = java.awt.event.MouseEvent.BUTTON1;
        if (button != null) {
            switch (button.trim().toLowerCase()) {
                case "left":
                    buttonId = InputEvent.BUTTON1_DOWN_MASK;
                    awtButton = java.awt.event.MouseEvent.BUTTON1;
                    break;
                case "right":
                    buttonId = InputEvent.BUTTON3_DOWN_MASK;
                    awtButton = java.awt.event.MouseEvent.BUTTON3;
                    break;
                case "middle":
                    buttonId = InputEvent.BUTTON2_DOWN_MASK;
                    awtButton = java.awt.event.MouseEvent.BUTTON2;
                    break;
                default:
                    throw new IllegalArgumentException("button must be left, right or middle");
            }
        }
        // A menu is a container, not an action: clicking it opens its submenu. Showing the
        // submenu through MenuSelectionManager requires the parent to be on screen (an
        // automation call usually targets a popup that is not), so make the item selected
        // instead — its entries are still enumerable and clickable by path.
        if (target instanceof JMenu) {
            JMenu menu = (JMenu) target;
            if (!menu.isEnabled()) {
                throw new IllegalArgumentException("Component is disabled: " + displayName(target));
            }
            if (menu.getPopupMenu() == null || menu.getPopupMenu().getComponentCount() == 0) {
                throw new IllegalArgumentException("Menu has no entries: " + displayName(target));
            }
            menu.setSelected(true);
            menu.getPopupMenu().setVisible(true);
            return;
        }
        // A button or menu item has an action; firing it directly is what doClick does and
        // avoids a synthetic mouse event being dropped for a component with zero size.
        if (target instanceof AbstractButton) {
            AbstractButton abstractButton = (AbstractButton) target;
            if (!abstractButton.isEnabled()) {
                // Disabled is a state, not a malformed request: report it with a 400 the caller
                // can branch on instead of an action that silently does nothing.
                throw new IllegalArgumentException("Component is disabled: " + displayName(target)
                        + " (enable it first, or act on a different component)");
            }
            abstractButton.doClick();
            return;
        }
        int x = Math.max(1, target.getWidth() / 2);
        int y = Math.max(1, target.getHeight() / 2);
        target.requestFocusInWindow();
        // A JFileChooser's default action (Open/Save) lives on its root; clicking the chooser
        // itself should mean "approve", matching the double-click / Enter a person uses.
        if (target instanceof javax.swing.JFileChooser) {
            ((javax.swing.JFileChooser) target).approveSelection();
            return;
        }
        // A right click must pop the context menu the component itself defines; dispatching
        // MOUSE_PRESSED alone does not do that (Swing shows popups from its own listener).
        if (awtButton != java.awt.event.MouseEvent.BUTTON1) {
            JPopupMenu popup = popupOf(target);
            if (popup != null) {
                popup.show(target, x, y);
                return;
            }
        }
        for (int i = 1; i <= clickCount; i++) {
            target.dispatchEvent(new java.awt.event.MouseEvent(target, java.awt.event.MouseEvent.MOUSE_PRESSED,
                    System.currentTimeMillis(), buttonId, x, y, i, false, awtButton));
            target.dispatchEvent(new java.awt.event.MouseEvent(target, java.awt.event.MouseEvent.MOUSE_RELEASED,
                    System.currentTimeMillis(), buttonId, x, y, i, false, awtButton));
            if (i == clickCount) {
                target.dispatchEvent(new java.awt.event.MouseEvent(target, java.awt.event.MouseEvent.MOUSE_CLICKED,
                        System.currentTimeMillis(), buttonId, x, y, i, false, awtButton));
            }
        }
    }

    private void typeInto(Component target, String text, boolean clear, boolean submit) {
        if (target instanceof JTextComponent) {
            JTextComponent textComponent = (JTextComponent) target;
            if (!textComponent.isEditable()) {
                throw new IllegalArgumentException("Component is not editable: " + displayName(target));
            }
            textComponent.requestFocusInWindow();
            if (clear) {
                textComponent.setText("");
            }
            textComponent.replaceSelection(text);
            if (submit) {
                pressKey(textComponent, "ENTER", false, false, false);
            }
            return;
        }
        // Non-text targets (e.g. a search field inside a custom component) get the characters
        // delivered one by one, which is what a human typing actually produces. A JFileChooser's
        // "file name" field is a private JTextField subclass that is *not* exposed as
        // JTextComponent by its UI class, so find the field it wraps first; otherwise typing a
        // path into a chooser (the only way to drive Open/Save/Export without a human) is a
        // no-op. Flush the focus request before dispatching so the field owns the keystrokes.
        target.requestFocusInWindow();
        JTextComponent field = wrappedTextField(target);
        if (field != null) {
            boolean wasEditable = field.isEditable();
            field.setEditable(true);
            try {
                field.requestFocusInWindow();
                if (clear) {
                    field.setText("");
                }
                for (char c : text.toCharArray()) {
                    dispatchKey(field, KeyEvent.VK_UNDEFINED, String.valueOf(c), 0);
                }
                if (submit) {
                    pressKey(field, "ENTER", false, false, false);
                }
            } finally {
                field.setEditable(wasEditable);
            }
            return;
        }
        for (char c : text.toCharArray()) {
            dispatchKey(target, KeyEvent.VK_UNDEFINED, String.valueOf(c), 0);
        }
        if (submit) {
            pressKey(target, "ENTER", false, false, false);
        }
    }

    /**
     * Find the JTextField inside a component that is not itself a JTextComponent — the file
     * chooser's name entry is wrapped in a {@code MetalFileChooserUI$1} whose own class hides
     * the text component. Depth is bounded because this runs on every type into a non-text target.
     */
    private static JTextComponent wrappedTextField(Component component) {
        if (!(component instanceof Container)) {
            return null;
        }
        return findTextField((Container) component, 0);
    }

    private static JTextComponent findTextField(Container container, int depth) {
        if (depth > 16) {
            return null;
        }
        int count = container.getComponentCount();
        for (int i = 0; i < count; i++) {
            Component child = container.getComponent(i);
            if (child instanceof JTextComponent) {
                if (!((JTextComponent) child).isEditable()) {
                    continue;
                }
                return (JTextComponent) child;
            }
            if (child instanceof Container) {
                JTextComponent nested = findTextField((Container) child, depth + 1);
                if (nested != null) {
                    return nested;
                }
            }
        }
        return null;
    }

    private void pressKey(Component target, String key, boolean ctrl, boolean shift, boolean alt) {
        int code = keyCode(key);
        int modifiers = 0;
        if (ctrl) {
            modifiers |= InputEvent.CTRL_DOWN_MASK;
        }
        if (shift) {
            modifiers |= InputEvent.SHIFT_DOWN_MASK;
        }
        if (alt) {
            modifiers |= InputEvent.ALT_DOWN_MASK;
        }
        target.requestFocusInWindow();
        dispatchKey(target, code, keyText(code, shift), modifiers);
    }

    private static String keyText(int keyCode, boolean shift) {
        if (keyCode == KeyEvent.VK_UNDEFINED) {
            return "";
        }
        String text = KeyEvent.getKeyText(keyCode);
        // getKeyText returns names like "Enter"; a KEY_TYPED char must be the actual character.
        if (text.length() > 1) {
            return "";
        }
        return shift ? text.toUpperCase() : text.toLowerCase();
    }

    private static void dispatchKey(Component target, int keyCode, String keyChar, int modifiers) {
        long when = System.currentTimeMillis();
        char typedChar = keyChar.isEmpty() ? KeyEvent.CHAR_UNDEFINED : keyChar.charAt(0);
        char keyPressedChar = keyCode == KeyEvent.VK_UNDEFINED ? typedChar : (char) keyCode;
        target.dispatchEvent(new KeyEvent(target, KeyEvent.KEY_PRESSED, when, modifiers, keyCode, keyPressedChar));
        // Navigation/function keys are not "typed" characters; only send KEY_TYPED for real input.
        if (typedChar != KeyEvent.CHAR_UNDEFINED) {
            target.dispatchEvent(new KeyEvent(target, KeyEvent.KEY_TYPED, when, modifiers, KeyEvent.VK_UNDEFINED,
                    typedChar));
        }
        target.dispatchEvent(new KeyEvent(target, KeyEvent.KEY_RELEASED, when, modifiers, keyCode, keyPressedChar));
    }

    private static int keyCode(String key) {
        String normalized = key.trim().toUpperCase();
        switch (normalized) {
            case "ENTER":
                return KeyEvent.VK_ENTER;
            case "ESC":
            case "ESCAPE":
                return KeyEvent.VK_ESCAPE;
            case "TAB":
                return KeyEvent.VK_TAB;
            case "UP":
                return KeyEvent.VK_UP;
            case "DOWN":
                return KeyEvent.VK_DOWN;
            case "LEFT":
                return KeyEvent.VK_LEFT;
            case "RIGHT":
                return KeyEvent.VK_RIGHT;
            case "HOME":
                return KeyEvent.VK_HOME;
            case "END":
                return KeyEvent.VK_END;
            case "PAGE_UP":
                return KeyEvent.VK_PAGE_UP;
            case "PAGE_DOWN":
                return KeyEvent.VK_PAGE_DOWN;
            case "BACKSPACE":
                return KeyEvent.VK_BACK_SPACE;
            case "DELETE":
                return KeyEvent.VK_DELETE;
            case "F5":
                return KeyEvent.VK_F5;
            case "F8":
                return KeyEvent.VK_F8;
            case "SPACE":
                return KeyEvent.VK_SPACE;
            default:
                if (normalized.length() == 1) {
                    return KeyEvent.getExtendedKeyCodeForChar(normalized.charAt(0));
                }
                throw new IllegalArgumentException("Unknown key: " + key
                        + ". Use ENTER/ESC/TAB/UP/DOWN/LEFT/RIGHT/HOME/END/PAGE_UP/PAGE_DOWN/"
                        + "BACKSPACE/DELETE/SPACE/F5/F8 or a single character");
        }
    }

    private static int findTabIndex(JTabbedPane tabs, String title) {
        for (int i = 0; i < tabs.getTabCount(); i++) {
            if (title.equals(tabs.getTitleAt(i))) {
                return i;
            }
        }
        throw new IllegalArgumentException("No tab titled '" + title + "'");
    }

    // ------------------------------------------------------------------------------------
    // Screenshot of any window (including unshown/modal dialogs, which paint fine)
    // ------------------------------------------------------------------------------------

    public void handleWindowScreenshot(Context ctx) {
        try {
            String windowPath = ctx.queryParam("window");
            int maxWidth = GuiRequestUtils.intQuery(ctx, "max_width", 0, 0, 10_000);
            boolean grayscale = GuiRequestUtils.booleanQuery(ctx, "grayscale", false);
            byte[] png = runOnEdt(() -> captureWindow(resolveWindow(windowPath), maxWidth, grayscale));
            ctx.contentType("image/png");
            ctx.result(png);
        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            error(ctx, "Failed to capture window screenshot", e);
        }
    }

    private byte[] captureWindow(Window window, int maxWidth, boolean grayscale) throws Exception {
        if (window == null) {
            throw new IllegalArgumentException("Unknown window target");
        }
        java.awt.Component paintRoot = window instanceof javax.swing.RootPaneContainer
                ? ((javax.swing.RootPaneContainer) window).getRootPane()
                : window;
        ensureWindowLayout(window);
        int width = paintRoot.getWidth();
        int height = paintRoot.getHeight();
        if (width <= 0 || height <= 0) {
            throw new IllegalArgumentException("Window has no size and no usable preferred size; cannot capture it");
        }
        java.awt.image.BufferedImage image =
                new java.awt.image.BufferedImage(width, height, java.awt.image.BufferedImage.TYPE_INT_ARGB);
        java.awt.Graphics2D g = image.createGraphics();
        try {
            paintRoot.paint(g);
        } finally {
            g.dispose();
        }
        if (grayscale) {
            image = makeGrayscale(image);
        }
        if (maxWidth > 0 && width > maxWidth) {
            image = scaleToWidth(image, maxWidth);
        }
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        javax.imageio.ImageIO.write(image, "png", out);
        return out.toByteArray();
    }

    private static java.awt.image.BufferedImage makeGrayscale(java.awt.image.BufferedImage source) {
        java.awt.image.BufferedImage target = new java.awt.image.BufferedImage(
                source.getWidth(), source.getHeight(), java.awt.image.BufferedImage.TYPE_BYTE_GRAY);
        java.awt.Graphics2D g = target.createGraphics();
        g.drawImage(source, 0, 0, null);
        g.dispose();
        return target;
    }

    private static java.awt.image.BufferedImage scaleToWidth(java.awt.image.BufferedImage source, int targetWidth) {
        int targetHeight = Math.max(1, source.getHeight() * targetWidth / source.getWidth());
        java.awt.image.BufferedImage target = new java.awt.image.BufferedImage(
                targetWidth, targetHeight, java.awt.image.BufferedImage.TYPE_INT_ARGB);
        java.awt.Graphics2D g = target.createGraphics();
        g.setRenderingHint(java.awt.RenderingHints.KEY_INTERPOLATION,
                java.awt.RenderingHints.VALUE_INTERPOLATION_BILINEAR);
        g.drawImage(source, 0, 0, targetWidth, targetHeight, null);
        g.dispose();
        return target;
    }

    // ------------------------------------------------------------------------------------
    // Window lookup
    // ------------------------------------------------------------------------------------

    /** All live windows, ordered: the primary window first, then by title so paths are stable. */
    private List<Window> windows() {
        // Keep every constructed window, including never-displayed ones (JADX's FloatUtilsFrame
        // and map dialogs are created up front but only realized on first use). A client that
        // wants to inspect a modal dialog before it blocks the UI must be able to address it.
        List<Window> all = new ArrayList<>();
        for (Window window : Window.getWindows()) {
            all.add(window);
        }
        pruneDisposedAddresses();
        return all;
    }

    /** Drop pinned addresses whose window was disposed, so the map does not grow unbounded. */
    private void pruneDisposedAddresses() {
        java.util.Iterator<Map.Entry<String, java.lang.ref.WeakReference<Window>>> it =
                pinnedWindows.entrySet().iterator();
        while (it.hasNext()) {
            java.lang.ref.WeakReference<Window> ref = it.next().getValue();
            Window window = ref.get();
            if (window == null || !window.isDisplayable()) {
                it.remove();
            }
        }
    }

    /**
     * A window's address: {@code main}, {@code dialog:<title>}, {@code window:<SimpleClassName>},
     * or {@code index:<n>} when titles collide. Titles are used because a person identifies a
     * dialog by its title.
     *
     * <p>The address is assigned once and pinned to the window afterwards. JADX retitles dialogs
     * asynchronously — the usage dialog is "查找" when it first opens and "查找: MainActivity" a
     * moment later — so a title-derived address would change between a client's {@code /windows}
     * call and its next {@code /window-screenshot}. Pinning keeps the address the client already
     * holds valid for the life of the window; {@link #resolveWindow} still accepts the current
     * title, so a client that re-reads {@code /windows} sees both spellings work.
     */
    private String windowPath(Window window) {
        if (window == mainWindow) {
            return "main";
        }
        String pinned = windowPaths.get(window);
        if (pinned != null) {
            return pinned;
        }
        String title = windowTitle(window);
        String address;
        if (title != null && !title.isBlank()) {
            address = "dialog:" + title;
        } else {
            address = "window:" + window.getClass().getSimpleName();
        }
        // Two dialogs can share a title (two usage lookups, two project dialogs). The second one
        // gets an index suffix so both stay addressable instead of resolving to the first.
        String candidate = address;
        int dup = 2;
        while (isAddressTaken(candidate)) {
            candidate = address + "#" + dup++;
        }
        windowPaths.put(window, candidate);
        pinnedWindows.put(candidate, new java.lang.ref.WeakReference<>(window));
        return candidate;
    }

    private boolean isAddressTaken(String candidate) {
        java.lang.ref.WeakReference<Window> ref = pinnedWindows.get(candidate);
        return ref != null && ref.get() != null;
    }

    /**
     * Map the address a client sends to a window. Accepts the pinned address, its current title,
     * and the title prefix it had before a retitle ("dialog:查找" matches "查找: MainActivity").
     */
    private Window resolveWindow(String windowPath) {
        if (windowPath == null || windowPath.isBlank() || "main".equals(windowPath)) {
            return mainWindow;
        }
        if (windowPath.startsWith("index:")) {
            int index;
            try {
                index = Integer.parseInt(windowPath.substring("index:".length()));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid window index: " + windowPath);
            }
            List<Window> all = windows();
            if (index < 0 || index >= all.size()) {
                throw new IllegalArgumentException("Window index out of range: " + index);
            }
            return all.get(index);
        }
        java.lang.ref.WeakReference<Window> ref = pinnedWindows.get(windowPath);
        Window pinned = ref == null ? null : ref.get();
        // A disposed dialog is no longer addressable; fall through so an index/title match can
        // find the live window, and report "unknown target" if nothing does.
        if (pinned != null && pinned.isDisplayable()) {
            return pinned;
        }
        // Exact match against a freshly derived address (a window allocated after the last
        // enumeration), then a case-insensitive title/name match so "find usage" still lands.
        String needle = windowPath.toLowerCase();
        Window fallback = null;
        for (Window window : windows()) {
            String address = windowPath(window);
            if (address.equalsIgnoreCase(windowPath)) {
                return window;
            }
            String title = windowTitle(window) == null ? "" : windowTitle(window);
            String current = title.toLowerCase();
            // A usage dialog retitles from "查找" to "查找: MainActivity"; a client that read
            // /windows before the retitle still holds "dialog:查找" and must keep resolving.
            boolean titlePrefixMatch = current.startsWith(needle) || needle.startsWith(current);
            if (address.toLowerCase().endsWith(needle) || current.contains(needle) || titlePrefixMatch) {
                if (fallback == null) {
                    fallback = window;
                }
            }
        }
        return fallback;
    }

    /** The component tree root to walk: the window's layered pane, so menus are included. */
    private Component contentRoot(Window window) {
        if (window == null) {
            return null;
        }
        if (window instanceof javax.swing.RootPaneContainer) {
            return ((javax.swing.RootPaneContainer) window).getLayeredPane();
        }
        if (window instanceof JDialog) {
            // Dialogs built via JDialog(contentPane) still expose their content through the root pane.
            return window;
        }
        return window;
    }

    private Component requireComponent(String windowPath, String path) {
        Window window = resolveWindow(windowPath);
        if (window == null) {
            throw new IllegalArgumentException("Unknown window target: " + windowPath);
        }
        if (path == null || path.isBlank()) {
            throw new IllegalArgumentException("path is required for widget actions");
        }
        if ("root".equals(path)) {
            return window;
        }
        Component root = contentRoot(window);
        Component found = findByPath(root, path);
        if (found == null) {
            throw new IllegalArgumentException("Component not found at path '" + path
                    + "' in window '" + (windowPath == null ? "main" : windowPath) + "'");
        }
        return found;
    }

    /**
     * Resolve a path such as {@code content.0.1}, {@code menubar.0.2.popup.1},
     * {@code content.3.popup.0}, or the bare {@code root}. Named segments ({@code content},
     * {@code menubar}, {@code popup}) select a subtree; numeric segments are child indices.
     */
    private Component findByPath(Component root, String path) {
        if (root == null) {
            return null;
        }
        // A detached popup path is "<window-subtree>.menu:N[.i...]": the popup lives in Swing's
        // own popup window, not under the window whose enumeration lists it, so the prefix up to
        // "menu:N" only identifies it and is not navigated.
        int menuAt = path.indexOf("menu:");
        if (menuAt >= 0) {
            int segEnd = path.indexOf('.', menuAt);
            String menuSegment = segEnd < 0 ? path.substring(menuAt) : path.substring(menuAt, segEnd);
            int index;
            try {
                index = Integer.parseInt(menuSegment.substring("menu:".length()));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid menu index in path: " + menuSegment);
            }
            Component menu = detachedPopupAt(index);
            if (menu == null || segEnd < 0) {
                return menu;
            }
            return findByPath(menu, path.substring(segEnd + 1));
        }
        Component current = root;
        String[] parts = path.split("\\.");
        for (String part : parts) {
            if (part.isEmpty()) {
                continue;
            }
            if ("root".equals(part)) {
                continue;
            }
            if ("content".equals(part)) {
                // "content" names the layered-pane subtree of a window. Paths that start with
                // "content.0..." descend from the window, so the segment is a no-op there; any
                // other position means the caller asked for the window's content root explicitly.
                if (current instanceof Window) {
                    current = contentRoot((Window) current);
                    if (current == null) {
                        return null;
                    }
                }
                continue;
            }
            if ("menubar".equals(part)) {
                current = current instanceof Window ? windowMenuBar((Window) current) : null;
                if (current == null) {
                    return null;
                }
                continue;
            }
            if ("popup".equals(part)) {
                JPopupMenu menu = popupOf(current);
                if (menu == null) {
                    return null;
                }
                current = menu;
                continue;
            }
            if (!(current instanceof Container)) {
                return null;
            }
            int index;
            try {
                index = Integer.parseInt(part);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Path segment must be an index or one of "
                        + "content/menubar/popup: " + part);
            }
            Container container = (Container) current;
            if (index < 0 || index >= container.getComponentCount()) {
                return null;
            }
            current = container.getComponent(index);
        }
        return current;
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

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
}
