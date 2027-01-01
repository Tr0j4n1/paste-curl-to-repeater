/*
 * Based on "Paste cURL to Repeater" by August Detlefsen, https://github.com/augustd/burp-suite-paste-curl
 * Changed in 2026 by Tr0j4n1. The changes are listed in README.md.
 * Licensed under the Apache License, Version 2.0, see LICENSE.
 */
package burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.*;
import java.awt.*;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.UnsupportedFlavorException;
import java.awt.event.ActionEvent;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public class MenuItemsProvider implements ContextMenuItemsProvider {

    private static final int MAX_WARNINGS = 8;
    private static final int CLIPBOARD_ATTEMPTS = 6;

    private MontoyaApi api;

    public MenuItemsProvider() {
        //noop
    }

    public MenuItemsProvider(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<Component> menuItemList = new ArrayList<>();

        JMenuItem pasteItem = new JMenuItem("Paste cURL command or URL");
        pasteItem.addActionListener((ActionEvent e) -> paste());

        menuItemList.add(pasteItem);
        return menuItemList;
    }

    private void paste() {
        try {
            String clipboard = getClipboardContent();
            if (clipboard == null) {
                showMessage("Another program is using the clipboard. Please try again.", JOptionPane.ERROR_MESSAGE);
                return;
            }

            PlainUrl url = PlainUrl.find(clipboard);
            CurlParser.CurlRequest curlRequest = url == null ? CurlParser.parse(clipboard) : url.toRequest(browserHeaders(url.isSecure()));

            //open new HTTP request in repeater
            api.repeater().sendToRepeater(toBurpRequest(curlRequest));
            // only log where the request goes: the rest may contain passwords
            api.logging().logToOutput("Opened " + curlRequest.getMethod() + " " + curlRequest.getOrigin() + curlRequest.getPath());

            List<String> warnings = curlRequest.getWarnings().stream().distinct().toList();
            if (!warnings.isEmpty()) showMessage(describe(warnings), JOptionPane.WARNING_MESSAGE);
        } catch (CurlParser.InvalidCommandException e) {
            showMessage(e.getMessage(), JOptionPane.ERROR_MESSAGE);
        } catch (RuntimeException e) {
            api.logging().logToError(e);
            String reason = e.getCause() == null ? "" : " (" + e.getCause().getMessage() + ")";
            showMessage("Burp did not accept the request: " + e.getMessage() + reason, JOptionPane.ERROR_MESSAGE);
        }
    }

    /** The headers that Burp itself gives a request for a URL, which are those of a browser. This sends nothing. */
    static List<String> browserHeaders(boolean secure) {
        return HttpRequest.httpRequestFromUrl((secure ? "https" : "http") + "://example.com/").headers().stream()
                .filter(header -> !header.name().equalsIgnoreCase("Host"))
                .map(header -> header.name() + ": " + header.value())
                .toList();
    }

    static HttpRequest toBurpRequest(CurlParser.CurlRequest curlRequest) {
        HttpService service = HttpService.httpService(curlRequest.getServerHost(), curlRequest.getServerPort(), curlRequest.isSecure());
        // Pass the finished request as bytes: Burp adds browser headers to requests that it creates from a URL, and does
        // not encode non-ASCII characters in strings as UTF-8
        return HttpRequest.httpRequest(service, ByteArray.byteArray(curlRequest.toBytes()));
    }

    static String describe(List<String> warnings) {
        StringBuilder text = new StringBuilder("The request is open in Repeater, but check this first:");
        warnings.stream().limit(MAX_WARNINGS).forEach(warning -> text.append("\n\n- ").append(warning));
        if (warnings.size() > MAX_WARNINGS) text.append("\n\n- and ").append(warnings.size() - MAX_WARNINGS).append(" more");
        return text.toString();
    }

    private void showMessage(String message, int type) {
        JOptionPane.showMessageDialog(api.userInterface().swingUtils().suiteFrame(), messageArea(message),
                BurpExtender.EXTENSION_NAME, type);
    }

    /** A text area wraps long lines and, unlike a label, does not interpret HTML. */
    static JTextArea messageArea(String message) {
        JTextArea area = new JTextArea(message);
        area.setFont(UIManager.getFont("Label.font"));
        area.setEditable(false);
        area.setOpaque(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        // with a given width, the text area calculates the height that it needs
        area.setSize(45 * area.getFontMetrics(area.getFont()).charWidth('m'), Short.MAX_VALUE);
        return area;
    }

    /** Returns the text in the clipboard, "" if it does not hold text, or null if it is not available. */
    public String getClipboardContent() {
        for (int attempt = 1; ; attempt++) {
            try {
                return (String) Toolkit.getDefaultToolkit().getSystemClipboard().getData(DataFlavor.stringFlavor);
            } catch (UnsupportedFlavorException e) {
                return "";
            } catch (IllegalStateException | IOException e) {
                // another application is using the clipboard, usually only for a moment
                if (attempt == CLIPBOARD_ATTEMPTS) {
                    api.logging().logToError(e);
                    return null;
                }
                try {
                    Thread.sleep(50);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return null;
                }
            }
        }
    }

}
