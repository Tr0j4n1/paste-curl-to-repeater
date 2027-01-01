package burp;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A URL that was copied without a curl command. It becomes the request that a browser sends to open it. */
final class PlainUrl {

    /** The start of a URL, in JSON also with escaped slashes: https:\/\/ */
    private static final Pattern SCHEME = Pattern.compile("(?i)[a-z][a-z0-9+.-]*:(?://|(\\\\/\\\\/))");
    /** A URL without a scheme: a domain name (group 1), localhost, an IP address or another name with a port (group 2). */
    private static final Pattern WITHOUT_SCHEME = Pattern.compile("(?i)(?:((?:[\\w-]{1,63}\\.){1,126}[a-z][a-z0-9-]*[a-z0-9]\\.?)"
            + "|localhost|(?:\\d{1,3}\\.){3}\\d{1,3}|\\[[0-9a-f:.]+\\]|[a-z][\\w-]*(?=:))(?::(\\d{1,5}))?(?:[/?#]\\S*)?");
    private static final Pattern NOT_ASCII = Pattern.compile("[\\x80-\\xff]");
    private static final String OPENING = "\"'`<\u201c\u2018\u00ab";
    private static final String CLOSING = "\"'`>\u201d\u2019\u00bb";

    private final String url;
    private final List<String> warnings;

    private PlainUrl(String url, List<String> warnings) {
        this.url = url;
        this.warnings = warnings;
    }

    /** Returns the URL if the text is nothing but a URL, or null. */
    static PlainUrl find(String text) {
        String all = withoutQuotes(trim(text));
        if (!hasScheme(all)) {
            Matcher parts = WITHOUT_SCHEME.matcher(all);
            return parts.matches() ? new PlainUrl(guessScheme(parts.group(1), parts.group(2)) + "://" + all, List.of()) : null;
        }

        List<String> lines = all.lines().map(PlainUrl::trim).filter(line -> !line.isEmpty()).toList();
        List<String> warnings = new ArrayList<>();
        if (lines.stream().anyMatch(PlainUrl::hasSpace)) {
            if (lines.size() > 1) return null; // other text, which may contain a curl command
            warnings.add("The URL contains spaces, which were encoded. Remove what does not belong to the URL.");
        }
        StringBuilder url = new StringBuilder(lines.get(0));
        for (String line : lines.subList(1, lines.size())) {
            if (hasScheme(line)) {
                warnings.add("The text contains more than one URL. Only the first was opened.");
                break;
            }
            url.append(line);
        }
        if (url.length() > lines.get(0).length()) {
            warnings.add("The URL was split into several lines, which were joined. Remove what does not belong to the URL.");
        }
        return new PlainUrl(url.toString(), warnings);
    }

    boolean isSecure() {
        return url.regionMatches(true, 0, "https:", 0, 6);
    }

    /**
     * Returns the request for the URL.
     *
     * @param browserHeaders the header lines that a browser sends when it opens a page
     */
    CurlParser.CurlRequest toRequest(List<String> browserHeaders) throws CurlParser.InvalidCommandException {
        String bytes = CommandLine.toBytes(url);
        Matcher scheme = SCHEME.matcher(bytes);
        if (scheme.lookingAt() && scheme.group(1) != null) bytes = CommandLine.unescapeJson(bytes);

        int path = bytes.indexOf("//") + 2;
        while (path < bytes.length() && "/?#".indexOf(bytes.charAt(path)) == -1) path++;
        // curl sends these characters as they are, but browsers encode them, and many servers refuse them otherwise
        String encoded = NOT_ASCII.matcher(bytes.substring(path)).replaceAll(m -> "%" + Integer.toHexString(m.group().charAt(0)).toUpperCase());

        List<String> args = new ArrayList<>(List.of("--globoff", "--url", bytes.substring(0, path) + encoded));
        boolean page = bytes.regionMatches(true, 0, "http", 0, 4); // and not a WebSocket, which needs other headers
        if (page) browserHeaders.forEach(header -> args.addAll(List.of("--header", CommandLine.toBytes(header))));

        CurlParser.CurlRequest request = CurlParser.parse(new CommandLine(args));
        request.getWarnings().addAll(warnings);
        return request;
    }

    private static boolean hasScheme(String text) {
        return SCHEME.matcher(text).lookingAt();
    }

    /** Like Chrome, https for a domain name, but http for other names and IP addresses. A port decides on its own. */
    private static String guessScheme(String domain, String port) {
        return (port == null ? domain != null : port.endsWith("443")) ? "https" : "http";
    }

    /** Removes the quotes or angle brackets around the text, unless they are only a part of it. */
    private static String withoutQuotes(String text) {
        int quote = text.length() < 2 ? -1 : OPENING.indexOf(text.charAt(0));
        boolean quoted = quote != -1 && text.indexOf(CLOSING.charAt(quote), 1) == text.length() - 1;
        return quoted ? trim(text.substring(1, text.length() - 1)) : text;
    }

    /** Removes blanks and invisible characters, such as a byte order mark, from both ends. */
    private static String trim(String text) {
        int start = 0;
        int end = text.length();
        while (start < end && isInvisible(text.charAt(start))) start++;
        while (end > start && isInvisible(text.charAt(end - 1))) end--;
        return text.substring(start, end);
    }

    private static boolean isInvisible(char c) {
        return isSpace(c) || Character.isISOControl(c) || Character.getType(c) == Character.FORMAT;
    }

    private static boolean hasSpace(String text) {
        return text.chars().anyMatch(PlainUrl::isSpace);
    }

    private static boolean isSpace(int c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c);
    }
}
