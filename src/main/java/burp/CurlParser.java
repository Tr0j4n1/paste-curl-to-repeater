/*
 * Based on "Paste cURL to Repeater" by August Detlefsen, https://github.com/augustd/burp-suite-paste-curl
 * Changed in 2026 by Tr0j4n1. The changes are listed in README.md.
 * Licensed under the Apache License, Version 2.0, see LICENSE.
 */
package burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;

import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Turns a curl command into the HTTP request that curl would send.
 * <p>
 * Inside the parser, text is kept as bytes with one char per byte (see {@link CommandLine#toBytes}).
 *
 * @author August Detlefsen
 */
public class CurlParser {

    /** Short options that take a value, either attached (-XPOST) or as the next argument (-X POST). */
    private static final String SHORT_OPTIONS_WITH_VALUE = "AbcCdDeEFHKmoPQrtTuUwxXyYz";

    /**
     * Long options that take a value. Options that don't affect the request are listed too, so that their
     * value (e.g. the proxy address) is not mistaken for the target URL.
     */
    private static final Set<String> LONG_OPTIONS_WITH_VALUE = Set.of(
            "abstract-unix-socket", "alt-svc", "aws-sigv4", "cacert", "capath", "cert", "cert-type", "ciphers",
            "config", "connect-timeout", "connect-to", "continue-at", "cookie", "cookie-jar", "create-file-mode",
            "crlfile", "curves", "data", "data-ascii", "data-binary", "data-raw", "data-urlencode", "delegation",
            "dns-interface", "dns-ipv4-addr", "dns-ipv6-addr", "dns-servers", "doh-url", "dump-header", "ech",
            "egd-file", "engine", "etag-compare", "etag-save", "expect100-timeout", "form", "form-string",
            "ftp-account", "ftp-alternative-to-user", "ftp-method", "ftp-port", "ftp-ssl-ccc-mode",
            "happy-eyeballs-timeout-ms", "haproxy-clientip", "header", "hostpubmd5", "hostpubsha256", "hsts",
            "interface", "ip-tos", "ipfs-gateway", "json", "keepalive-cnt", "keepalive-time", "key", "key-type",
            "knownhosts", "krb", "libcurl", "limit-rate", "local-port", "login-options", "mail-auth", "mail-from", "mail-rcpt",
            "max-filesize", "max-redirs", "max-time", "netrc-file", "noproxy", "oauth2-bearer", "output",
            "output-dir", "parallel-max", "parallel-max-host", "pass", "pinnedpubkey", "preproxy", "proto", "proto-default",
            "proto-redir", "proxy", "proxy-cacert", "proxy-capath", "proxy-cert", "proxy-cert-type",
            "proxy-ciphers", "proxy-crlfile", "proxy-header", "proxy-key", "proxy-key-type", "proxy-pass",
            "proxy-pinnedpubkey", "proxy-service-name", "proxy-tls13-ciphers", "proxy-tlsauthtype",
            "proxy-tlspassword", "proxy-tlsuser", "proxy-user", "proxy1.0", "pubkey", "quote", "random-file",
            "range", "rate", "referer", "request", "request-target", "resolve", "retry", "retry-delay",
            "retry-max-time", "sasl-authzid", "service-name", "sigalgs", "socks4", "socks4a", "socks5", "socks5-gssapi-service",
            "socks5-hostname", "speed-limit", "speed-time", "ssl-sessions", "stderr", "telnet-option", "tftp-blksize", "time-cond",
            "tls-max", "tls13-ciphers", "tlsauthtype", "tlspassword", "tlsuser", "trace", "trace-ascii",
            "trace-config", "unix-socket", "upload-file", "upload-flags", "url", "url-query", "user", "user-agent", "variable",
            "vlan-priority", "write-out");

    private static final String NO_COMMAND = "The clipboard does not contain a curl command. To open a URL, copy only the URL.";

    /** What curl sends if the command does not set a user agent. */
    private static final String USER_AGENT = "curl/8.22.0";

    private static final Pattern URL = Pattern.compile("(?is)(?:([a-z][a-z0-9+.-]*):/{1,3})?([^/?#]*)([^?#]*)(\\?[^#]*)?(?:#.*)?");
    private static final Pattern IPV6_ADDRESS = Pattern.compile("\\[[0-9A-Fa-f:.]+(?:%[^\\]]*)?\\]");
    private static final Pattern HOST_AND_PORT = Pattern.compile("(" + IPV6_ADDRESS + "|[^:]*)(?::(.*))?");
    /** Something that is certainly meant as a URL: with a scheme, a host name with dots (no version number), or a port. */
    private static final Pattern CLEARLY_URL = Pattern.compile(
            "(?is)[a-z][a-z0-9+.-]*://.*|(?!\\d+(?:\\.\\d+){1,2}(?![\\w.:/-]))(?:localhost|\\[[0-9a-f:.%]+\\]|[\\w-]+(?:\\.[\\w-]+){1,126}\\.?|[\\w.-]+:\\d+)(?:[:/?#].*)?");
    /** Burp waits for the result, so do not search for a command in a huge text for longer than this (nanoseconds). */
    private static final long MAX_SEARCH_TIME = 3_000_000_000L;
    /** An emoji that an older version of Chrome copied for cmd.exe, with a ^ before each half. */
    private static final Pattern SPLIT_CHARACTER = Pattern.compile("\\^([\\ud800-\\udbff])\\^([\\udc00-\\udfff])");
    private static final Pattern CHUNK_SIZE = Pattern.compile("[0-9A-Fa-f]+[ \\t]*(?:;[^\\r\\n]*)?\\r\\n");
    private static final Pattern TEXT_TYPE = Pattern.compile("(?i)json|text|xml|urlencoded|javascript|graphql");
    private static final Pattern BOUNDARY = Pattern.compile("(?i);\\s*boundary=(?:\"([^\"]+)\"|([^;\\s]+))");

    /** Says why a text could not be turned into a request. */
    public static class InvalidCommandException extends Exception {
        /** Whether the text does not even seem to be a curl command. */
        private final boolean notCurl;

        InvalidCommandException(String message, boolean notCurl) {
            super(message);
            this.notCurl = notCurl;
        }
    }

    public static CurlRequest parseCurlCommand(String curlCommand) {
        return parseCurlCommand(curlCommand, null);
    }

    /**
     * @return the parsed request, or null if the text is not a curl command for an http(s) URL
     */
    public static CurlRequest parseCurlCommand(String curlCommand, MontoyaApi api) {
        try {
            return parse(curlCommand);
        } catch (InvalidCommandException e) {
            log(e.getMessage(), api);
            return null;
        }
    }

    /** Returns the request that the first curl command in the text makes. */
    public static CurlRequest parse(String text) throws InvalidCommandException {
        String rest = text == null ? "" : CommandLine.toBytes(SPLIT_CHARACTER.matcher(text).replaceAll("^$1$2"));
        CurlRequest first = null;
        InvalidCommandException problem = new InvalidCommandException(NO_COMMAND, true);

        int from = 0;
        CommandLine line;
        long timeout = System.nanoTime() + MAX_SEARCH_TIME;
        while (System.nanoTime() < timeout && (line = CommandLine.find(rest, from)) != null) {
            try {
                CurlRequest request = parse(line);
                if (first != null) {
                    first.warnings.add("The text contains more than one curl command. Only the first was opened.");
                    break;
                }
                first = request;
                rest = line.rest();
                from = 0;
            } catch (InvalidCommandException e) {
                // maybe the word curl in a sentence: look for the next one
                if (problem.notCurl) problem = e;
                from = line.wordEnd;
            }
        }
        if (first == null) throw problem;
        return first;
    }

    /** Returns the request that a command makes. */
    static CurlRequest parse(CommandLine line) throws InvalidCommandException {
        return new Options(line).toRequest();
    }

    /** Whether a word is certainly meant as a URL. */
    static boolean isClearlyUrl(String word) {
        return CLEARLY_URL.matcher(word).matches();
    }

    protected static void log(String toLog, MontoyaApi api) {
        if (api != null) {
            api.logging().logToOutput(toLog);
        } else {
            System.out.println(toLog);
        }
    }

    /** Makes a part of the command short and harmless enough for a message. */
    static String show(String bytes) {
        String text = decode(bytes.substring(0, Math.min(bytes.length(), 400))).replaceAll("[\\p{Cntrl}\\s]+", " ");
        return text.length() > 100 ? text.substring(0, 100) + "..." : text;
    }

    private static String decode(String bytes) {
        return new String(bytes.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
    }

    /**
     * An argument that may be the URL.
     *
     * @param explicit  whether it was given with --url
     * @param afterFlag whether it follows an option without a value, which may be an unknown one that does have a value
     */
    private record Candidate(String text, boolean explicit, boolean afterFlag) {
    }

    /** Collects the curl options that affect the request. */
    private static class Options {
        private final CommandLine line;
        private final List<String> warnings = new ArrayList<>();
        private final List<Candidate> urls = new ArrayList<>();
        /** Header lines given with -H. */
        private final List<String> headers = new ArrayList<>();
        private final List<String> cookies = new ArrayList<>();
        private final MultipartForm form = new MultipartForm(this::file, warnings);
        private String defaultScheme = "http";
        private String method;
        private StringBuilder data;
        private boolean dataRaw;
        private String query;
        private String requestTarget;
        private String upload;
        private String user;
        private String bearer;
        /** What to tell about a login that is not sent with the request, or null. */
        private String otherLogin;
        private String userAgent = USER_AGENT;
        private String referer;
        private String range;
        private boolean json;
        private boolean get;
        private boolean head;
        private boolean globOff;
        private boolean compressed;
        private boolean http10;

        Options(CommandLine line) {
            this.line = line;
            parse(line.args);
            if (line.cutOff) warnings.add("The command seems to be cut off at the end.");
        }

        private void parse(List<String> args) {
            boolean optionsEnded = false;
            boolean flag = false;
            for (int i = 0; i < args.size(); i++) {
                String arg = args.get(i);

                if (optionsEnded || !arg.startsWith("-") || arg.equals("-")) {
                    if (!arg.isBlank()) urls.add(new Candidate(arg, false, flag));
                    flag = false;
                } else if (arg.equals("--")) {
                    optionsEnded = true;
                } else if (arg.equals("--next") || arg.equals("-:")) {
                    if (i + 1 < args.size()) warnings.add("Only the request before --next was opened.");
                    return;
                } else if (arg.startsWith("--")) {
                    String name = arg.substring(2);
                    int equals = name.indexOf('=');
                    if (name.startsWith("expand-")) {
                        name = name.substring(7);
                        warnings.add("Variables from --variable were not filled in: --expand-" + show(name));
                    }
                    if (LONG_OPTIONS_WITH_VALUE.contains(name)) {
                        if (++i < args.size()) option(name, args.get(i));
                        else missingValue(arg);
                        flag = false;
                    } else if (equals != -1 && LONG_OPTIONS_WITH_VALUE.contains(name.substring(0, equals))) {
                        option(name.substring(0, equals), name.substring(equals + 1));
                        flag = false;
                    } else {
                        if (name.startsWith("no-")) flag(name.substring(3), false);
                        else flag(name, true);
                        flag = true;
                    }
                } else {
                    // one or more combined short options, e.g. -sSL or -kXPOST
                    flag = true;
                    for (int j = 1; j < arg.length(); j++) {
                        char c = arg.charAt(j);
                        if (SHORT_OPTIONS_WITH_VALUE.indexOf(c) == -1) {
                            flag(String.valueOf(c), true);
                            continue;
                        }
                        if (j + 1 < arg.length()) option(String.valueOf(c), arg.substring(j + 1));
                        else if (++i < args.size()) option(String.valueOf(c), args.get(i));
                        else missingValue(arg);
                        flag = false;
                        break;
                    }
                }
            }
        }

        private void missingValue(String option) {
            warnings.add("The command seems to be cut off: " + show(option) + " has no value.");
        }

        private void flag(String name, boolean on) {
            switch (name) {
                case "G", "get" -> get = on;
                case "I", "head" -> head = on;
                case "g", "globoff" -> globOff = on;
                case "0", "http1.0" -> http10 = on;
                case "compressed" -> compressed = on;
                case "basic" -> otherLogin = null;
                case "digest", "ntlm", "negotiate", "anyauth" -> otherLogin = "The login was left out, because --" + name
                        + " needs an answer from the server first. Add it to Burp's platform authentication settings.";
                case "n", "netrc", "netrc-optional" -> warnings.add("The login from the .netrc file was left out.");
                default -> { } // does not affect the request
            }
        }

        private void option(String name, String value) {
            switch (name) {
                case "url" -> urls.add(new Candidate(value, true, false));
                case "proto-default" -> defaultScheme = value;
                case "X", "request" -> method = value;
                case "request-target" -> requestTarget = value;
                case "H", "header" -> addHeader(value);
                case "d", "data", "data-ascii" -> addData(value.startsWith("@") ? textFile(value) : value, "&");
                case "data-binary" -> addData(value.startsWith("@") ? file(value.substring(1)) : value, "&");
                case "data-raw" -> {
                    dataRaw = true;
                    addData(value, "&");
                }
                case "data-urlencode" -> addData(urlEncodeData(value), "&");
                case "json" -> {
                    json = true;
                    addData(value.startsWith("@") ? file(value.substring(1)) : value, "");
                }
                case "url-query" -> query = appendQuery(query, value.startsWith("+") ? value.substring(1) : urlEncodeData(value));
                case "F", "form" -> form.add(value);
                case "form-string" -> form.addString(value);
                case "T", "upload-file" -> upload = value;
                case "b", "cookie" -> {
                    if (value.contains("=") && !value.startsWith("@")) cookies.add(value);
                    else if (!value.isEmpty()) warnings.add("Cookies from the file " + show(value) + " were left out.");
                }
                case "u", "user" -> user = value;
                case "oauth2-bearer" -> bearer = value;
                case "A", "user-agent" -> userAgent = value;
                case "e", "referer" -> referer = value.replaceFirst(";auto$", "");
                case "r", "range" -> range = value.matches("\\d+") ? value + "-" : value;
                case "C", "continue-at" -> range = value.matches("\\d+") ? value + "-" : range;
                case "aws-sigv4" -> otherLogin = "The request was not signed, because --aws-sigv4 is not supported.";
                case "E", "cert" -> warnings.add("The client certificate " + show(value)
                        + " is not used. Add it to Burp's client TLS certificates if the server needs it.");
                case "K", "config" -> warnings.add("Options from the file " + show(value) + " were left out.");
                case "resolve", "connect-to" -> warnings.add("--" + name + " " + show(value)
                        + " is not used: the request goes to the usual address of the host. To change that, add a"
                        + " hostname resolution override in Burp's settings.");
                case "unix-socket", "abstract-unix-socket" -> warnings.add("--" + name + " " + show(value)
                        + " is not used: the request goes to the host in the URL.");
                case "z", "time-cond", "etag-compare" -> warnings.add("Left out, because it is not supported: "
                        + (name.equals("z") ? "-z " : "--" + name + " ") + show(value));
                default -> { } // does not affect the request
            }
        }

        private void addHeader(String header) {
            if (header.startsWith("@")) {
                warnings.add("Headers from the file " + show(header.substring(1)) + " were left out.");
            } else if (header.indexOf(':') == -1 && !header.stripTrailing().endsWith(";")) {
                if (!header.isBlank()) warnings.add("Left out, because it is not a valid header: " + show(header));
            } else {
                headers.add(header);
            }
        }

        private void addData(String value, String separator) {
            if (data == null) data = new StringBuilder();
            if (data.length() > 0) data.append(separator);
            data.append(value);
        }

        /**
         * Returns the content to use for a file. Files are not read, as the request may come from an untrusted page:
         * the file name stays in the request to show where the content belongs.
         */
        private String file(String name) {
            if (name.equals("-") && line.stdin != null) return line.stdin;
            warnings.add("The content of " + (name.equals("-") ? "the standard input" : "the file " + show(name))
                    + " is missing: put it in place of @" + show(name) + " in the request.");
            return "@" + name;
        }

        /** Like curl, removes line ends from a file given with -d @name. */
        private String textFile(String value) {
            return file(value.substring(1)).replaceAll("[\\r\\n\\x00]", "");
        }

        /** Handles the "content", "=content", "name=content", "@file" and "name@file" forms of --data-urlencode. */
        private String urlEncodeData(String value) {
            int separator = value.indexOf('=');
            if (separator == -1) separator = value.indexOf('@');
            String prefix = separator > 0 ? value.substring(0, separator) + "=" : "";
            String content = value.substring(separator + 1);
            if (separator != -1 && value.charAt(separator) == '@') {
                content = file(content);
                if (content.equals("@" + value.substring(separator + 1))) return prefix + content;
            }

            StringBuilder encoded = new StringBuilder(prefix);
            for (char c : content.toCharArray()) {
                if (c == ' ') encoded.append('+');
                else if (c < 128 && (Character.isLetterOrDigit(c) || "-._~".indexOf(c) != -1)) encoded.append(c);
                else encoded.append(String.format("%%%02X", (int) c));
            }
            return encoded.toString();
        }

        private static String appendQuery(String query, String addition) {
            return query == null || query.isEmpty() ? addition : query + (query.endsWith("&") ? "" : "&") + addition;
        }

        /** Returns the value of the first header with this name including the colon or semicolon, or null. */
        private String custom(String name) {
            for (String header : headers) {
                if (header.regionMatches(true, 0, name, 0, name.length()) && header.length() > name.length()
                        && ":;".indexOf(header.charAt(name.length())) != -1) return header.substring(name.length());
            }
            return null;
        }

        /** Picks the URL among the arguments that are not options. */
        private String chooseUrl() throws InvalidCommandException {
            int chosen = -1;
            for (int k = 0; k < urls.size() && chosen == -1; k++) {
                Candidate url = urls.get(k);
                if (url.explicit || isClearlyUrl(url.text)) chosen = k;
                // the value of an unknown option may come before the URL, but other words mean that this is a sentence
                else if (!url.afterFlag) break;
            }
            if (chosen == -1 && urls.size() == 1) {
                // a host name without a dot, or something to fill in such as $URL
                String url = urls.get(0).text;
                // a parenthesis after it is an error in every shell, but follows the version in "curl 8.5.0 (x86_64..."
                boolean command = line.startsLine && !url.endsWith(":") && !line.isFollowedBy('(');
                if (command || url.matches("(?s).*[/$<{].*")) chosen = 0;
            }
            if (chosen == -1) {
                boolean notCurl = !urls.isEmpty() || line.args.isEmpty();
                throw new InvalidCommandException(notCurl ? NO_COMMAND : "The curl command has no URL.", notCurl);
            }

            if (chosen + 1 < urls.size()) {
                String others = urls.stream().skip(chosen + 1).map(Candidate::text).collect(Collectors.joining(" "));
                warnings.add("The command has more than one URL. Only the first was opened, without: " + show(others));
            }
            String url = urls.get(chosen).text.trim();
            // unless told otherwise, curl expands [1-3] and {a,b} in URLs, so commands escape these characters
            return globOff ? url : url.replaceAll("\\\\([\\[\\]{}])", "$1");
        }

        CurlRequest toRequest() throws InvalidCommandException {
            String url = chooseUrl();
            if (url.chars().anyMatch(c -> c < ' ' || c == 0x7f)) {
                throw new InvalidCommandException("The URL contains a line break or another control character: " + show(url), false);
            }
            Matcher parts = URL.matcher(url);
            parts.matches(); // any text does

            String scheme = (parts.group(1) != null ? parts.group(1) : defaultScheme).toLowerCase();
            boolean webSocket = scheme.equals("ws") || scheme.equals("wss");
            boolean secure = scheme.equals("https") || scheme.equals("wss");
            if (!webSocket && !secure && !scheme.equals("http")) {
                throw new InvalidCommandException("Not an http(s) URL: " + show(url), false);
            }

            String authority = parts.group(2);
            int at = authority.lastIndexOf('@');
            if (at != -1 && user == null) user = percentDecode(authority.substring(0, at));
            Matcher hostAndPort = HOST_AND_PORT.matcher(authority.substring(at + 1));
            if (!hostAndPort.matches()) throw new InvalidCommandException("The URL has no valid host name: " + show(url), false);
            String host = host(hostAndPort.group(1), url);
            int port = port(hostAndPort.group(2), url);
            int defaultPort = secure ? 443 : 80;

            String path = parts.group(3).isEmpty() ? "/" : parts.group(3).replace(" ", "%20");
            String urlQuery = parts.group(4) == null ? null : parts.group(4).substring(1).replace(" ", "%20");
            // with -G, curl uses the data instead of --url-query
            String addition = get && data != null ? data.toString() : query;
            if (addition != null && !addition.isEmpty()) urlQuery = appendQuery(urlQuery, encodeControls(addition));

            String body = null;
            String contentType = null;
            if (!form.isEmpty()) {
                String custom = custom("Content-Type");
                contentType = custom == null || custom.substring(1).isBlank() ? "multipart/form-data" : custom.substring(1).trim();
                Matcher given = BOUNDARY.matcher(contentType);
                boolean hasBoundary = given.find();
                String boundary = !hasBoundary ? "-".repeat(24) + randomText(22) : given.group(given.group(1) != null ? 1 : 2);
                body = form.encode(contentType, boundary);
                if (!hasBoundary) contentType += "; boundary=" + boundary;
            } else if (data != null && !get) {
                body = textFromBrowser(data.toString());
                if (custom("Content-Type") == null && !json) contentType = "application/x-www-form-urlencoded";
            } else if (upload != null) {
                boolean stdin = upload.equals("-") || upload.equals(".");
                if (!stdin && path.endsWith("/") && urlQuery == null) {
                    String name = upload.substring(1 + Math.max(upload.lastIndexOf('/'), upload.lastIndexOf('\\')));
                    path += urlEncodeData("=" + name).replace("+", "%20");
                }
                body = file(stdin ? "-" : upload);
            }

            if (json) {
                if (custom("Content-Type") == null) headers.add("Content-Type: application/json");
                if (custom("Accept") == null) headers.add("Accept: application/json");
            }

            RequestHead request = new RequestHead();
            String customHost = custom("Host");
            if (customHost == null) request.addDefault("Host: " + host.replaceFirst("%[^\\]]*", "") + (port == -1 || port == defaultPort ? "" : ":" + port));
            else if (!customHost.equals(":")) request.add("Host:" + customHost.substring(1));

            if (custom("Authorization") == null) {
                if (bearer != null) {
                    request.add("Authorization: Bearer " + bearer);
                } else if (user != null && otherLogin != null) {
                    warnings.add(otherLogin);
                } else if (user != null && !user.isEmpty()) {
                    String credentials = user.contains(":") ? user : user + ":";
                    request.add("Authorization: Basic "
                            + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.ISO_8859_1)));
                }
            }
            if (range != null && custom("Range") == null) request.add("Range: bytes=" + range);
            if (custom("User-Agent") == null && !userAgent.isEmpty()) {
                if (userAgent.equals(USER_AGENT)) request.addDefault("User-Agent: " + userAgent);
                else request.add("User-Agent: " + userAgent);
            }
            if (custom("Accept") == null) request.addDefault("Accept: */*");
            if (compressed && custom("Accept-Encoding") == null) request.add("Accept-Encoding: deflate, gzip, br, zstd");
            if (referer != null && !referer.isEmpty() && custom("Referer") == null) request.add("Referer: " + referer);
            if (webSocket) {
                if (custom("Upgrade") == null) request.add("Upgrade: websocket");
                if (custom("Sec-WebSocket-Version") == null) request.add("Sec-WebSocket-Version: 13");
                if (custom("Sec-WebSocket-Key") == null) request.add("Sec-WebSocket-Key: "
                        + Base64.getEncoder().encodeToString(randomText(16).getBytes(StandardCharsets.ISO_8859_1)));
            }
            if (!cookies.isEmpty() && custom("Cookie") == null) request.add("Cookie: " + joinCookies());

            List<String> connection = new ArrayList<>();
            for (String header : headers) {
                String line = header;
                int colon = header.indexOf(':');
                if (colon == -1) line = header.stripTrailing().replaceFirst(";$", ":"); // "Name;" sends an empty header
                else if (colon == 0 || header.substring(colon + 1).split("[\\r\\n]", 2)[0].isBlank()) continue; // "Name:" sends none
                String name = line.substring(0, line.indexOf(':')).trim().toLowerCase();

                if (name.equals("connection")) connection.add(line);
                else if (!name.equals("host") && !(name.equals("content-type") && !form.isEmpty())) request.add(line);
            }

            if (body != null) {
                String encoding = custom("Transfer-Encoding");
                // curl only looks at the first line, also if the header contains line breaks
                if (encoding != null && encoding.split("[\\r\\n]", 2)[0].toLowerCase().contains("chunked")) {
                    // curl does this itself, but would break a body that is already in chunks
                    if (!CHUNK_SIZE.matcher(body).lookingAt()) {
                        body = (body.isEmpty() ? "" : Integer.toHexString(body.length()) + "\r\n" + body + "\r\n") + "0\r\n\r\n";
                    }
                } else if (custom("Content-Length") == null) {
                    request.addDefault("Content-Length: " + body.length());
                }
                if (contentType != null) request.add("Content-Type: " + contentType);
            }

            if (webSocket && connection.stream().noneMatch(line -> line.toLowerCase().contains("upgrade"))) {
                request.add("Connection: Upgrade");
            }
            for (int k = 0; k < connection.size(); k++) {
                String line = connection.get(k);
                request.add(k > 0 ? line : "Connection: " + line.substring(line.indexOf(':') + 1).trim());
            }

            String requestMethod = method;
            if (requestMethod == null || requestMethod.isEmpty()) {
                if (head) requestMethod = "HEAD";
                else if (upload != null && data == null && form.isEmpty()) requestMethod = "PUT";
                else requestMethod = body != null ? "POST" : "GET";
            }
            String target = requestTarget != null ? requestTarget : path + (urlQuery == null ? "" : "?" + urlQuery);
            return new CurlRequest(requestMethod + " " + target + (http10 ? " HTTP/1.0" : " HTTP/1.1"), requestMethod,
                    secure ? "https" : "http", host, path, urlQuery, port, request, body == null ? "" : body, warnings);
        }

        /**
         * Firefox and Safari copy \u00e9 in a body as \xe9, from which curl makes a single byte, although the page sent
         * UTF-8. This undoes that, except in a body that may be binary, where \xe9 does mean the byte.
         */
        private String textFromBrowser(String body) {
            String agent = custom("User-Agent");
            String type = custom("Content-Type");
            boolean copied = dataRaw && agent != null && (agent.contains("Firefox/") || agent.contains("Safari/") && !agent.contains("Chrome/"));
            boolean isUtf8 = CommandLine.toBytes(decode(body)).equals(body);
            if (!copied || isUtf8 || type == null || !TEXT_TYPE.matcher(type).find()) return body;

            String text = new Options(line.withHexCharacters()).data.toString();
            if (!text.equals(body)) warnings.add("Firefox and Safari copy \u00e9 as \\xe9, which curl sends as a single byte."
                    + " The body was changed to UTF-8, as the page most likely sent it.");
            return text;
        }

        private String joinCookies() {
            StringBuilder joined = new StringBuilder(cookies.get(0));
            for (String cookie : cookies.subList(1, cookies.size())) {
                joined.append(cookie.startsWith(" ") || cookie.startsWith("\t") ? ";" : "; ").append(cookie);
            }
            return joined.toString();
        }

        private static String host(String host, String url) throws InvalidCommandException {
            boolean address = IPV6_ADDRESS.matcher(host).matches();
            String name = address ? host : percentDecode(host);
            if (name.chars().anyMatch(c -> c > 126)) {
                String text = decode(name);
                try {
                    // these characters are changed by the older rules that Java implements, which gives another host
                    name = text.matches(".*[\u00df\u03c2\u200c\u200d].*") ? "" : IDN.toASCII(text);
                } catch (RuntimeException e) { // also if the text is much too long
                    name = "";
                }
            }
            // the characters that curl does not accept in a host name
            if (name.isEmpty() || !address && name.matches("(?s).*[\\s/:#?!@{}\\[\\]\\\\$'\"^`*<>=;,+&()%\\x00-\\x1f].*")) {
                throw new InvalidCommandException("The URL has no valid host name: " + show(url), false);
            }
            return name;
        }

        private static int port(String port, String url) throws InvalidCommandException {
            if (port == null || port.isEmpty()) return -1;
            if (port.matches("0*\\d{1,5}") && Integer.parseInt(port) <= 65535) return Integer.parseInt(port);
            throw new InvalidCommandException("The URL has no valid port: " + show(url), false);
        }

        private static String percentDecode(String s) {
            Matcher escape = Pattern.compile("%([0-9A-Fa-f]{2})").matcher(s);
            return escape.replaceAll(m -> Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(m.group(1), 16))));
        }

        private static String encodeControls(String s) {
            return Pattern.compile("[\\x00-\\x20\\x7f]").matcher(s).replaceAll(m -> String.format("%%%02X", (int) m.group().charAt(0)));
        }

        private static String randomText(int length) {
            String characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            StringBuilder text = new StringBuilder();
            new SecureRandom().ints(length, 0, characters.length()).forEach(k -> text.append(characters.charAt(k)));
            return text.toString();
        }
    }

    /** The header lines of a request, in the order curl sends them. */
    private static class RequestHead {
        private final List<String> lines = new ArrayList<>();
        private final List<HttpHeader> headers = new ArrayList<>();

        /** Adds a header that the command asks for. */
        void add(String line) {
            int colon = line.indexOf(':');
            lines.add(line);
            headers.add(new HttpHeaderImpl(decode(line.substring(0, colon).trim()), decode(line.substring(colon + 1).trim())));
        }

        /** Adds a header that curl sends with every request. */
        void addDefault(String line) {
            lines.add(line);
        }
    }

    static class CurlRequest {
        private final String requestLine;
        private final String method;
        private final String protocol;
        private final String host;
        private final String path;
        private final String query;
        private final int port;
        private final RequestHead head;
        private final String body;
        private final List<String> warnings;

        CurlRequest(String requestLine, String method, String protocol, String host, String path, String query, int port,
                RequestHead head, String body, List<String> warnings) {
            this.requestLine = requestLine;
            this.method = method;
            this.protocol = protocol;
            this.host = host;
            this.path = path;
            this.query = query;
            this.port = port;
            this.head = head;
            this.body = body;
            this.warnings = warnings;
        }

        /** The complete request, byte for byte as curl sends it over HTTP/1. */
        public byte[] toBytes() {
            StringBuilder request = new StringBuilder(requestLine).append("\r\n");
            for (String line : head.lines) request.append(line).append("\r\n");
            return request.append("\r\n").append(body).toString().getBytes(StandardCharsets.ISO_8859_1);
        }

        public boolean isSecure() {
            return protocol.equals("https");
        }

        /** The host as Burp expects it: an IPv6 address without the brackets that it has in a URL. */
        public String getServerHost() {
            return host.startsWith("[") ? host.substring(1, host.length() - 1).replaceFirst("%25(?=.)", "%") : host;
        }

        /** The port in the URL, or the usual one of the protocol. */
        public int getServerPort() {
            return port != -1 ? port : isSecure() ? 443 : 80;
        }

        /** Protocol, host and port of the server. */
        public String getOrigin() {
            return protocol + "://" + host + ":" + getServerPort();
        }

        /** What is missing from the request or different from what the command does. */
        public List<String> getWarnings() {
            return warnings;
        }

        public String getBaseUrl() {
            int defaultPort = isSecure() ? 443 : 80;
            return protocol + "://" + host + (port != -1 && port != defaultPort ? ":" + port : "") + getPath()
                    + (query != null && !query.isEmpty() ? "?" + getQuery() : "");
        }

        public String getMethod() {
            return decode(method);
        }

        public String getProtocol() {
            return protocol;
        }

        public String getHost() {
            return host;
        }

        public String getPath() {
            return decode(path);
        }

        public String getQuery() {
            return query == null ? null : decode(query);
        }

        /** The port in the URL, or -1. */
        public Integer getPort() {
            return port;
        }

        /** The headers that the command asks for, without those that curl always sends. */
        public List<HttpHeader> getHeaders() {
            return head.headers;
        }

        public String getBody() {
            return decode(body);
        }
    }
}
