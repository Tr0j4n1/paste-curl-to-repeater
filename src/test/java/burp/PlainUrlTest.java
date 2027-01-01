package burp;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PlainUrlTest {

    private static final List<String> BROWSER = List.of("User-Agent: Mozilla/5.0", "Accept: text/html,*/*;q=0.8", "Connection: close");
    private static final String BROWSER_LINES = "|User-Agent: Mozilla/5.0|Accept: text/html,*/*;q=0.8|Connection: close||";
    private static final String SPACES = "The URL contains spaces, which were encoded. Remove what does not belong to the URL.";
    private static final String JOINED = "The URL was split into several lines, which were joined. Remove what does not belong to the URL.";
    private static final String MORE = "The text contains more than one URL. Only the first was opened.";

    @Test
    public void opensTheRequestOfABrowser() {
        assertEquals("GET /a?b=1 HTTP/1.1|Host: example.com" + BROWSER_LINES, request("https://example.com/a?b=1#top"));
        assertEquals("GET / HTTP/1.1|Host: example.com:8080" + BROWSER_LINES, request("http://example.com:8080"));
        assertEquals("GET /?q HTTP/1.1|Host: example.com" + BROWSER_LINES, request("HTTPS://example.com:443?q"));
        assertEquals("GET / HTTP/1.1|Host: example.com|Authorization: Basic YWRtaW46UEBzcw==" + BROWSER_LINES,
                request("https://admin:P@ss@example.com/#/login"));
    }

    @Test
    public void removesWhatSurroundsTheUrl() {
        for (String text : List.of("%s\r\n", " \t%s \n\n", "\ufeff%s\u200b", "\u00a0%s\u00a0", "\u202a%s\u202c", "%s\0", "\"%s\"", "'%s'\n",
                "`%s`", "<%s>", " < %s > ", "\u201c%s\u201d", "\u2018%s\u2019")) {
            assertEquals("https://example.com:443/a?b=1", opened(String.format(text, "https://example.com/a?b=1")), text);
            assertEquals("https://example.com:443/a?b=1", opened(String.format(text, "example.com/a?b=1")), text);
            assertEquals("[]", warnings(String.format(text, "https://example.com/a?b=1")), text);
        }
        // these are not around the URL
        assertEquals("https://example.com:443/?id=1'", opened("https://example.com/?id=1'"));
        assertEquals("https://example.com:443/a.", opened("https://example.com/a."));
        assertNull(opened("'https://example.com/?id=1' or '1'='1'"));
    }

    @Test
    public void pathAndQueryStayAsTyped() {
        for (String path : List.of("/a/../b/./c//d", "/..\\..\\windows\\win.ini", "/%2e%2e%2f%00%0d%0a%zz%", "/?q=\"><script>alert(1)</script>",
                "/?id=1'--", "/{id}/[1-3]?a[]=\\[x\\]&b={{7*7}}&c=${7*7}", "/a|b^c`d`", "/?", "/?url=https://other.example/?a=1", "/a;b=1/c,d",
                "/?a=1&amp;b=2", "/@user/~x/$x/a:b/*", "/?a=b@c", "/?a\\u0026b")) {
            assertEquals("https://example.com:443" + path, opened("https://example.com" + path));
            assertEquals("[]", warnings("https://example.com" + path));
        }
    }

    @Test
    public void encodesWhatARequestCannotContain() {
        assertEquals("https://example.com:443/caf%C3%A9?q=%E2%82%AC%F0%9F%98%80", opened("https://example.com/caf\u00e9?q=\u20ac\ud83d\ude00"));
        assertEquals("https://example.com:443/a%20b?q=1%20OR%201=1", opened("https://example.com/a b?q=1 OR 1=1"));
        assertEquals("[" + SPACES + "]", warnings("https://example.com/?q=1 OR 1=1"));
        assertEquals("https://example.com:443/a%C2%A0b", opened("https://example.com/a\u00a0b"));
        assertEquals("[" + SPACES + "]", warnings("https://example.com/a\u00a0b"));
    }

    @Test
    public void findsTheServer() {
        assertEquals("http://example.com:80/", opened("http://example.com"));
        assertEquals("https://example.com:8443/", opened("https://example.com:8443/"));
        assertEquals("https://example.com:444/", opened("https://user:pw@example.com:444/"));
        assertEquals("https://example.com:443/?x=a@b/c", opened("https://example.com?x=a@b/c"));
        assertEquals("https://xn--bcher-kva.example:443/", opened("https://b\u00fccher.example/"));
        assertEquals("http://intranet:80/x", opened("http://intranet/x"));
        assertEquals("http://127.1:80/", opened("http://127.1/"));
        assertEquals("http://[::1]:8080/x", opened("http://[::1]:8080/x"));
        assertEquals("GET /x HTTP/1.1|Host: [::1]:8080" + BROWSER_LINES, request("http://[::1]:8080/x"));
    }

    @Test
    public void guessesAMissingScheme() {
        assertEquals("https://example.com:443/", opened("example.com"));
        assertEquals("https://www.EXAMPLE.com:443/a?b=http://other.example/", opened("www.EXAMPLE.com/a?b=http://other.example/"));
        assertEquals("https://my_app.corp.local.:443/?x", opened("my_app.corp.local.?x#y"));
        assertEquals("https://example.com:443/", opened("example.com:443"));
        assertEquals("https://example.com:8443/x", opened("example.com:8443/x"));
        assertEquals("https://10.0.0.5:8443/", opened("10.0.0.5:8443"));
        assertEquals("http://example.com:80/", opened("example.com:80"));
        assertEquals("http://example.com:8080/", opened("example.com:8080"));
        assertEquals("http://10.0.0.5:80/admin", opened("10.0.0.5/admin"));
        assertEquals("http://localhost:80/", opened("localhost"));
        assertEquals("http://localhost:3000/x", opened("localhost:3000/x"));
        assertEquals("http://intranet:8080/", opened("intranet:8080"));
        assertEquals("http://[::1]:8080/", opened("[::1]:8080"));
    }

    @Test
    public void otherTextIsNotAUrl() {
        for (String text : List.of("", " \n", "\"\"", "hello", "hello world", "See https://example.com/", "example.com is down", "https", "https:",
                "GET https://example.com/ HTTP/1.1", "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", "fetch('https://example.com/', {method: 'POST'})",
                "wget https://example.com/", "[link](https://example.com/)", "{\"url\": \"https://example.com/\"}", "//example.com/", "/etc/passwd",
                "user@example.com", "user:pass@example.com", "mailto:user@example.com", "javascript:alert(1)", "C:\\Temp\\a.txt", "C:/Temp/a.txt",
                "12:30", "1.5", "1.2.3", "v1.2.3", "1.2.3.4.5", "27.12.2026", "e.g.", "Hello.", "file.txt:12:34", "foo/bar", "$URL/x", "example.com\nexample.org")) {
            assertNull(opened(text), text);
        }
    }

    @Test
    public void curlCommandsAreNotUrls() {
        for (String text : List.of("curl https://example.com/", "$ curl https://example.com/", "curl.exe example.com", "curl 'https://example.com/' \\\n  -H 'A: b'",
                "curl ^\"https://example.com/^\" ^\r\n  -H ^\"A: b^\"", "\"curl\" https://example.com/", "'curl https://example.com/'", "`curl https://example.com/`",
                "https://example.com/docs\ncurl -X POST https://example.com/api", "example.com: curl https://example.com/")) {
            assertNull(opened(text), text);
        }
        assertEquals("https://curl.se:443/docs/", opened("https://curl.se/docs/"));
        assertEquals("https://example.com:443/?ip=;curl%20http://other.example/", opened("https://example.com/?ip=;curl http://other.example/"));
    }

    @Test
    public void severalLines() {
        String split = "https://example.com/a/long/\r\n  path?a=1\n&b=2\n";
        assertEquals("https://example.com:443/a/long/path?a=1&b=2", opened(split));
        assertEquals("[" + JOINED + "]", warnings(split));
        assertEquals("https://example.com:443/a", opened("https://example.com/a\n\nhttps://example.com/b"));
        assertEquals("[" + MORE + "]", warnings("https://example.com/a\n\nhttps://example.com/b"));
        assertEquals("https://example.com:443/a/b", opened("https://example.com/a\n/b\nhttp://example.com/c\n/d"));
        assertEquals("[" + MORE + ", " + JOINED + "]", warnings("https://example.com/a\n/b\nhttp://example.com/c\n/d"));
        assertNull(opened("https://example.com/login\nUser: admin"));
    }

    @Test
    public void escapedInJson() {
        assertEquals("https://example.com:443/a?b=1&c=%C3%A9", opened("https:\\/\\/example.com\\/a?b=1\\u0026c=\\u00e9"));
        assertEquals("http://example.com:8080/a", opened("\"http:\\/\\/example.com:8080\\/a\""));
    }

    @Test
    public void saysWhatIsWrong() {
        assertEquals("Not an http(s) URL: ftp://example.com/", opened("ftp://example.com/"));
        assertEquals("Not an http(s) URL: ttps://example.com/", opened("ttps://example.com/"));
        assertEquals("The URL has no valid host name: https://", opened("https://"));
        assertEquals("The URL has no valid host name: https://[", opened("https://["));
        assertEquals("The URL has no valid host name: https://example.com [200] [Title]", opened("https://example.com [200] [Title]"));
        assertEquals("The URL has no valid port: https://example.com:99999/", opened("https://example.com:99999/"));
        assertEquals("The URL has no valid port: http://example.com:99999", opened("example.com:99999"));
        assertEquals("The URL has no valid host name: https://" + "\u00e9".repeat(92) + "...", opened("https://" + "\u00e9".repeat(10000)));
        assertEquals("The URL contains a line break or another control character: https://example.com/a High", opened("https://example.com/a\tHigh"));
    }

    @Test
    public void webSocketHasNoHeadersOfAPage() {
        String request = request("wss://example.com/chat");
        assertTrue(request.startsWith("GET /chat HTTP/1.1|Host: example.com|"));
        assertTrue(request.contains("|Upgrade: websocket|"));
        assertTrue(request.endsWith("|Connection: Upgrade||"));
        assertFalse(request.contains("Connection: close"));
    }

    @Test
    public void longTextsAreFast() {
        long start = System.nanoTime();
        for (String text : List.of("a.", "a", "1.", " ", "\n", "\"", "https://", "https://example.com/a\n", "\\/", "%", "\u00e9", "\u200b", "a:", "[", "/")) {
            String lots = text.repeat(200_000 / text.length());
            opened(lots);
            opened("https://example.com/" + lots);
            opened("https://example.com/" + lots + "x");
            opened("example.com/" + lots + " x");
            opened("https:\\/\\/" + lots);
        }
        assertTrue(System.nanoTime() - start < 10_000_000_000L);
    }

    /** The complete request; | stands for a line end. */
    private static String request(String text) {
        try {
            return new String(PlainUrl.find(text).toRequest(BROWSER).toBytes(), StandardCharsets.ISO_8859_1).replace("\r\n", "|");
        } catch (CurlParser.InvalidCommandException e) {
            return e.getMessage();
        }
    }

    /** The server followed by the path in the request, or what is wrong with the URL, or null if the text is not a URL. */
    private static String opened(String text) {
        PlainUrl url = PlainUrl.find(text);
        if (url == null) return null;
        try {
            String origin = url.toRequest(BROWSER).getOrigin();
            String request = request(text);
            return origin + request.substring("GET ".length(), request.indexOf(" HTTP/1.1|"));
        } catch (CurlParser.InvalidCommandException e) {
            return e.getMessage();
        }
    }

    private static String warnings(String text) {
        try {
            return PlainUrl.find(text).toRequest(BROWSER).getWarnings().toString();
        } catch (CurlParser.InvalidCommandException e) {
            return e.getMessage();
        }
    }
}
