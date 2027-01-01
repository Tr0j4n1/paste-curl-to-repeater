/*
 * Based on "Paste cURL to Repeater" by August Detlefsen, https://github.com/augustd/burp-suite-paste-curl
 * Changed in 2026 by Tr0j4n1. The changes are listed in README.md.
 * Licensed under the Apache License, Version 2.0, see LICENSE.
 */
package burp;

import burp.api.montoya.http.message.HttpHeader;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class CurlParserTest {

    @Test
    public void parseLocalhost() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl http://localhost:8000");

        assertNotNull(request);
        assertEquals("http", request.getProtocol());
        assertEquals("localhost", request.getHost());
        assertEquals("/", request.getPath());
        assertEquals(8000, request.getPort());

        assertEquals("http://localhost:8000/", request.getBaseUrl());
    }

    @Test
    public void parseQuoted() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl 'https://company.co/api/whoami' -H 'Authorization: Bearer XXX'");

        assertNotNull(request);
        assertEquals("https", request.getProtocol());
        assertEquals("company.co", request.getHost());
        assertEquals("/api/whoami", request.getPath());

        assertEquals("https://company.co/api/whoami", request.getBaseUrl());

        // Test headers
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(1, headers.size());

        HttpHeader header = headers.get(0);
        assertEquals("Authorization", header.name());
        assertEquals("Bearer XXX", header.value());
    }

    @Test
    public void parseDoubleQuoted() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl \"https://company.co/api/whoami\" -H \"Authorization: Bearer XXX\"");

        assertNotNull(request);
        assertEquals("https", request.getProtocol());
        assertEquals("company.co", request.getHost());
        assertEquals("/api/whoami", request.getPath());

        assertEquals("https://company.co/api/whoami", request.getBaseUrl());

        // Test headers
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(1, headers.size());

        HttpHeader header = headers.get(0);
        assertEquals("Authorization", header.name());
        assertEquals("Bearer XXX", header.value());
    }

    @Test
    public void parseUnQuoted() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl https://company.co/api/whoami -H 'Authorization: Bearer XXX'");

        assertNotNull(request);
        assertEquals("https", request.getProtocol());
        assertEquals("company.co", request.getHost());
        assertEquals("/api/whoami", request.getPath());

        assertEquals("https://company.co/api/whoami", request.getBaseUrl());

        // Test headers
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(1, headers.size());

        HttpHeader header = headers.get(0);
        assertEquals("Authorization", header.name());
        assertEquals("Bearer XXX", header.value());
    }

    @Test
    public void parseMultiHeader() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl https://company.co/api/endpoint -H 'Authorization: Bearer XXX' -H 'content-type: application/json' -H 'accept: application/json, text/plain, */*' ");

        assertEquals("https://company.co/api/endpoint", request.getBaseUrl());

        // Test headers
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(3, headers.size());

        HttpHeader header0 = headers.get(0);
        assertEquals("Authorization", header0.name());
        assertEquals("Bearer XXX", header0.value());

        HttpHeader header1 = headers.get(1);
        assertEquals("content-type", header1.name());
        assertEquals("application/json", header1.value());

        HttpHeader header2 = headers.get(2);
        assertEquals("accept", header2.name());
        assertEquals("application/json, text/plain, */*", header2.value());
    }

    @Test
    public void parseImplicitPost() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl 'https://example.com/api/endpoint' -H 'Content-Type: application/json' --data-raw '{\"key\": \"value\"}'");

        assertNotNull(request);
        assertEquals("POST", request.getMethod());
        assertEquals("https", request.getProtocol());
        assertEquals("example.com", request.getHost());
        assertEquals("/api/endpoint", request.getPath());

        assertEquals("https://example.com/api/endpoint", request.getBaseUrl());

        // Test headers
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(1, headers.size());

        HttpHeader header = headers.get(0);
        assertEquals("Content-Type", header.name());
        assertEquals("application/json", header.value());

        //test body
        assertEquals("{\"key\": \"value\"}", request.getBody());
    }

    @Test
    public void parseDoubleQuotedJson() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl 'https://example.com/api/endpoint' -H 'Content-Type: application/json' -d \"{'key': 'value'}\"");

        assertNotNull(request);
        assertEquals("POST", request.getMethod());
        assertEquals("https", request.getProtocol());
        assertEquals("example.com", request.getHost());
        assertEquals("/api/endpoint", request.getPath());

        assertEquals("https://example.com/api/endpoint", request.getBaseUrl());

        // Test headers
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(1, headers.size());

        HttpHeader header = headers.get(0);
        assertEquals("Content-Type", header.name());
        assertEquals("application/json", header.value());

        //test body
        assertEquals("{'key': 'value'}", request.getBody());
    }

    @Test
    public void parseExplicitPut() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl -X PUT 'https://example.com/api/endpoint' -H 'Content-Type: application/json' --data-raw '{\"key\": \"value\"}'");

        assertNotNull(request);
        assertEquals("PUT", request.getMethod());
        assertEquals("https", request.getProtocol());
        assertEquals("example.com", request.getHost());
        assertEquals("/api/endpoint", request.getPath());

        assertEquals("https://example.com/api/endpoint", request.getBaseUrl());

        // Test headers
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(1, headers.size());

        HttpHeader header = headers.get(0);
        assertEquals("Content-Type", header.name());
        assertEquals("application/json", header.value());

        //test body
        assertEquals("{\"key\": \"value\"}", request.getBody());

    }

    @Test
    public void parseExplicitGet() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl -X \"GET\" \"https://api.sendgrid.com/v3/templates\" -H \"Authorization: Bearer Your.API.Key-HERE\" -H \"Content-Type: application/json\"");

        assertNotNull(request);
        assertEquals("GET", request.getMethod());
        assertEquals("https", request.getProtocol());
        assertEquals("api.sendgrid.com", request.getHost());
        assertEquals("/v3/templates", request.getPath());

        assertEquals("https://api.sendgrid.com/v3/templates", request.getBaseUrl());

        // Test headers
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(2, headers.size());

        HttpHeader header0 = headers.get(0);
        assertEquals("Authorization", header0.name());
        assertEquals("Bearer Your.API.Key-HERE", header0.value());

        HttpHeader header1 = headers.get(1);
        assertEquals("Content-Type", header1.name());
        assertEquals("application/json", header1.value());
    }

    @Test
    public void parseGithubMultiline() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl -L \\\n" +
                "  -H \"Accept: application/vnd.github+json\" \\\n" +
                "  -H \"Authorization: Bearer <YOUR-TOKEN>\" \\\n" +
                "  -H \"X-GitHub-Api-Version: 2022-11-28\" \\\n" +
                "  https://api.github.com/repos/OWNER/REPO/contents/PATH");

        assertNotNull(request);
        assertEquals("GET", request.getMethod());
        assertEquals("https", request.getProtocol());
        assertEquals("api.github.com", request.getHost());
        assertEquals("/repos/OWNER/REPO/contents/PATH", request.getPath());

        assertEquals("https://api.github.com/repos/OWNER/REPO/contents/PATH", request.getBaseUrl());

        // Test headers
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(3, headers.size());

        HttpHeader header0 = headers.get(0);
        assertEquals("Accept", header0.name());
        assertEquals("application/vnd.github+json", header0.value());

        HttpHeader header1 = headers.get(1);
        assertEquals("Authorization", header1.name());
        assertEquals("Bearer <YOUR-TOKEN>", header1.value());

        HttpHeader header2 = headers.get(2);
        assertEquals("X-GitHub-Api-Version", header2.name());
        assertEquals("2022-11-28", header2.value());
    }

    @Test
    public void parseAmplitudeMultiline() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("""
    curl --location --request POST 'https://api.amplitude.com/2/httpapi' \\
    --header 'Content-Type: application/json' \\
    --data-raw '{
        "api_key": "YOUR_API_KEY",
        "events": [
            {
                "user_id": "12345",
                "event_type": "watch_tutorial",
                "user_properties": {
                    "Cohort": "Test A"
                },
                "country": "United States",
                "ip": "127.0.0.1",
                "time": 1396381378123
            }
        ]
    }'
    """);

        assertNotNull(request);
        assertEquals("POST", request.getMethod());
        assertEquals("https", request.getProtocol());
        assertEquals("api.amplitude.com", request.getHost());
        assertEquals("/2/httpapi", request.getPath());

        assertEquals("https://api.amplitude.com/2/httpapi", request.getBaseUrl());

        // Test headers
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(1, headers.size());

        HttpHeader header0 = headers.get(0);
        assertEquals("Content-Type", header0.name());
        assertEquals("application/json", header0.value());
    }

    @Test
    public void parseGetWithQuery() {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand("curl --location -g --request POST 'https://api.company.com/v1/api?parameter=value&api_key=123456789'");

        assertNotNull(request);
        assertEquals("POST", request.getMethod());
        assertEquals("https", request.getProtocol());
        assertEquals("api.company.com", request.getHost());
        assertEquals("/v1/api", request.getPath());
        assertEquals("parameter=value&api_key=123456789", request.getQuery());

        assertEquals("https://api.company.com/v1/api?parameter=value&api_key=123456789", request.getBaseUrl());
    }

    private static CurlParser.CurlRequest parse(String command) {
        CurlParser.CurlRequest request = CurlParser.parseCurlCommand(command);
        assertNotNull(request);
        return request;
    }

    private static String header(CurlParser.CurlRequest request, String name) {
        return request.getHeaders().stream()
                .filter(h -> h.name().equalsIgnoreCase(name))
                .map(HttpHeader::value)
                .findFirst().orElse(null);
    }

    @Test
    public void headerValueKeepsEmbeddedQuotes() {
        CurlParser.CurlRequest request = parse("curl 'https://example.com/' -H 'sec-ch-ua: \"Chromium\";v=\"120\"' -H \"X-Name: O'Brien\"");
        assertEquals("\"Chromium\";v=\"120\"", header(request, "sec-ch-ua"));
        assertEquals("O'Brien", header(request, "X-Name"));
    }

    @Test
    public void urlInHeaderOrProxyIsNotTheTarget() {
        assertEquals("https://target.com/a", parse("curl -H 'Referer: https://other.com/' https://target.com/a").getBaseUrl());
        assertEquals("https://target.com/a", parse("curl -x http://127.0.0.1:8080 https://target.com/a").getBaseUrl());
        assertEquals("https://target.com/a", parse("curl --proxy http://127.0.0.1:8080 -o out.txt --url https://target.com/a").getBaseUrl());
    }

    @Test
    public void unquotedUrlEndsAtAnyWhitespace() {
        assertEquals("https://example.com/a", parse("curl https://example.com/a\n").getBaseUrl());
        assertEquals("https://example.com/a", parse("curl https://example.com/a\\\n -H 'A: b'").getBaseUrl());
        assertEquals("https://example.com/a", parse("curl https://example.com/a \\\r\n -H 'A: b'").getBaseUrl());
    }

    @Test
    public void urlWithoutSchemeDefaultsToHttp() {
        assertEquals("http://localhost:8080/api", parse("curl localhost:8080/api").getBaseUrl());
        assertEquals("http://example.com/?u=http://x.com", parse("curl 'example.com/?u=http://x.com'").getBaseUrl());
    }

    @Test
    public void portIsOnlyOmittedWhenDefaultForScheme() {
        assertEquals("http://example.com:443/", parse("curl http://example.com:443/").getBaseUrl());
        assertEquals("https://example.com:80/", parse("curl https://example.com:80/").getBaseUrl());
        assertEquals("https://example.com/", parse("curl https://example.com:443/").getBaseUrl());
    }

    @Test
    public void methodForms() {
        assertEquals("DELETE", parse("curl -XDELETE https://example.com/").getMethod());
        assertEquals("PATCH", parse("curl -X 'PATCH' https://example.com/").getMethod());
        assertEquals("POST", parse("curl -skX POST https://example.com/").getMethod());
        assertEquals("GET", parse("curl -X GET https://example.com/ -d 'a=1'").getMethod());
        assertEquals("HEAD", parse("curl -I https://example.com/").getMethod());
        assertEquals("POST", parse("curl https://example.com/ -d 'use -X DELETE here'").getMethod());
    }

    @Test
    public void dataForms() {
        assertEquals("a=1", parse("curl https://example.com/ --data 'a=1'").getBody());
        assertEquals("a=1", parse("curl https://example.com/ --data-binary 'a=1'").getBody());
        assertEquals("a=1", parse("curl https://example.com/ -d a=1").getBody());
        assertEquals("a=1", parse("curl https://example.com/ -d'a=1'").getBody());
        assertEquals("a=1&b=2", parse("curl https://example.com/ -d a=1 -d b=2").getBody());
        assertEquals("q=a+b%26c", parse("curl https://example.com/ --data-urlencode 'q=a b&c'").getBody());
        assertEquals("POST", parse("curl https://example.com/ --data a=1").getMethod());
    }

    @Test
    public void bodyEscapes() {
        assertEquals("{\"a\":\"b\"}", parse("curl https://example.com/ -d \"{\\\"a\\\":\\\"b\\\"}\"").getBody());
        assertEquals("it's", parse("curl https://example.com/ -d 'it'\\''s'").getBody());
        // Chrome's "Copy as cURL (bash)" emits $'...' when the body holds ' or !
        assertEquals("{\"a\":\"it's!\\n\"}\r\n\u00e9", parse("curl https://example.com/ --data-raw $'{\"a\":\"it\\'s\\u0021\\\\n\"}\\r\\n\\u00e9'").getBody());
        assertEquals("\u00e9", parse("curl https://example.com/ --data-raw $'\\xc3\\xa9'").getBody());
    }

    @Test
    public void windowsCmdFormat() {
        CurlParser.CurlRequest request = parse("curl ^\"https://example.com/a?x=1^&y=2^\" ^\r\n"
                + "  -H ^\"sec-ch-ua: ^\\^\"Chromium^\\^\"^\" ^\r\n"
                + "  --data-raw ^\"^{^\\^\"a^\\^\":^\\^\"b^\\^\"^}^\"");
        assertEquals("https://example.com/a?x=1&y=2", request.getBaseUrl());
        assertEquals("\"Chromium\"", header(request, "sec-ch-ua"));
        assertEquals("{\"a\":\"b\"}", request.getBody());

        request = parse("curl \"https://example.com/a\" ^\r\n  -H \"A: b^c\"");
        assertEquals("https://example.com/a", request.getBaseUrl());
        assertEquals("b^c", header(request, "A"));
    }

    @Test
    public void contentTypeDefaultsLikeCurl() {
        assertEquals("application/x-www-form-urlencoded", header(parse("curl https://example.com/ -d a=1"), "Content-Type"));
        assertNull(header(parse("curl https://example.com/ -d a=1 -H 'Content-Type:'"), "Content-Type"));
        assertNull(header(parse("curl https://example.com/"), "Content-Type"));

        CurlParser.CurlRequest json = parse("curl https://example.com/ --json '{}'");
        assertEquals("POST", json.getMethod());
        assertEquals("{}", json.getBody());
        assertEquals("application/json", header(json, "Content-Type"));
        assertEquals("application/json", header(json, "Accept"));
    }

    @Test
    public void optionsThatBecomeHeaders() {
        CurlParser.CurlRequest request = parse("curl -u user:pass -b 'a=1; b=2' -A 'My Agent' -e https://ref.com/ https://example.com/");
        assertEquals("https://example.com/", request.getBaseUrl());
        assertEquals("Basic dXNlcjpwYXNz", header(request, "Authorization"));
        assertEquals("a=1; b=2", header(request, "Cookie"));
        assertEquals("My Agent", header(request, "User-Agent"));
        assertEquals("https://ref.com/", header(request, "Referer"));

        assertEquals("Basic dXNlcjpwQHNz", header(parse("curl https://user:p%40ss@example.com/"), "Authorization"));
        assertEquals("Token t", header(parse("curl -u a:b -H 'Authorization: Token t' https://example.com/"), "Authorization"));
    }

    @Test
    public void headerEdgeCases() {
        CurlParser.CurlRequest request = parse("curl https://example.com/ -H 'X-Empty;' -H 'Accept:' -H ':authority: example.com' -H 'X-A: 1' -H 'X-A: 2'");
        List<HttpHeader> headers = request.getHeaders();
        assertEquals(3, headers.size());
        assertEquals("X-Empty", headers.get(0).name());
        assertEquals("", headers.get(0).value());
        assertEquals("1", headers.get(1).value());
        assertEquals("2", headers.get(2).value());
    }

    @Test
    public void getFlagMovesDataToQuery() {
        CurlParser.CurlRequest request = parse("curl -G 'https://example.com/s?x=0' -d a=1 --data-urlencode 'b=c d'");
        assertEquals("GET", request.getMethod());
        assertEquals("https://example.com/s?x=0&a=1&b=c+d", request.getBaseUrl());
        assertEquals("", request.getBody());
        assertNull(header(request, "Content-Type"));
    }

    @Test
    public void stopsAtEndOfCurlCommand() {
        CurlParser.CurlRequest request = parse("curl -s https://example.com/ | tool -X PUT -d foo");
        assertEquals("GET", request.getMethod());
        assertEquals("", request.getBody());
        assertEquals("https://example.com/?a=1&b=2", parse("curl https://example.com/?a=1&b=2").getBaseUrl());
    }

    @Test
    public void invalidInputReturnsNull() {
        assertNull(CurlParser.parseCurlCommand(null));
        assertNull(CurlParser.parseCurlCommand(""));
        assertNull(CurlParser.parseCurlCommand("some copied text"));
        assertNull(CurlParser.parseCurlCommand("curl -X POST"));
        assertNull(CurlParser.parseCurlCommand("curl ftp://example.com/file"));
        assertNull(CurlParser.parseCurlCommand("curl http://example.com:notaport/"));
    }

    // ---- the complete request

    @Test
    public void requestIsWhatCurlSends() {
        assertRequest("GET /a?b=1 HTTP/1.1|Host: example.com|User-Agent: curl/8.22.0|Accept: */*||",
                "curl 'https://example.com/a?b=1#top'");
        assertRequest("PUT /a HTTP/1.1|Host: example.com:8443|Authorization: Basic dTpw|User-Agent: x|Accept: */*|Referer: r"
                        + "|Cookie: c=1; d=2|X-B: 2|x-a:1|Content-Length: 4|Content-Type: application/x-www-form-urlencoded||\u00c3\u00a9=1",
                "curl -X PUT -H 'X-B: 2' -H 'x-a:1' -d '\u00e9=1' -b c=1 -b d=2 -e r -A x -u u:p https://example.com:8443/a");
        assertEquals("https://example.com:8443", parse("curl https://example.com:8443/a").getOrigin());
        assertEquals("https://example.com:443", parse("curl https://example.com/a").getOrigin());
        assertEquals("http://localhost:80", parse("curl localhost/a").getOrigin());
    }

    @Test
    public void headersAreSentAsGiven() {
        assertRequest("GET / HTTP/1.1|Host: other.example|Accept:   a  b |x-lower:1|X-Empty:|X-Twice: 1|X-Twice: 2|Connection: close||",
                "curl https://example.com -H 'Connection: close' -H 'Host: other.example' -H 'User-Agent:' -H 'Accept:   a  b ' "
                        + "-H 'x-lower:1' -H 'X-Empty;' -H 'X-Twice: 1' -H 'X-Twice: 2'");
        assertRequest("GET / HTTP/1.1|User-Agent: curl/8.22.0|Accept: */*||", "curl https://example.com -H 'Host:'");
    }

    @Test
    public void bytesInBodyAreKept() {
        byte[] request = parse("curl https://example.com/ --data-binary $'\\xac\\xed\\x00\\x05\\xff'").toBytes();
        byte[] body = Arrays.copyOfRange(request, request.length - 5, request.length);
        assertEquals("[-84, -19, 0, 5, -1]", Arrays.toString(body));
        assertEquals("a\r\nb", parse("curl https://example.com/ -d 'a\r\nb'").getBody());
        assertEquals("\ud83d\ude00", parse("curl https://example.com/ -d $'\\ud83d\\ude00'").getBody());
    }

    @Test
    public void multipartForm() {
        assertRequest("POST / HTTP/1.1|Host: example.com|User-Agent: curl/8.22.0|Accept: */*|Content-Length: 315"
                        + "|Content-Type: multipart/form-data; boundary=XX||--XX|Content-Disposition: form-data; name=\"a\"||1 ; 2|"
                        + "--XX|Content-Disposition: form-data; name=\"f\"; filename=\"x.php\"|Content-Type: image/png||@pic.png|"
                        + "--XX|Content-Disposition: form-data; name=\"s\"||@x;type=y|"
                        + "--XX|Content-Disposition: form-data; name=\"j\"|Content-Type: application/json||{}|--XX--|",
                "curl https://example.com -H 'Content-Type: multipart/form-data; boundary=XX' -F 'a=\"1 ; 2\"' "
                        + "-F 'f=@pic.png;filename=x.php' --form-string 's=@x;type=y' -F 'j={};type=application/json'");

        CurlParser.CurlRequest request = parse("curl https://example.com -F a=b");
        assertEquals("POST", request.getMethod());
        String boundary = header(request, "Content-Type").replace("multipart/form-data; boundary=", "");
        assertEquals("--" + boundary + "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--" + boundary + "--\r\n", request.getBody());
    }

    @Test
    public void chunkedBody() {
        assertRequest("POST / HTTP/1.1|Host: example.com|User-Agent: curl/8.22.0|Accept: */*|Transfer-Encoding: chunked"
                + "|Content-Type: application/x-www-form-urlencoded||3|abc|0||", "curl https://example.com -H 'Transfer-Encoding: chunked' -d abc");
        assertRequest("POST / HTTP/1.1|Host: example.com|User-Agent: curl/8.22.0|Accept: */*|Transfer-Encoding: x|Transfer-Encoding: chunked"
                + "|Content-Length: 3|Content-Type: application/x-www-form-urlencoded||abc",
                "curl https://example.com -H $'Transfer-Encoding: x\\r\\nTransfer-Encoding: chunked' -d abc");
        // a body that is chunked already, e.g. to test for request smuggling
        assertEquals("0\r\n\r\nG", parse("curl https://example.com -H 'Transfer-Encoding: chunked' --data-binary $'0\\r\\n\\r\\nG'").getBody());
    }

    @Test
    public void dataUrlEncode() {
        assertEquals("a+b%26%C3%A9", parse("curl https://example.com --data-urlencode 'a b&\u00e9'").getBody());
        assertEquals("a%3Db", parse("curl https://example.com --data-urlencode '=a=b'").getBody());
        assertEquals("n=%7E".replace("%7E", "~") + "%2F", parse("curl https://example.com --data-urlencode 'n=~/'").getBody());
    }

    @Test
    public void lessCommonOptions() {
        assertRequest("GET /x?a=1&b+c&q=1+2 HTTP/1.0|Host: example.com|Range: bytes=0-9|User-Agent: curl/8.22.0|Accept: */*"
                        + "|Accept-Encoding: deflate, gzip, br, zstd||",
                "curl -0 --compressed -r 0-9 --url-query +b+c --url-query 'q=1 2' 'https://example.com/x?a=1'");
        assertRequest("OPTIONS * HTTP/1.1|Host: example.com|User-Agent: curl/8.22.0|Accept: */*||",
                "curl -X OPTIONS --request-target '*' https://example.com/");
        CurlParser.CurlRequest upload = parse("curl -T dir/a.txt https://example.com/dav/");
        assertEquals("PUT", upload.getMethod());
        assertEquals("/dav/a.txt", upload.getPath());
        CurlParser.CurlRequest webSocket = parse("curl wss://example.com/s");
        assertEquals("https://example.com:443", webSocket.getOrigin());
        assertEquals("websocket", header(webSocket, "Upgrade"));
    }

    // ---- the URL

    @Test
    public void urlIsKeptAsTyped() {
        assertEquals("ids[]=1&f={}", parse("curl 'https://example.com/?ids\\[\\]=1&f=\\{\\}'").getQuery());
        assertEquals("re=\\[a\\]", parse("curl -g 'https://example.com/?re=\\[a\\]'").getQuery());
        assertEquals("/a/../b/%2e%2e/{id}", parse("curl --path-as-is 'https://example.com/a/../b/%2e%2e/{id}'").getPath());
        assertEquals("q=1%20OR%201=1", parse("curl 'https://example.com/?q=1 OR 1=1'").getQuery());
        assertRequest("GET /? HTTP/1.1|Host: example.com|User-Agent: curl/8.22.0|Accept: */*||", "curl 'https://example.com?'");
    }

    @Test
    public void hostNames() {
        assertEquals("xn--bcher-kva.example", parse("curl https://b\u00fccher.example/").getHost());
        assertEquals("[::1]", parse("curl -g 'http://[::1]:8080/'").getHost());
        assertEquals("127.1", parse("curl 127.1").getHost());
        assertEquals("127.1", parse("curl 127.1:8080/x").getHost());
        assertEquals("intranet", parse("curl intranet").getHost());
        assertEquals("my_host.example.com", parse("curl https://my_host.example.com/").getHost());
        assertEquals("Basic YWRtaW46UEBzcw==", header(parse("curl 'https://admin:P@ss@example.com/'"), "Authorization"));
        assertEquals("The URL has no valid host name: $BASE_URL/x", problem("curl $BASE_URL/x"));
        assertEquals("The URL has no valid host name: https://[1-3].example.com/", problem("curl https://[1-3].example.com/"));
        assertEquals("The URL has no valid port: https://example.com:99999/", problem("curl https://example.com:99999/"));
        assertEquals("Not an http(s) URL: ftp://example.com/", problem("curl ftp://example.com/"));
        assertEquals("The curl command has no URL.", problem("curl -X POST -d a=1"));
    }

    // ---- the command among other text

    @Test
    public void burpGetsIpv6AddressWithoutBrackets() {
        CurlParser.CurlRequest request = parse("curl http://[::1]:8080/x");
        assertEquals("::1", request.getServerHost());
        assertEquals("[::1]", request.getHost());
        assertRequest("GET /x HTTP/1.1|Host: [::1]:8080|User-Agent: curl/8.22.0|Accept: */*||", "curl http://[::1]:8080/x");
        assertEquals("fe80::1%eth0", parse("curl 'http://[fe80::1%25eth0]/'").getServerHost());
        assertEquals("fe80::1%eth0", parse("curl 'http://[fe80::1%eth0]/'").getServerHost());
        assertEquals("example.com", parse("curl http://example.com/").getServerHost());
    }

    @Test
    public void commandEndsWhereTheShellEndsIt() {
        for (String next : List.of(" # -X DELETE", "\ncurl -X DELETE https://example.com/b", "; curl -X DELETE https://example.com/b",
                " && curl -X DELETE https://example.com/b", " | sh -X DELETE", " &", "\necho -X DELETE", " > out.txt 2>&1", ")")) {
            assertRequest("GET /a HTTP/1.1|Host: example.com|User-Agent: curl/8.22.0|Accept: */*||", "curl https://example.com/a" + next);
        }
        assertEquals("PUT", parse("curl 2>/dev/null https://example.com/a >out -X PUT").getMethod());
        assertEquals("PUT", parse("curl '' https://example.com/a -X PUT").getMethod());
        assertEquals("PUT", parse("curl intranet '' -X PUT").getMethod());
        assertEquals("PUT", parse("curl https://example.com/a \\\n  # comment\n  -X PUT").getMethod());
        assertEquals("PUT", parse("curl https://example.com/a\n  -X PUT").getMethod());
    }

    @Test
    public void commandInOtherText() {
        for (String text : List.of("$ %s", "user@kali:~$ %s\n", "```bash\n%s\n```", "Try `%s` now", "out=$(%s)", "sudo %s",
                "Run this command:\n\n    %s\n\nIt prints curl output.", "for i in 1 2; do %s; done", "\ufeff%s", "C:\\>%s",
                "curl is a tool.\n%s", "time /usr/bin/%s", "\t@%s\n", "{\"a\": \"%s\", \"b\": 1}", "\"C:\\Program Files\\curl\\%s")) {
            String command = text.endsWith("curl\\%s") ? "curl.exe\" -X PUT https://example.com/a" : "curl -X PUT https://example.com/a";
            CurlParser.CurlRequest request = parse(String.format(text, command));
            assertEquals("PUT https://example.com/a", request.getMethod() + " " + request.getBaseUrl());
        }
        assertEquals("it's", parse("sh -c \"curl https://example.com/ -d \\\"it's\\\"\"").getBody());
        assertEquals("b&\"\\u00e9\"/", parse("{\"id\":1,\"curl-command\":\"curl -d 'b\\u0026\\\"\\\\u00e9\\\"\\/' https://example.com/\",\"x\":\"y\"}").getBody());
        assertEquals("{\"b\":1}", parse("{\"log\": \"ran \\\"curl -d '{\\\\\\\"b\\\\\\\":1}' https://example.com/\\\" twice\"}").getBody());
    }

    @Test
    public void otherTextIsNotACommand() {
        for (String text : List.of("curl is a command line tool", "Use curl to download files.", "libcurl 8.22.0", "curl: (6) Could not resolve host: example.com",
                "https://curl.se/docs/", "wget https://example.com/", "curl", "curl 8.5.0 (x86_64-pc-linux-gnu)", "fetch('https://example.com/')")) {
            assertEquals("The clipboard does not contain a curl command. To open a URL, copy only the URL.", problem(text));
        }
    }

    @Test
    public void unknownOptionWithValue() {
        assertEquals("https://example.com/", parse("curl --some-new-option value https://example.com/").getBaseUrl());
        assertEquals("https://example.com/", parse("curl --sigalgs rsa https://example.com/").getBaseUrl());
    }

    @Test
    public void hereDocument() {
        assertEquals("{\"a\": \"$x\"}\n", parse("curl https://example.com/ --json @- <<'EOF'\n{\"a\": \"$x\"}\nEOF\necho done").getBody());
        assertEquals("a=1b=2", parse("curl -d @- https://example.com/ <<EOF\na=1\nb=2\nEOF").getBody());
        assertEquals("a=1", parse("curl -d @- https://example.com/ <<EOF | jq . > out.txt\na=1\nEOF\n").getBody());
        assertEquals("a", parse("curl -d @- https://example.com/ <<< a").getBody());
    }

    // ---- commands written for Windows

    @Test
    public void chromeWindowsFormat() {
        CurlParser.CurlRequest request = parse("curl --url ^\"https://example.com/?a=^%^20b^&c^[^]=1^\" ^\n  -H ^\"sec-ch-ua: ^\"^\"Chromium^\"^\"^\" ^\n"
                + "  -b ^\"a=b^\" ^\n  --data-raw ^\"^{^\"^\"re^\"^\":^\"^\"^\\^\\d ^\n\nit's^\"^\"^}^\"");
        assertEquals("a=%20b&c[]=1", request.getQuery());
        assertEquals("\"Chromium\"", header(request, "sec-ch-ua"));
        assertEquals("{\"re\":\"\\d \nit's\"}", request.getBody());
    }

    @Test
    public void olderChromeWindowsFormatKeepsEmoji() {
        CurlParser.CurlRequest request = parse("curl ^\"https://example.com/^\" ^\n  --data-raw ^\"^{^\\^\"a^\\^\":^\\^\"^\u00e9 ^\ud83d^\ude00^\ud83d^\udc4d^\\^\"^}^\"");
        assertEquals("{\"a\":\"\u00e9 \ud83d\ude00\ud83d\udc4d\"}", request.getBody());
    }

    @Test
    public void swaggerWindowsFormats() {
        CurlParser.CurlRequest request = parse("curl -X \"POST\" ^\n  \"https://example.com/a?b=1&c=2\" ^\n  -H \"accept: */*\" ^\n"
                + "  -d ^\n\"{^\n  \"\"a\"\": \"\"<b> & 'c'\"\",^\n  \"\"d\"\": \"\"C:\\\\x\"\"^\n}\"");
        assertEquals("b=1&c=2", request.getQuery());
        assertEquals("{\n  \"a\": \"<b> & 'c'\",\n  \"d\": \"C:\\\\x\"\n}", request.getBody());
        assertEquals("", parse("curl -X \"POST\" ^\n  \"https://example.com/\" ^\n  -d ''").getBody());

        request = parse("curl.exe -X 'POST' `\n  'https://example.com/a' `\n  -H 'X-Name: it''s' `\n  -d @\"\n{\n  \"a\": \"`$1 ``\"\n}\n\"@");
        assertEquals("it's", header(request, "X-Name"));
        assertEquals("{\n  \"a\": \"$1 `\"\n}", request.getBody());
    }

    @Test
    public void postmanWindowsFormat() {
        CurlParser.CurlRequest request = parse("curl --location \"https://example.com/\" ^\n--header \"X-A: say \\\"hi\" ^\n"
                + "--data \"{\n  \\\"a\\\": \\\"b & c | d\\\"\n}\"");
        assertEquals("say \"hi", header(request, "X-A"));
        assertEquals("{\n  \"a\": \"b & c | d\"\n}", request.getBody());

        request = parse("curl --location \"https://example.com/\" ^\n--data \"{\\\"q\\\": \\\"x' OR 'a'='a\\\"}\"");
        assertEquals("{\"q\": \"x' OR 'a'='a\"}", request.getBody());

        request = parse("curl --location \"https://example.com/\" ^\n--data \"{\\\"q\\\": \\\"1\u00a0000 \\\"}\"");
        assertEquals("{\"q\": \"1\u00a0000 \"}", request.getBody());
    }

    @Test
    public void firefoxCopiesTextAsSingleBytes() {
        String command = "curl 'https://example.com/' -X POST -H 'User-Agent: Mozilla/5.0 Gecko/20100101 Firefox/146.0'"
                + " -H 'Content-Type: %s' --data-raw $'{\"a\":\"Jos\\xe9 \\u65e5\\u672c \\xbbgro\\xdf\\xab \\ud83d\\ude00\"}'";
        CurlParser.CurlRequest request = parse(String.format(command, "application/json"));
        assertEquals("{\"a\":\"Jos\u00e9 \u65e5\u672c \u00bbgro\u00df\u00ab \ud83d\ude00\"}", request.getBody());
        assertTrue(request.getWarnings().toString().contains("changed to UTF-8"));

        // the bytes of a binary body, or those that another program wrote
        for (String other : List.of(String.format(command, "application/octet-stream"),
                String.format(command, "application/json").replace("Firefox/146.0", "Chrome/143.0 Safari/537.36"),
                String.format(command, "application/json").replace("--data-raw", "--data-binary"))) {
            request = parse(other);
            byte[] sent = request.toBytes();
            assertTrue(new String(sent, StandardCharsets.ISO_8859_1).contains("Jos\u00e9 \u00e6"));
            assertEquals(List.of(), request.getWarnings());
        }
        // text that is in UTF-8 already
        request = parse(String.format(command, "application/json").replaceAll("\\$'.*", "'{\"a\":\"Jos\u00e9\"}'"));
        assertEquals("{\"a\":\"Jos\u00e9\"}", request.getBody());
        assertEquals(List.of(), request.getWarnings());
    }

    @Test
    public void powershell() {
        assertEquals("{\"a\":\"b\"}", parse("curl.exe https://example.com/ -d '{\\\"a\\\":\\\"b\\\"}'").getBody());
        assertEquals("$x \"y\"\n\\", parse("curl.exe https://example.com/ `\n  -d \"`$x \"\"y`\"`n\\\"").getBody());
    }

    // ---- other sources

    @Test
    public void mitmproxyFormat() {
        assertEquals("{\n \"a\": \"it's :) \\n\"}", parse("curl -X POST https://example.com/ -d \"$(printf '{\\x0a \"a\": \"it'\"'\"'s :) \\n\"}')\"").getBody());
    }

    @Test
    public void typographicQuotes() {
        CurlParser.CurlRequest request = parse("curl \u2013X POST \u201chttps://example.com/\u201d \u2014data \u2018a=1\u2019 -H\u00a0'A: \u201cb\u201d'");
        assertEquals("POST", request.getMethod());
        assertEquals("a=1", request.getBody());
        request = parse("curl https://example.com/ -H 'A: \u201cb\u201d \u2013 c'");
        assertEquals("\u201cb\u201d \u2013 c", header(request, "A"));
    }

    @Test
    public void spacesFromWebPages() {
        for (String space : List.of("\u00a0", "\u00a0\u00a0", "\u200b ", " \ufeff", "\u2003")) {
            for (String lineEnd : List.of(" \\\n", " ^\n", " `\n")) {
                CurlParser.CurlRequest request = parse("curl" + space + "\"https://example.com/\"" + lineEnd + space + space + "-H" + space + "\"A: b\u00a0c\"" + space);
                assertEquals("https://example.com/", request.getBaseUrl());
                assertEquals("b\u00a0c", header(request, "A"));
                assertEquals(List.of(), request.getWarnings());
            }
        }
    }

    @Test
    public void longTextsAreFast() {
        long start = System.nanoTime();
        for (String text : List.of("curl curl: ", "x \\\"curl a b ", "run \\\"curl -k a b\\\" ok; ", "$ curl --version\ncurl 8.5.0 (x86)\n", "\"curl a b", "'curl -k a b ")) {
            CurlParser.parseCurlCommand(text.repeat(20000));
        }
        CurlParser.parseCurlCommand("curl https://example.com/?a=1" + "&b=1".repeat(50000) + " ^\n -k");
        CurlParser.parseCurlCommand("curl https://example.com/?a=1" + "&b=1".repeat(50000));
        CurlParser.parseCurlCommand("curl https://example.com/ -d a=1" + "&b=1".repeat(50000));
        assertTrue(System.nanoTime() - start < 10_000_000_000L);
    }

    @Test
    public void damagedInputNeitherHangsNorCrashes() {
        for (String text : List.of("curl \"\"\\\n\u2013x https://example.com/", "curl https://example.com/ ^", "curl https://example.com/ ^\n", "curl ^\"", "curl $'\\",
                "curl https://example.com/ -d $'\\u", "curl <<", "curl @\"\n", "curl https://example.com/ -F", "curl https://example.com/ -F =", "curl `", "curl $(", "curl " + "a.".repeat(100000))) {
            CurlParser.parseCurlCommand(text);
        }
    }

    // ---- warnings

    @Test
    public void ordinaryCommandsGiveNoWarnings() {
        for (String command : List.of("curl https://example.com/", "curl -sSLk -o out.txt --http2 --compressed https://example.com/ -H 'A: b' -d 'x=@y' -F a=b",
                "curl 'https://example.com/{id}?a=[1]' -H \"Authorization: Bearer $TOKEN\"", "curl --retry 3 -x http://127.0.0.1:8080 --cacert ca.pem https://example.com/ -b 'a=b' -c jar")) {
            assertEquals(List.of(), parse(command).getWarnings());
        }
    }

    @Test
    public void warnsAboutWhatIsMissing() {
        assertEquals("[The content of the file data.json is missing: put it in place of @data.json in the request.]", warnings("-d @data.json"));
        assertEquals("[Cookies from the file cookies.txt were left out.]", warnings("-b cookies.txt"));
        assertEquals("[The command has more than one URL. Only the first was opened, without: https://example.com/b]", warnings("https://example.com/b"));
        assertEquals("[Only the request before --next was opened.]", warnings("--next https://example.com/b"));
        assertEquals("[The text contains more than one curl command. Only the first was opened.]", warnings("&& curl https://example.com/b"));
        assertEquals("[The command seems to be cut off at the end.]", warnings("-d '{\"a\":"));
        assertEquals("[The command seems to be cut off at the end.]", warnings("\\"));
        assertEquals("[The command seems to be cut off at the end.]", warnings("^"));
        assertEquals("[The command seems to be cut off at the end.]", warnings("-H 'A: b' \\\n"));
        assertEquals("[The command seems to be cut off at the end.]", warnings("-H ^\"A: b^\" ^\r\n\r\n"));
        assertEquals("[]", warnings("\\\n -H 'A: b' \\\n\nThis sends a header."));
        assertEquals("[The command seems to be cut off: -H has no value.]", warnings("-H"));
        assertEquals("[Left out, because it is not a valid header: X-A]", warnings("-H X-A"));
        assertEquals(1, parse("curl https://example.com/ --ntlm -u a:b").getWarnings().size());
        assertNull(header(parse("curl https://example.com/ --ntlm -u a:b"), "Authorization"));
        assertEquals(1, parse("curl https://example.com/ --resolve example.com:443:127.0.0.1").getWarnings().size());
        // clipboard text must not be able to format or stretch the message
        assertEquals("[Left out, because it is not a valid header: a b" + "c".repeat(97) + "...]", warnings("-H 'a\n\tb" + "c".repeat(500) + "'"));
    }

    private static String warnings(String arguments) {
        return parse("curl https://example.com/ " + arguments).getWarnings().toString();
    }

    private static String problem(String text) {
        try {
            CurlParser.parse(text);
            return null;
        } catch (CurlParser.InvalidCommandException e) {
            return e.getMessage();
        }
    }

    /** Compares the complete request; | stands for a line end. */
    private static void assertRequest(String expected, String command) {
        assertEquals(expected.replace("|", "\r\n"), new String(parse(command).toBytes(), StandardCharsets.ISO_8859_1));
    }
}
